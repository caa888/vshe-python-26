from __future__ import annotations

import hmac
import json
import logging
import mimetypes
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from tmh import __version__
from tmh.adapters.http import SecretRedactor
from tmh.adapters.sources.manual import parse_manual_iocs
from tmh.cli import build_parser, run_analysis
from tmh.web.page import WEB_PAGE_HTML

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_JSON_BYTES = 256 * 1024
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
ID_RE = re.compile(r"^(?:case|run|web)-[A-Za-z0-9-]{1,64}$")
PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}
ALLOWED_REPORT_SUFFIXES = {
    ".html",
    ".json",
    ".csv",
    ".md",
    ".png",
    ".gif",
    ".svg",
    ".drawio",
    ".txt",
    ".log",
}


@dataclass
class WebJob:
    id: str
    mode: str
    full: bool
    status: str = "queued"
    started_at: str = ""
    finished_at: str = ""
    message: str = ""
    report_url: str | None = None
    log_url: str | None = None
    return_code: int | None = None
    warnings: list[str] = field(default_factory=list)
    stage: str = "Чтение входов"
    progress: int = 5
    enriched: int = 0
    notifications: dict[str, int] = field(default_factory=dict)
    summary_url: str | None = None


class _JobLogCapture(logging.Handler):
    def __init__(self, thread_id: int, job: WebJob, lock: threading.Lock) -> None:
        super().__init__(level=logging.INFO)
        self.thread_id = thread_id
        self.job = job
        self.job_lock = lock
        self.records: list[str] = []
        self.redactor = SecretRedactor()

    def emit(self, record: logging.LogRecord) -> None:
        if record.thread != self.thread_id:
            return
        try:
            msg = self.redactor.redact(record.getMessage())
        except Exception:  # noqa: BLE001 - защита обработчика логов от сбоя форматирования
            msg = "<ошибка форматирования лога>"
        if record.levelno >= logging.WARNING:
            self.records.append(msg)
            if len(self.records) > 50:
                self.records.pop(0)
            if msg.startswith("telegram_not_sent"):
                with self.job_lock:
                    self.job.warnings.append(msg)
            return
        with self.job_lock:
            if msg.startswith("detection_complete"):
                m = re.search(r"candidates=(\d+)", msg)
                count = m.group(1) if m else "0"
                self.job.stage = f"Локальная детекция: {count} кандидатов"
                self.job.progress = max(self.job.progress, 25)
            elif msg.startswith("enrichment_ioc"):
                self.job.enriched += 1
                ioc_match = re.search(r"ioc=(\S+)", msg)
                ioc_label = ioc_match.group(1) if ioc_match else ""
                self.job.stage = f"TI-обогащение: {self.job.enriched} IOC ({ioc_label})"
                self.job.progress = min(85, max(self.job.progress, 30 + self.job.enriched * 5))
            elif msg.startswith("report_written"):
                self.job.stage = "Запись отчётов и графиков"
                self.job.progress = max(self.job.progress, 95)


@dataclass
class JobManager:
    lock: threading.Lock = field(default_factory=threading.Lock)
    jobs: dict[str, WebJob] = field(default_factory=dict)

    def has_running(self) -> bool:
        return any(j.status in {"queued", "running"} for j in self.jobs.values())

    def start(self, payload: dict[str, Any], workdir: Path) -> WebJob:
        with self.lock:
            if self.has_running():
                raise RuntimeError("Уже выполняется другой анализ — дождитесь завершения")
            mode = str(payload.get("mode", "demo"))
            if mode not in {"demo", "offline", "live"}:
                raise ValueError("Недопустимый режим (ожидается demo, offline или live)")
            job = WebJob(
                id=f"web-{uuid.uuid4().hex[:8]}",
                mode=mode,
                full=bool(payload.get("full", False)),
            )
            argv = _build_argv(job, payload, workdir)
            self.jobs[job.id] = job

        thread = threading.Thread(
            target=self._run_job,
            args=(job, argv, workdir),
            name=f"tmh-{job.id}",
            daemon=True,
        )
        thread.start()
        return job

    def _run_job(self, job: WebJob, argv: list[str], workdir: Path) -> None:
        with self.lock:
            job.status = "running"
            job.started_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        capture = _JobLogCapture(threading.get_ident(), job, self.lock)
        root_logger = logging.getLogger()
        was_level = root_logger.level
        root_logger.setLevel(min(was_level, logging.INFO))
        root_logger.addHandler(capture)
        try:
            args = build_parser().parse_args(argv)
            captured: dict[str, Any] = {}

            def on_complete(_case: Any, out_dir: Path, manifest: dict[str, Any]) -> None:
                rel = out_dir.resolve().relative_to((workdir / "workspace" / "reports").resolve())
                captured["report_url"] = f"/reports/{rel.as_posix()}/report.html"
                captured["summary_url"] = f"/api/report-summary?path={rel.as_posix()}/report.json"
                captured["manifest_status"] = manifest.get("status")
                report_file = out_dir / "report.json"
                if report_file.is_file():
                    try:
                        report_data = json.loads(report_file.read_text(encoding="utf-8"))
                        for finding in report_data.get("findings", []):
                            for action in finding.get("actions", []):
                                if action.get("type") == "notify":
                                    nstatus = str(action.get("notification_status") or "unknown")
                                    with self.lock:
                                        job.notifications[nstatus] = (
                                            job.notifications.get(nstatus, 0) + 1
                                        )
                    except (OSError, ValueError):
                        pass

            rc = run_analysis(args, on_complete=on_complete)
            log_rel = _persist_job_log(workdir, job.id, capture.records)
            with self.lock:
                job.return_code = rc
                job.report_url = captured.get("report_url")
                job.summary_url = captured.get("summary_url")
                job.log_url = f"/reports/{log_rel}" if log_rel else None
                job.finished_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
                if rc == 0:
                    job.status = "completed"
                    job.progress = 100
                    job.stage = "Завершено"
                    suffix = f"; {'; '.join(job.warnings)}" if job.warnings else ""
                    job.message = (
                        f"Отчёт сформирован ({captured.get('manifest_status', 'ok')}){suffix}"
                    )
                elif rc == 2:
                    job.status = "failed"
                    detail = "; ".join(capture.records[-3:])
                    job.message = (
                        detail or "Ошибка аргументов или политики доступа (см. monitoring.log)"
                    )
                elif rc == 3:
                    job.status = "failed"
                    detail = "; ".join(capture.records[-3:])
                    job.message = (
                        detail or "Нет пригодных входных данных или сбой обязательного отчёта"
                    )
                else:
                    job.status = "failed"
                    job.message = f"Внутренний сбой (код {rc})"
        except Exception as exc:  # noqa: BLE001 - граница фоновой задачи веб-сервера
            logging.getLogger(__name__).error(
                "web_job_failed id=%s error=%s", job.id, type(exc).__name__
            )
            with self.lock:
                job.status = "failed"
                job.return_code = 1
                job.message = f"{type(exc).__name__}: {exc}"[:300]
                job.finished_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        finally:
            root_logger.removeHandler(capture)
            root_logger.setLevel(was_level)

    def to_list(self) -> list[dict[str, Any]]:
        with self.lock:
            return [
                {
                    "id": j.id,
                    "mode": j.mode,
                    "full": j.full,
                    "status": j.status,
                    "started_at": j.started_at,
                    "finished_at": j.finished_at,
                    "message": j.message,
                    "report_url": j.report_url,
                    "log_url": j.log_url,
                    "stage": j.stage,
                    "progress": j.progress,
                    "notifications": dict(j.notifications),
                    "summary_url": j.summary_url,
                    "return_code": j.return_code,
                }
                for j in self.jobs.values()
            ]


def _safe_input_files(workdir: Path, raw_files: Any) -> list[str]:
    if raw_files is None:
        return []
    if not isinstance(raw_files, list):
        raise ValueError("files должен быть списком имён файлов")
    input_dir = (workdir / "workspace" / "input").resolve()
    input_dir.mkdir(parents=True, exist_ok=True)
    resolved: list[str] = []
    for item in raw_files:
        name = str(item)
        if not SAFE_NAME_RE.match(name) or ".." in name:
            raise ValueError(f"Недопустимое имя файла: {name!r}")
        candidate = (input_dir / name).resolve()
        if not candidate.is_relative_to(input_dir) or not candidate.is_file():
            raise ValueError(f"Файл не найден в workspace/input: {name}")
        rel = candidate.relative_to(workdir.resolve()).as_posix()
        resolved.append(rel)
    return resolved


def _build_argv(job: WebJob, payload: dict[str, Any], workdir: Path) -> list[str]:
    argv = [f"--{job.mode}", "--risk-model", str(payload.get("risk_model") or "baseline_v1")]
    if payload.get("demo_malware"):
        argv.append("--demo-malware")
    if payload.get("related_pass"):
        argv.append("--related-pass")
    if job.full:
        argv.append("--full")
    if payload.get("deep"):
        argv.append("--deep")
    if payload.get("allow_full_urls"):
        argv.append("--allow-full-urls")
    if payload.get("allow_file_hashes"):
        argv.append("--allow-file-hashes")
    else:
        argv.append("--deny-file-hashes")
    if payload.get("notify") and job.mode == "live":
        argv.append("--notify")
    if payload.get("notify_all") and job.mode == "live":
        argv.append("--notify-all")
    argv.extend(["--workdir", str(workdir.resolve())])

    files = _safe_input_files(workdir, payload.get("files"))
    for rel in files:
        abs_path = str((workdir / rel).resolve())
        suffix = Path(rel).suffix.lower()
        if suffix in PCAP_SUFFIXES:
            argv.extend(["--pcap", abs_path])
        else:
            argv.extend(["--logs", abs_path])

    iocs_raw = str(payload.get("iocs") or "")
    ioc_items = [
        item for item in re.split(r"[\s,;]+", iocs_raw) if item and not item.startswith("#")
    ]
    parsed_iocs = parse_manual_iocs(ioc_items)
    if ioc_items and not parsed_iocs.iocs:
        raise ValueError(
            "В поле IOC нет ни одного корректного индикатора. Пути к файлам не являются IOC — "
            "укажите IP, домен, URL или хеш файла (MD5/SHA1/SHA256)."
        )
    if parsed_iocs.errors:
        paths_count = sum(
            1
            for item in ioc_items
            if not item.lower().startswith(("http://", "https://"))
            and ("/" in item or "\\" in item or item.startswith(("~", ".")))
        )
        job.warnings.append(
            f"Пропущено строк в поле IOC: {len(parsed_iocs.errors)}"
            + (
                f" (из них путей к файлам: {paths_count}; для проверки файла укажите его хеш)"
                if paths_count
                else ""
            )
        )
    for ioc in parsed_iocs.iocs:
        argv.extend(["--ioc", ioc.value])

    if job.mode == "live":
        allow_text = str(payload.get("allowlist") or "")
        profile_dir = workdir / "workspace" / "profiles"
        profile_dir.mkdir(parents=True, exist_ok=True)
        allow_path = profile_dir / "web_allowlist.txt"
        allow_path.write_text(allow_text, encoding="utf-8")
        if allow_text.strip():
            argv.extend(["--allowlist", str(allow_path.resolve())])

    out_dir = workdir / "workspace" / "reports" / job.id
    argv.extend(["--output", str(out_dir)])
    return argv


def _persist_job_log(workdir: Path, job_id: str, records: list[str]) -> str | None:
    if not records:
        return None
    try:
        log_dir = workdir / "workspace" / "reports" / job_id
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "monitoring.log"
        existing = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
        log_path.write_text(existing + "\n".join(records) + "\n", encoding="utf-8")
        return f"{job_id}/monitoring.log"
    except OSError:
        return None


def _list_reports(workdir: Path) -> list[dict[str, Any]]:
    reports_root = workdir / "workspace" / "reports"
    if not reports_root.is_dir():
        return []
    result: list[dict[str, Any]] = []
    candidates = [
        *reports_root.glob("*/*/manifest.json"),
        *reports_root.glob("web-*/manifest.json"),
    ]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for manifest_path in candidates[:50]:
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            rel_dir = manifest_path.parent.resolve().relative_to(reports_root.resolve()).as_posix()
            result.append(
                {
                    "case_id": data.get("case_id", manifest_path.parent.parent.name),
                    "run_id": data.get("run_id", manifest_path.parent.name),
                    "mode": data.get("mode", "unknown"),
                    "status": data.get("status", "unknown"),
                    "iocs": data.get("counters", {}).get("iocs_total", 0),
                    "risk_model": data.get("tool_versions", {}).get("risk_model", "—"),
                    "base_url": f"/reports/{rel_dir}",
                }
            )
        except (OSError, ValueError):
            continue
    return result


def _report_summary(workdir: Path, relative_json: str) -> dict[str, Any] | None:
    if not relative_json.endswith("/report.json"):
        return None
    target = _safe_report_path(workdir, f"/reports/{relative_json}")
    if target is None:
        return None
    try:
        report = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    findings = report.get("findings", [])
    risk_levels = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    states: dict[str, int] = {}
    provider_matrix: dict[str, dict[str, int]] = {}
    items: list[dict[str, Any]] = []
    for f in findings:
        risk = f.get("risk") or {}
        level = str(risk.get("level") or "low")
        state = str(risk.get("assessment_state") or "insufficient")
        if level in risk_levels:
            risk_levels[level] += 1
        states[state] = states.get(state, 0) + 1
        providers = []
        for p in f.get("providers", []):
            pname = str(p.get("provider", ""))
            pstatus = str(p.get("status", ""))
            bucket = provider_matrix.setdefault(pname, {})
            bucket[pstatus] = bucket.get(pstatus, 0) + 1
            providers.append(
                {
                    "provider": pname,
                    "status": pstatus,
                    "verdict": p.get("verdict", "unknown"),
                    "directness": p.get("directness", "none"),
                }
            )
        notifications = [
            {
                "status": a.get("status"),
                "notification_status": a.get("notification_status"),
                "reason": a.get("reason", ""),
            }
            for a in f.get("actions", [])
            if a.get("type") == "notify"
        ]
        items.append(
            {
                "ioc_id": f.get("ioc", {}).get("id", ""),
                "type": f.get("ioc", {}).get("type", ""),
                "origin": f.get("ioc", {}).get("origin", ""),
                "alerts": f.get("alert_count", 0),
                "anomalies": f.get("anomaly_count", 0),
                "observations": f.get("alert_count", 0) + f.get("anomaly_count", 0),
                "score": risk.get("score", 0),
                "level": level,
                "state": state,
                "model": risk.get("model_version", report.get("risk_model", "")),
                "contributions": risk.get("contributions", {}),
                "scoring": f"{(risk.get('coverage') or {}).get('scoring_informative', 0)}/{(risk.get('coverage') or {}).get('scoring_applicable', 0)}",
                "providers": providers,
                "notifications": notifications,
            }
        )
    items.sort(key=lambda x: (-int(x["score"]), -int(x["observations"]), str(x["ioc_id"])))
    top = sorted(
        [x for x in items if x["observations"] > 0],
        key=lambda x: (-int(x["observations"]), str(x["ioc_id"])),
    )[:5]
    return {
        "case_id": report.get("case_id", ""),
        "mode": report.get("mode", ""),
        "risk_model": report.get("risk_model", ""),
        "time_range": report.get("time_range", {}),
        "risk_levels": risk_levels,
        "states": states,
        "top_iocs": top,
        "provider_matrix": provider_matrix,
        "findings": items,
    }


def _safe_report_path(workdir: Path, url_path: str) -> Path | None:
    parts = [p for p in url_path.removeprefix("/reports/").split("/") if p]
    if len(parts) < 2 or not ID_RE.match(parts[0]):
        return None
    if len(parts) >= 3 and not ID_RE.match(parts[1]):
        return None
    reports_root = (workdir / "workspace" / "reports").resolve()
    target = (reports_root / "/".join(parts)).resolve()
    if not target.is_relative_to(reports_root) or not target.is_file() or target.is_symlink():
        return None
    if target.suffix.lower() not in ALLOWED_REPORT_SUFFIXES:
        return None
    return target


class TMHWebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], *, token: str, workdir: Path) -> None:
        super().__init__(address, TMHRequestHandler)
        self.token = token
        self.workdir = workdir.resolve()
        self.manager = JobManager()
        (self.workdir / "workspace" / "input").mkdir(parents=True, exist_ok=True)
        (self.workdir / "workspace" / "profiles").mkdir(parents=True, exist_ok=True)
        (self.workdir / "workspace" / "reports").mkdir(parents=True, exist_ok=True)
        (self.workdir / "workspace" / "cache").mkdir(parents=True, exist_ok=True)


class TMHRequestHandler(BaseHTTPRequestHandler):
    server: TMHWebServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        logging.getLogger("tmh.web").info("http %s", fmt % args)

    def _security_headers(self, *, report_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if report_html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'",
            )
        else:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
        report_html: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(report_html=report_html)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str) -> None:
        if self.command == "POST":
            self.close_connection = True
        body = json.dumps({"error": message}, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _host_allowed(self) -> bool:
        host_header = self.headers.get("Host", "")
        host = host_header.rsplit(":", 1)[0].strip("[]").lower()
        if host_header.startswith("["):
            host = host_header.split("]")[0].lstrip("[").lower()
        allowed = {"127.0.0.1", "localhost", "::1", self.server.server_address[0].lower()}
        return host in allowed

    def _authenticated(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip(), self.server.token):
            return True
        header_token = self.headers.get("X-TMH-Token", "")
        if header_token and hmac.compare_digest(header_token, self.server.token):
            return True
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            key, _, value = part.strip().partition("=")
            if key == "tmh_session" and hmac.compare_digest(value, self.server.token):
                return True
        return False

    def _read_body(self, limit: int) -> bytes | None:
        length_raw = self.headers.get("Content-Length")
        if length_raw is None:
            self._send_error_json(HTTPStatus.LENGTH_REQUIRED, "Требуется Content-Length")
            return None
        try:
            length = int(length_raw)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Некорректный Content-Length")
            return None
        if length < 0 or length > limit:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Превышен лимит размера запроса"
            )
            return None
        return self.rfile.read(length)

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Недопустимый заголовок Host")
            return
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/" and "token" in parse_qs(parsed.query):
            candidate = parse_qs(parsed.query)["token"][0]
            if hmac.compare_digest(candidate, self.server.token):
                self._send_bytes(
                    HTTPStatus.SEE_OTHER,
                    b"",
                    "text/plain; charset=utf-8",
                    extra_headers={
                        "Location": "/",
                        "Set-Cookie": f"tmh_session={self.server.token}; HttpOnly; SameSite=Strict; Path=/",
                    },
                )
                return
            self._send_error_json(HTTPStatus.FORBIDDEN, "Неверный токен доступа")
            return

        if not self._authenticated():
            if path == "/" or path == "/index.html":
                self._send_bytes(
                    HTTPStatus.UNAUTHORIZED,
                    "<!DOCTYPE html><html lang='ru'><meta charset='utf-8'><title>TMH — доступ</title>"
                    "<body style='font-family:sans-serif;background:#0f1419;color:#e6edf3;padding:40px'>"
                    "<h2>Требуется токен доступа</h2><p>Откройте ссылку с <code>?token=…</code>, "
                    "которую TMH вывел в консоль при запуске.</p></body></html>".encode(),
                    "text/html; charset=utf-8",
                )
            else:
                self._send_error_json(HTTPStatus.UNAUTHORIZED, "Требуется аутентификация")
            return

        if path in {"/", "/index.html"}:
            self._send_bytes(
                HTTPStatus.OK, WEB_PAGE_HTML.encode("utf-8"), "text/html; charset=utf-8"
            )
        elif path == "/api/info":
            allow_file = self.server.workdir / "workspace" / "profiles" / "web_allowlist.txt"
            saved = allow_file.read_text(encoding="utf-8") if allow_file.is_file() else ""
            self._send_json(
                HTTPStatus.OK,
                {"version": __version__, "session": "local", "allowlist": saved},
            )
        elif path == "/api/jobs":
            self._send_json(HTTPStatus.OK, {"jobs": self.server.manager.to_list()})
        elif path == "/api/reports":
            self._send_json(HTTPStatus.OK, {"reports": _list_reports(self.server.workdir)})
        elif path == "/api/report-summary":
            rel = parse_qs(parsed.query).get("path", [""])[0]
            summary = _report_summary(self.server.workdir, rel)
            if summary is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Отчёт не найден или повреждён")
            else:
                self._send_json(HTTPStatus.OK, summary)
        elif path == "/api/input-files":
            input_dir = self.server.workdir / "workspace" / "input"
            files = [
                {"name": p.name, "size": p.stat().st_size}
                for p in sorted(input_dir.iterdir())
                if p.is_file() and not p.is_symlink() and SAFE_NAME_RE.match(p.name)
            ]
            self._send_json(HTTPStatus.OK, {"files": files})
        elif path.startswith("/reports/"):
            target = _safe_report_path(self.server.workdir, path)
            if target is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Файл отчёта не найден")
                return
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if target.suffix.lower() in {".html", ".svg"}:
                ctype = f"{ctype}; charset=utf-8"
            self._send_bytes(
                HTTPStatus.OK,
                target.read_bytes(),
                ctype,
                report_html=target.suffix.lower() == ".html",
            )
        else:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Не найдено")

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        if not self._host_allowed() or not self._authenticated():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Доступ запрещён")
            return
        if self.headers.get("X-Requested-With") != "XMLHttpRequest":
            self._send_error_json(HTTPStatus.FORBIDDEN, "Требуется заголовок X-Requested-With")
            return
        parsed = urlsplit(self.path)

        if parsed.path == "/api/upload":
            name = parse_qs(parsed.query).get("name", [""])[0]
            if not SAFE_NAME_RE.match(name) or ".." in name:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Недопустимое имя файла")
                return
            body = self._read_body(MAX_UPLOAD_BYTES)
            if body is None:
                return
            input_dir = (self.server.workdir / "workspace" / "input").resolve()
            target = (input_dir / name).resolve()
            if not target.is_relative_to(input_dir):
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Недопустимый путь")
                return
            target.write_bytes(body)
            self._send_json(HTTPStatus.OK, {"saved": name, "size": len(body)})
            return

        if parsed.path == "/api/run":
            body = self._read_body(MAX_JSON_BYTES)
            if body is None:
                return
            try:
                payload = json.loads(body.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("Ожидался JSON-объект")
                job = self.server.manager.start(payload, self.server.workdir)
            except json.JSONDecodeError:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Некорректный JSON")
                return
            except ValueError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except RuntimeError as exc:
                self._send_error_json(HTTPStatus.CONFLICT, str(exc))
                return
            self._send_json(HTTPStatus.ACCEPTED, {"job_id": job.id, "status": job.status})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Не найдено")


def serve_web(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    token: str | None = None,
    log_level: str = "INFO",
) -> int:
    from tmh.adapters.http import SecretRedactor
    from tmh.logging_config import configure_logging

    configure_logging(log_level, SecretRedactor())
    session_token = token or secrets.token_urlsafe(24)
    workdir = Path.cwd().resolve()
    try:
        server = TMHWebServer((host, port), token=session_token, workdir=workdir)
    except OSError as exc:
        print(f"Не удалось запустить веб-сервер на {host}:{port}: {exc}")
        return 2
    import ipaddress

    actual_host = str(server.server_address[0])
    actual_port = int(server.server_address[1])
    is_any = ipaddress.ip_address(actual_host).is_unspecified
    display_host = "127.0.0.1" if is_any else actual_host
    url = f"http://{display_host}:{actual_port}/?token={session_token}"
    print("\n=== TMH Web-интерфейс ===", flush=True)
    print(f"Рабочий каталог: {workdir}", flush=True)
    print(f"Откройте в браузере: {url}", flush=True)
    print("Для остановки нажмите Ctrl+C.\n", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановка веб-сервера…")
    finally:
        server.server_close()
    return 0
