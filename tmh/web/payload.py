"""Shared payload preparation for the web UI and console client.

The web form and ``ConsoleClient`` must submit the same logical request.  This
module turns a JSON payload into a CLI argv and returns explicit validation
errors/warnings before a job is started.
"""

from __future__ import annotations

import json
import re
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tmh.adapters.sources.manual import parse_manual_iocs, read_ioc_file
from tmh.domain.risk import ALL_PROVIDERS

MODES = {"demo", "offline", "live"}
RISK_MODELS = {"baseline_v1", "multi_v1"}
FILE_KINDS = {"auto", "eve", "pcap", "zeek", "ioc"}
PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}
IOC_SUFFIXES = {".ioc", ".txt", ".list", ".ipl"}
ZEEK_LOG_NAMES = {"conn.log", "dns.log", "http.log", "ssl.log", "files.log"}
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")


@dataclass
class PreparedRun:
    job_id: str
    mode: str
    full: bool
    argv: list[str]
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    facts: dict[str, bool] = field(default_factory=dict)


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
        resolved.append(candidate.relative_to(workdir.resolve()).as_posix())
    return resolved


def _looks_zeek(path: Path) -> bool:
    if path.name in ZEEK_LOG_NAMES:
        return True
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            head = handle.read(8192)
    except OSError:
        return False
    for line in head.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if stripped.startswith(("#separator", "#fields")):
                return True
            continue
        try:
            payload = json.loads(stripped)
        except ValueError:
            return False
        if not isinstance(payload, dict):
            continue
        if "event_type" in payload or "src_ip" in payload:
            return False
        if any(key in payload for key in ("id.orig_h", "id.resp_h", "query", "uid")):
            return True
    return False


def classify_file(path: Path, forced: str) -> str:
    if forced in {"eve", "pcap", "zeek", "ioc"}:
        return forced
    if path.suffix.lower() in PCAP_SUFFIXES:
        return "pcap"
    if path.suffix.lower() in IOC_SUFFIXES:
        return "ioc"
    if _looks_zeek(path):
        return "zeek"
    return "eve"


def _prepare_file_args(
    workdir: Path,
    raw_files: Any,
    forced_kind: str,
    job_id: str,
) -> tuple[list[str], list[str], dict[str, bool]]:
    """Return argv for files, warnings and simple input facts."""
    files = _safe_input_files(workdir, raw_files)
    facts = {
        "has_input": bool(files),
        "has_ioc_file": False,
        "has_non_ioc_input": False,
        "has_zeek_dir": False,
    }
    if not files:
        return [], [], facts

    if forced_kind == "zeek":
        target = workdir / "workspace" / "input" / f"zeek_{job_id}"
        target.mkdir(parents=True, exist_ok=True)
        for rel in files:
            shutil.copy2(workdir / rel, target / Path(rel).name)
        return (
            ["--zeek-dir", str(target)],
            [],
            {**facts, "has_non_ioc_input": True, "has_zeek_dir": True},
        )

    if forced_kind == "ioc":
        target = workdir / "workspace" / "input" / f"ioc_{job_id}.txt"
        lines: list[str] = []
        for rel in files:
            lines.extend(read_ioc_file(workdir / rel))
        text = "\n".join(lines).strip()
        if not text:
            raise ValueError("Файл списка IOC пуст")
        target.write_text(text + "\n", encoding="utf-8")
        return ["--ioc-file", str(target)], [], {**facts, "has_ioc_file": True}

    pcap_paths: list[str] = []
    eve_paths: list[str] = []
    ioc_files: list[str] = []
    zeek_files: list[str] = []
    for rel in files:
        kind = classify_file(workdir / rel, forced_kind if forced_kind != "auto" else "auto")
        path = workdir / rel
        if kind == "pcap":
            pcap_paths.append(str(path))
        elif kind == "eve":
            eve_paths.append(str(path))
        elif kind == "ioc":
            ioc_files.append(rel)
        else:
            zeek_files.append(rel)

    argv: list[str] = []
    for pcap_path in pcap_paths:
        argv.extend(["--pcap", pcap_path])
    for eve_path in eve_paths:
        argv.extend(["--logs", eve_path])
    if ioc_files:
        target = workdir / "workspace" / "input" / f"ioc_{job_id}.txt"
        ioc_lines: list[str] = []
        for rel in ioc_files:
            ioc_lines.extend(read_ioc_file(workdir / rel))
        text = "\n".join(ioc_lines).strip()
        if not text:
            raise ValueError("Файл списка IOC пуст")
        target.write_text(text + "\n", encoding="utf-8")
        argv.extend(["--ioc-file", str(target)])
        facts["has_ioc_file"] = True
    if zeek_files:
        target = workdir / "workspace" / "input" / f"zeek_{job_id}"
        target.mkdir(parents=True, exist_ok=True)
        for rel in zeek_files:
            shutil.copy2(workdir / rel, target / Path(rel).name)
        argv.extend(["--zeek-dir", str(target)])
        facts["has_non_ioc_input"] = True
        facts["has_zeek_dir"] = True
    facts["has_non_ioc_input"] = facts["has_non_ioc_input"] or bool(pcap_paths or eve_paths)
    return argv, [], facts


def _split_ioc_items(text: str) -> list[str]:
    return [item for item in re.split(r"[\s,;]+", text or "") if item and not item.startswith("#")]


def _build_argv(
    *,
    job_id: str,
    mode: str,
    full: bool,
    risk_model: str,
    payload: dict[str, Any],
    file_args: list[str],
    allow_text: str,
    manual_iocs: list[str],
    has_ioc_file: bool,
    workdir: Path,
    providers: list[str] | None = None,
) -> list[str]:
    argv = [f"--{mode}", "--risk-model", risk_model]
    if mode == "demo" and payload.get("demo_malware"):
        argv.append("--demo-malware")
    if payload.get("related_pass"):
        argv.append("--related-pass")
    if full:
        argv.append("--full")
    if payload.get("deep"):
        argv.append("--deep")
    if payload.get("allow_full_urls"):
        argv.append("--allow-full-urls")
    if payload.get("allow_file_hashes", True):
        argv.append("--allow-file-hashes")
    else:
        argv.append("--deny-file-hashes")
    if mode == "live" and payload.get("notify"):
        argv.append("--notify")
    if mode == "live" and payload.get("notify_all"):
        argv.append("--notify-all")
    if providers is not None:
        argv.extend(["--providers", ",".join(providers)])

    argv.extend(file_args)
    for ioc in manual_iocs:
        argv.extend(["--ioc", ioc])
    if mode == "live":
        if has_ioc_file:
            argv.append("--allow-manual-file")
        allow_path = workdir / "workspace" / "profiles" / "web_allowlist.txt"
        allow_path.parent.mkdir(parents=True, exist_ok=True)
        if allow_text.strip():
            allow_path.write_text(allow_text, encoding="utf-8")
            argv.extend(["--allowlist", str(allow_path.resolve())])

    argv.extend(["--workdir", str(workdir.resolve())])
    argv.extend(["--output", str(workdir / "workspace" / "reports" / job_id)])
    return argv


def prepare_payload(
    payload: dict[str, Any],
    workdir: Path,
    *,
    job_id: str | None = None,
) -> PreparedRun:
    """Validate a logical request and build the matching CLI argv.

    The returned ``errors`` are user-facing and must prevent execution; warnings
    do not block the job but are shown by the UI/log.
    """
    workdir = Path(workdir).resolve()
    errors: list[str] = []
    warnings: list[str] = []

    mode = str(payload.get("mode", "demo"))
    if mode not in MODES:
        errors.append("Недопустимый режим: ожидается demo, offline или live")
    risk_model = str(payload.get("risk_model") or "baseline_v1")
    if risk_model not in RISK_MODELS:
        errors.append("Недопустимая модель риска: baseline_v1 или multi_v1")
    full = bool(payload.get("full", False))
    job_id = job_id or f"web-{uuid.uuid4().hex[:8]}"

    raw_files = payload.get("files", [])
    if raw_files is None:
        raw_files = []
    if not isinstance(raw_files, list):
        errors.append("files должен быть списком имён файлов")
        raw_files = []
    file_kind = str(payload.get("file_kind") or "auto")
    if file_kind not in FILE_KINDS:
        errors.append("Недопустимый тип файла")

    iocs_text = payload.get("iocs", "")
    allow_text = payload.get("allowlist", "")
    if not isinstance(iocs_text, str):
        errors.append("iocs должен быть текстом")
        iocs_text = ""
    if not isinstance(allow_text, str):
        errors.append("allowlist должен быть текстом")
        allow_text = ""

    ioc_items = _split_ioc_items(iocs_text)
    parsed_manual = parse_manual_iocs(ioc_items)
    if ioc_items and not parsed_manual.iocs:
        errors.append(
            "В поле IOC нет ни одного корректного индикатора. Укажите IP, домен, URL "
            "или хеш MD5/SHA1/SHA256; пути к файлам не являются IOC."
        )
    elif parsed_manual.errors:
        warnings.append(f"Пропущено строк в поле IOC: {len(parsed_manual.errors)}")

    allow_items = _split_ioc_items(allow_text)
    parsed_allow = parse_manual_iocs(allow_items)
    if allow_items and not parsed_allow.iocs:
        errors.append("В allowlist нет ни одного корректного индикатора")
    elif parsed_allow.errors:
        errors.append("В allowlist есть некорректные индикаторы")

    raw_providers = payload.get("providers")
    selected_providers: list[str] | None = None
    if raw_providers is not None:
        if not isinstance(raw_providers, list):
            errors.append("providers должен быть списком имён провайдеров")
        else:
            names = [str(p).strip() for p in raw_providers if str(p).strip()]
            unknown = [p for p in names if p not in ALL_PROVIDERS]
            if unknown:
                errors.append(f"Неизвестные провайдеры: {', '.join(unknown)}")
            else:
                selected_providers = list(dict.fromkeys(names))
                if mode == "live" and not selected_providers:
                    errors.append("Для LIVE выберите хотя бы один TI-провайдер")

    try:
        file_args, file_warnings, facts = _prepare_file_args(workdir, raw_files, file_kind, job_id)
    except ValueError as exc:
        file_args, file_warnings = [], []
        facts = {
            "has_input": False,
            "has_ioc_file": False,
            "has_non_ioc_input": False,
            "has_zeek_dir": False,
        }
        errors.append(str(exc))
    warnings.extend(file_warnings)

    if mode == "demo" and (raw_files or ioc_items or allow_items):
        warnings.append("В режиме DEMO файлы и ручные IOC не используются")
        file_args, file_warnings = [], []
        facts = {
            "has_input": False,
            "has_ioc_file": False,
            "has_non_ioc_input": False,
            "has_zeek_dir": False,
        }
    facts.update(
        {
            "has_manual_ioc": bool(parsed_manual.iocs),
            "has_allowlist": bool(parsed_allow.iocs),
        }
    )
    has_input = bool(raw_files) or bool(parsed_manual.iocs)
    if mode in {"offline", "live"} and not has_input:
        errors.append("Нужно выбрать хотя бы один файл или ввести IOC")
    if mode == "live":
        authorized = bool(allow_items) or bool(parsed_manual.iocs) or facts["has_ioc_file"]
        if not authorized:
            errors.append(
                "LIVE требует allowlist, ручной IOC или файл списка IOC (--allow-manual-file)"
            )
    if mode != "live" and (payload.get("notify") or payload.get("notify_all")):
        warnings.append("Telegram-уведомления применяются только в LIVE")
    if mode != "demo" and payload.get("demo_malware"):
        errors.append("demo_malware доступен только в DEMO")

    if errors:
        return PreparedRun(
            job_id=job_id,
            mode=mode,
            full=full,
            argv=[],
            warnings=warnings,
            errors=errors,
            facts=facts,
        )

    argv = _build_argv(
        job_id=job_id,
        mode=mode,
        full=full,
        risk_model=risk_model,
        payload=payload,
        file_args=file_args,
        allow_text=allow_text,
        manual_iocs=[ioc.value for ioc in parsed_manual.iocs],
        has_ioc_file=bool(facts.get("has_ioc_file")),
        workdir=workdir,
        providers=selected_providers,
    )
    return PreparedRun(
        job_id=job_id,
        mode=mode,
        full=full,
        argv=argv,
        warnings=warnings,
        errors=[],
        facts=facts,
    )
