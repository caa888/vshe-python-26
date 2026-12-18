from __future__ import annotations

import http.client
import json
import os
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tmh import __version__
from tmh.console_tui import render_menu, render_reports, render_status
from tmh.console_tui import run_sampler as run_sampler_loop
from tmh.domain.validation import defang
from tmh.settings import Secrets

LEVEL_COLORS = {
    "critical": "\033[91m",
    "high": "\033[93m",
    "medium": "\033[33m",
    "low": "\033[92m",
}
RESET = "\033[0m"
DIM = "\033[2m"


@dataclass
class ConsoleClient:
    workdir: Path
    server_url: str | None = None
    token: str = ""
    use_color: bool = False

    @classmethod
    def create(
        cls,
        *,
        workdir: Path | None = None,
        server_url: str | None = None,
        token: str = "",
    ) -> ConsoleClient:
        resolved_token = token or os.environ.get("TMH_WEB_TOKEN", "")
        if not resolved_token and server_url:
            parsed = urlsplit(server_url)
            if parsed.query:
                from urllib.parse import parse_qs

                resolved_token = parse_qs(parsed.query).get("token", [""])[0]
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        return cls(
            workdir=(workdir or Path.cwd()).resolve(),
            server_url=server_url.rstrip("/") if server_url else None,
            token=resolved_token,
            use_color=color,
        )

    def _paint(self, text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if self.use_color else text

    def _http(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        if not self.server_url:
            raise RuntimeError("server_url не задан")
        parsed = urlsplit(self.server_url)
        conn_cls = (
            http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        )
        conn = conn_cls(parsed.hostname or "127.0.0.1", parsed.port, timeout=20)
        headers = {
            "Host": parsed.netloc,
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
        }
        if self.token:
            headers["X-TMH-Token"] = self.token
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            data = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, data
        finally:
            conn.close()

    def status(self) -> dict[str, Any]:
        if self.server_url:
            st, data = self._http("GET", "/api/info")
            if st != 200:
                raise RuntimeError(data.get("error", f"HTTP {st}"))
            _, jobs_data = self._http("GET", "/api/jobs")
            data["jobs"] = jobs_data.get("jobs", [])
            data["transport"] = "web"
            return data
        secrets = Secrets.from_env(self.workdir / ".env")
        key_names = (
            "VT_API_KEY",
            "URLSCAN_API_KEY",
            "OPENTIP_API_KEY",
            "HYBRID_API_KEY",
            "OTX_API_KEY",
            "THREATFOX_AUTH_KEY",
            "TELEGRAM_BOT_TOKEN",
        )
        configured = [name for name in key_names if secrets.has(name)]
        input_dir = self.workdir / "workspace" / "input"
        input_files = (
            [p.name for p in sorted(input_dir.iterdir()) if p.is_file()]
            if input_dir.is_dir()
            else []
        )
        return {
            "version": __version__,
            "workdir": "local",
            "transport": "local",
            "configured_keys": configured,
            "input_files": input_files,
            "reports_count": len(self.list_reports()),
        }

    def list_reports(self, limit: int = 20) -> list[dict[str, Any]]:
        if self.server_url:
            st, data = self._http("GET", "/api/reports")
            if st != 200:
                raise RuntimeError(data.get("error", f"HTTP {st}"))
            return list(data.get("reports", []))[:limit]
        reports_root = self.workdir / "workspace" / "reports"
        if not reports_root.is_dir():
            return []
        result: list[dict[str, Any]] = []
        manifests = sorted(
            reports_root.glob("**/manifest.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        web_manifests: list[Path] = []
        for path in [*manifests, *web_manifests][:limit]:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                rel = path.parent.resolve()
                try:
                    stored = str(rel.relative_to(self.workdir.resolve()))
                except ValueError:
                    stored = rel.name
                result.append(
                    {
                        "case_id": data.get("case_id", path.parent.name),
                        "run_id": data.get("run_id", ""),
                        "mode": data.get("mode", "unknown"),
                        "status": data.get("status", "unknown"),
                        "iocs": data.get("counters", {}).get("iocs_total", 0),
                        "risk_model": data.get("tool_versions", {}).get("risk_model", "—"),
                        "path": stored,
                    }
                )
            except (OSError, ValueError):
                continue
        return result

    def show_report(self, report_dir: Path) -> int:
        path = Path(report_dir)
        if not path.is_absolute():
            path = self.workdir / path
        report_json = path / "report.json"
        if not report_json.is_file():
            print("Файл отчёта не найден")
            return 3
        data = json.loads(report_json.read_text(encoding="utf-8"))
        print(
            f"\nКейс {data.get('case_id')} | режим: {data.get('mode')} | "
            f"модель: {data.get('risk_model')}"
        )
        self._print_findings_table(data.get("findings", []))
        html = path / "report.html"
        if html.is_file():
            print("\nHTML-отчёт: report.html")
        return 0

    def _print_findings_table(self, findings: list[dict[str, Any]]) -> None:
        if not findings:
            print("Подозрительных IOC не найдено.")
            return
        header = f"{'IOC':<42} {'Alerts':>6} {'Аном':>5} {'Score':>6} {'Уровень':<10} {'Состояние':<13} {'Полнота'}"
        print(header)
        print("-" * len(header))
        for f in findings:
            ioc_id = defang(f["ioc"]["id"])
            if len(ioc_id) > 41:
                ioc_id = ioc_id[:38] + "..."
            risk = f.get("risk") or {}
            level = risk.get("level", "n/a")
            cov = risk.get("coverage") or {}
            level_str = self._paint(f"{level:<10}", LEVEL_COLORS.get(level, ""))
            state = risk.get("assessment_state", "n/a")
            state_str = (
                self._paint(f"{state:<13}", "\033[91m")
                if state == "insufficient"
                else f"{state:<13}"
            )
            scoring = f"{cov.get('scoring_informative', 0)}/{cov.get('scoring_applicable', 0)}"
            print(
                f"{ioc_id:<42} {f.get('alert_count', 0):>6} {f.get('anomaly_count', 0):>5} "
                f"{risk.get('score', 0):>6} {level_str} {state_str} {scoring}"
            )

    def run_remote_and_wait(
        self, payload: dict[str, Any], *, poll_seconds: float = 0.5, timeout: float = 600.0
    ) -> int:
        st, data = self._http("POST", "/api/run", payload)
        if st == 401 or st == 403:
            print("Ошибка доступа к веб-серверу: проверьте --token / TMH_WEB_TOKEN")
            return 2
        if st == 409:
            print(f"Сервер занят: {data.get('error')}")
            return 2
        if st != 202:
            print(f"Ошибка запуска ({st}): {data.get('error', data)}")
            return 2
        job_id = data["job_id"]
        print(f"Задача {job_id} запущена на {self.server_url}…")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _, jobs_data = self._http("GET", "/api/jobs")
            job = next((j for j in jobs_data.get("jobs", []) if j["id"] == job_id), None)
            if job and job["status"] not in {"queued", "running"}:
                if job["status"] == "completed":
                    base = job["report_url"].removesuffix("/report.html")
                    print(f"Готово: {self.server_url}{base}/report.html")
                    return 0
                print(f"Задача завершилась с ошибкой: {job['message']}")
                return int(job.get("return_code") or 3)
            time.sleep(poll_seconds)
        print("Превышено время ожидания задачи")
        return 3

    def run_local_payload(self, payload: dict[str, Any]) -> int:
        """Run a logical request locally through the same builder as the web UI."""
        from tmh import cli
        from tmh.web.payload import prepare_payload

        prepared = prepare_payload(payload, self.workdir, job_id=f"console-{uuid.uuid4().hex[:8]}")
        if prepared.errors:
            print("Проверка полей не пройдена:")
            for message in prepared.errors:
                print(f"  - {message}")
            return 2
        for warning in prepared.warnings:
            print(f"Внимание: {warning}")

        args = cli.build_parser().parse_args(prepared.argv)
        captured: dict[str, Any] = {}

        def on_complete(_case: Any, out_dir: Path, _manifest: dict[str, Any]) -> None:
            captured["dir"] = out_dir

        rc = cli.run_analysis(args, on_complete=on_complete)
        if "dir" in captured:
            self.show_report(captured["dir"])
        return rc

    def run_local_demo(self, *, full: bool = False, risk_model: str = "baseline_v1") -> int:
        return self.run_local_payload({"mode": "demo", "full": full, "risk_model": risk_model})

    def _run_quick_demo(self) -> int:
        if self.server_url:
            return self.run_remote_and_wait(
                {"mode": "demo", "full": False, "risk_model": "baseline_v1"}
            )
        return self.run_local_payload({"mode": "demo", "full": False, "risk_model": "baseline_v1"})

    def _sampler_actions(
        self, *, include_demo: bool
    ) -> tuple[dict[str, Callable[[], int]], dict[str, float]]:
        actions: dict[str, Callable[[], int]] = {
            "status": lambda: (print(render_status(self.status())), 0)[1],
            "reports": lambda: (print(render_reports(self.list_reports())), 0)[1],
        }
        weights: dict[str, float] = {"status": 5.0, "reports": 3.0}
        if include_demo:
            actions["demo"] = self._run_quick_demo
            weights["demo"] = 2.0
        return actions, weights

    def run_sampler(
        self,
        steps: int,
        *,
        seed: int | None = None,
        delay: float = 0.0,
        include_demo: bool = False,
    ) -> int:
        actions, weights = self._sampler_actions(include_demo=include_demo)
        return run_sampler_loop(steps, actions, weights, seed=seed, delay=delay, out=sys.stdout)

    def interactive(self) -> int:
        if not sys.stdin.isatty():
            print(
                "Интерактивная консоль требует TTY. Используйте команды:\n"
                "  tmh --client status|reports|demo [--server URL --token «redacted-secret»]\n"
                "  tmh --console --console-sampler 5\n"
                "  tmh --demo | --offline --logs ... | --live --ioc ... --allowlist ..."
            )
            return 0
        while True:
            st = self.status()
            print()
            print(render_status(st))
            print(render_menu())
            try:
                choice = input("Выбор [0-6]: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if choice in {"0", "q", "quit", "exit"}:
                return 0
            try:
                if choice == "1":
                    self._do_demo(full=False)
                elif choice == "2":
                    self._do_demo(full=True)
                elif choice == "3":
                    self._do_manual_ioc()
                elif choice == "4":
                    self._do_reports_menu()
                elif choice == "5":
                    print(render_status(st))
                    if st["transport"] != "web":
                        keys = ", ".join(st["configured_keys"]) or "не заданы"
                        print(f"Ключи: {keys}")
                elif choice == "6":
                    raw = input("Сколько выборов? [3]: ").strip()
                    try:
                        steps = int(raw or 3)
                    except ValueError:
                        print("Нужно целое число")
                        continue
                    if steps < 1:
                        print("Нужно число больше или равно 1")
                        continue
                    if self.run_sampler(steps) != 0:
                        print("Sampler завершился с ошибками")
                else:
                    print("Неизвестный пункт меню")
            except (EOFError, KeyboardInterrupt):
                print("\nОперация отменена")

    def _ask_yes(self, prompt: str, default: bool = False) -> bool:
        raw = input(prompt).strip().lower()
        if not raw:
            return default
        return raw in {"y", "yes", "д", "да"}

    def _do_demo(self, *, full: bool) -> None:
        model = (
            input("Модель [baseline_v1/multi_v1] (Enter — baseline_v1): ").strip() or "baseline_v1"
        )
        if model not in {"baseline_v1", "multi_v1"}:
            print("Неизвестная модель")
            return
        payload = {
            "mode": "demo",
            "full": full,
            "risk_model": model,
            "demo_malware": self._ask_yes(
                "Добавить Python-образец и проверить Suricata (--demo-malware)? [y/N]: "
            ),
        }
        if self.server_url:
            rc = self.run_remote_and_wait(payload)
            if rc == 0:
                self._do_reports_menu(show_latest=True)
        else:
            if self.run_local_payload(payload) == 0:
                self._do_reports_menu(show_latest=True)

    def _do_manual_ioc(self) -> None:
        raw = input("Введите IOC (IP/домен/URL/хеш): ").strip()
        if not raw:
            return
        mode = "offline"
        allowlist = ""
        if not self.server_url:
            secrets = Secrets.from_env(self.workdir / ".env")
            if secrets.has("VT_API_KEY"):
                ans = input("Выполнить LIVE-запрос к VirusTotal? [y/N]: ").strip().lower()
                if ans in {"y", "yes", "д", "да"}:
                    mode = "live"
                    allowlist = raw
        model = (
            input("Модель [baseline_v1/multi_v1] (Enter — baseline_v1): ").strip() or "baseline_v1"
        )
        if model not in {"baseline_v1", "multi_v1"}:
            print("Неизвестная модель")
            return
        full = self._ask_yes("Полный отчёт (--full)? [y/N]: ")
        deep = self._ask_yes("Глубокий контекст (--deep)? [y/N]: ")
        related = self._ask_yes("Повторный цикл по связанным IOC (--related-pass)? [y/N]: ")
        notify = mode == "live" and self._ask_yes("Telegram-уведомления? [y/N]: ", False)
        notify_all = notify and self._ask_yes(
            "Telegram для всех уровней (--notify-all)? [y/N]: ", False
        )
        file_name = input(
            "Файл в workspace/input (EVE/PCAP/Zeek/IOC, Enter — пропустить): "
        ).strip()
        payload: dict[str, Any] = {
            "mode": mode,
            "iocs": raw,
            "allowlist": allowlist,
            "risk_model": model,
            "full": full,
            "deep": deep,
            "related_pass": related,
            "notify": notify,
            "notify_all": notify_all,
            "allow_full_urls": self._ask_yes("Передавать полный URL? [y/N]: ", False),
            "allow_file_hashes": self._ask_yes("Передавать хеши файлов? [Y/n]: ", True),
            "files": [file_name] if file_name else [],
        }
        if self.server_url:
            rc = self.run_remote_and_wait(payload)
            if rc == 0:
                self._do_reports_menu(show_latest=True)
            return
        if self.run_local_payload(payload) == 0:
            self._do_reports_menu(show_latest=True)

    def _do_reports_menu(self, *, show_latest: bool = False) -> None:
        reports = self.list_reports(limit=10)
        if not reports:
            print("Отчётов пока нет")
            return
        print(f"\n{'#':<3} {'Кейс':<36} {'Режим':<8} {'Статус':<9} {'IOC':>4}  Модель")
        for idx, rep in enumerate(reports, start=1):
            print(
                f"{idx:<3} {rep['case_id']:<36} {rep['mode']:<8} {rep['status']:<9} "
                f"{rep['iocs']:>4}  {rep['risk_model']}"
            )
        if show_latest:
            if "path" in reports[0]:
                self.show_report(Path(reports[0]["path"]))
            else:
                print(f"Последний отчёт: {self.server_url}{reports[0]['base_url']}/report.html")
            return
        if self.server_url:
            print(
                f"Откройте отчёт в браузере: {self.server_url}{reports[0]['base_url']}/report.html"
            )
            return
        choice = input("Номер отчёта для просмотра сводки (Enter — выход): ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(reports):
            self.show_report(Path(reports[int(choice) - 1]["path"]))

    def _print_status(self, st: dict[str, Any]) -> None:
        print(f"TMH v{st['version']} | session=local")
        if st["transport"] == "web":
            running = [j for j in st.get("jobs", []) if j["status"] in {"queued", "running"}]
            print(f"Активных задач на сервере: {len(running)}")
        else:
            keys = ", ".join(st["configured_keys"]) or "не заданы"
            print(f"Настроенные ключи (.env): {keys}")
            print(f"Файлов в workspace/input: {len(st['input_files'])}")
            print(f"Отчётов в workspace/reports: {st['reports_count']}")
