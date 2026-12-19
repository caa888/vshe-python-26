from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path

import pytest
from tmh import cli
from tmh.domain.risk import PROVIDER_CATALOG
from tmh.web.server import TMHWebServer


def test_web_page_has_onboarding_progress_and_api_contract(tmp_path: Path) -> None:
    token = "test-page-token-1234567890"
    server = TMHWebServer(("127.0.0.1", 0), token=token, workdir=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}", "X-TMH-Token": token})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        conn.close()
        assert resp.status == 200
        for marker in (
            'id="onboarding"',
            'id="btn-next"',
            "Threat Monitor &amp; Hunter",
            'id="run-overlay"',
            'id="run-progress"',
            "Анализ выполняется",
            "Начать работу",
            "Запустить DEMO",
            "python main.py --demo",
            "Vulners",
            'id="wizard-toggle"',
            'id="wizard-step-1"',
            'id="wizard-step-2"',
            'name="scenario"',
            'id="keys-status"',
            'id="provider-grid"',
            'id="ti-integrations-block"',
            'id="offline-sources-info"',
            "Kaspersky OpenTIP",
            "ThreatFox",
            "Что проверить сейчас",
            "Какие находки из логов разрешено отправлять в API",
        ):
            assert marker in body, marker
        assert "matrix-canvas" not in body
    finally:
        server.shutdown()
        server.server_close()


def test_web_info_reports_key_presence_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_names = [item["env_key"] for item in PROVIDER_CATALOG] + [
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_CHAT_ID",
    ]
    for name in env_names:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text(
        "VT_API_KEY=vt-secret-value-123456\nVULNERS_API_KEY=vulners-secret-value-789\n",
        encoding="utf-8",
    )
    token = "test-info-token-1234567890"
    server = TMHWebServer(("127.0.0.1", 0), token=token, workdir=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "GET", "/api/info", headers={"Host": f"127.0.0.1:{port}", "X-TMH-Token": token}
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        assert resp.status == 200
        data = json.loads(raw)
        assert len(data["catalog"]) == 7
        assert data["keys"]["virustotal"] is True
        assert data["keys"]["vulners"] is True
        assert data["keys"]["opentip"] is False
        assert data["keys"]["urlscan"] is False
        assert data["keys"]["hybrid_analysis"] is False
        assert data["keys"]["otx"] is False
        assert data["keys"]["threatfox"] is False
        assert data["keys"]["telegram"] is False
        assert "vt-secret-value-123456" not in raw
        assert "vulners-secret-value-789" not in raw
    finally:
        server.shutdown()
        server.server_close()


def test_web_demo_payload_includes_malware_flag(tmp_path: Path) -> None:
    from tmh.web.server import WebJob, _build_argv

    job = WebJob(id="web-malware", mode="demo", full=False)
    argv = _build_argv(
        job,
        {"mode": "demo", "demo_malware": True, "risk_model": "baseline_v1"},
        tmp_path,
    )
    assert "--demo-malware" in argv
    assert argv[0] == "--demo"


def test_workdir_without_config_uses_defaults(tmp_path: Path) -> None:
    out = tmp_path / "out"
    rc = cli.main(["--workdir", str(tmp_path), "--demo", "--output", str(out)])
    assert rc == 0
    assert (out / "report.json").is_file()
    assert (out / "charts" / "top_indicators.png").is_file()


def test_web_server_auth_run_and_path_safety(tmp_path: Path) -> None:
    token = "test-session-token-1234567890"
    server = TMHWebServer(("127.0.0.1", 0), token=token, workdir=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])

    def request(
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        auth: bool = True,
        host: str = "127.0.0.1",
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        hdrs = {"Host": f"{host}:{port}"}
        if auth:
            hdrs["X-TMH-Token"] = token
        if method == "POST":
            hdrs["X-Requested-With"] = "XMLHttpRequest"
        hdrs.update(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        result = (resp.status, dict(resp.getheaders()), data)
        conn.close()
        return result

    try:
        status, _, _ = request("GET", "/api/jobs", auth=False)
        assert status == 401

        status, _, _ = request("GET", "/?token=wrong", auth=False)
        assert status == 403

        status, hdrs, _ = request("GET", f"/?token={token}", auth=False)
        assert status == 303
        assert "HttpOnly" in hdrs.get("Set-Cookie", "")

        status, _, _ = request("GET", "/api/jobs", host="evil.example.com")
        assert status == 403

        status, hdrs, body = request("GET", "/")
        assert status == 200
        assert "Content-Security-Policy" in hdrs
        assert b"Threat Monitor" in body

        status, _, _ = request("POST", "/api/upload?name=../evil.json", body=b"{}")
        assert status == 400

        status, _, body = request(
            "POST",
            "/api/upload?name=sample_ioc.txt",
            body=b"8.8.8.8\n",
        )
        assert status == 200
        assert (tmp_path / "workspace" / "input" / "sample_ioc.txt").is_file()

        # LIVE без allowlist и без разрешения на файл IOC должен быть отклонён до запуска
        status, _, bad_body = request(
            "POST",
            "/api/run",
            body=json.dumps(
                {
                    "mode": "live",
                    "files": ["sample_ioc.txt"],
                    "file_kind": "eve",
                    "allowlist": "",
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert status == 400
        assert "LIVE" in json.loads(bad_body)["error"]

        # Список только из путей к файлам отклоняется сразу с понятной ошибкой HTTP 400
        st_bad, _, bad_body = request(
            "POST",
            "/api/run",
            body=json.dumps(
                {"mode": "offline", "iocs": "/opt/trueconf/a.php\n/usr/lib/libmlzma.so.5"}
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert st_bad == 400
        assert "нет ни одного корректного индикатора" in json.loads(bad_body)["error"]

        # Смешанный список (пути + дубли IP) пропускает пути с предупреждением и обрабатывает IP
        from tmh.web.server import WebJob, _build_argv

        mixed_job = WebJob(id="web-testargv", mode="live", full=False)
        argv = _build_argv(
            mixed_job,
            {
                "mode": "live",
                "iocs": "/opt/trueconf/a.php\n8.8.8.8, 1.1.1.1\n8.8.8.8\n/usr/lib/libmlzma.so.5",
                "allowlist": "",
            },
            tmp_path,
        )
        assert "--allowlist" not in argv
        assert argv.count("--ioc") == 2
        assert len(mixed_job.warnings) == 1
        assert "Пропущено строк в поле IOC: 2" in mixed_job.warnings[0]

        st_mix, _, _ = request(
            "POST",
            "/api/run",
            body=json.dumps(
                {"mode": "offline", "iocs": "/opt/trueconf/a.php\n8.8.8.8\n1.1.1.1\n8.8.8.8"}
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert st_mix == 202
        for _ in range(100):
            jobs = json.loads(request("GET", "/api/jobs")[2])["jobs"]
            mix_res = jobs[-1]
            if mix_res["status"] not in {"queued", "running"}:
                break
            time.sleep(0.1)
        assert mix_res["status"] == "completed"
        assert "Пропущено строк в поле IOC: 1" in mix_res["message"]

        status, _, _ = request(
            "POST",
            "/api/run",
            body=json.dumps({"mode": "demo", "full": False, "risk_model": "baseline_v1"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert status == 202
        demo_job = None
        for _ in range(300):
            jobs = json.loads(request("GET", "/api/jobs")[2])["jobs"]
            demo_job = next(j for j in jobs if j["mode"] == "demo")
            if demo_job["status"] not in {"queued", "running"}:
                break
            time.sleep(0.1)
        assert demo_job is not None
        assert demo_job["status"] == "completed", demo_job
        assert demo_job["report_url"]

        status, _, report_body = request("GET", demo_job["report_url"])
        assert status == 200
        assert b"TMH" in report_body

        status, _, _ = request("GET", "/reports/../../etc/passwd")
        assert status == 404
        status, _, _ = request("GET", "/reports/web-xxx/run-yyy/..%2F..%2Fconfig.json")
        assert status == 404
    finally:
        server.shutdown()
        server.server_close()
