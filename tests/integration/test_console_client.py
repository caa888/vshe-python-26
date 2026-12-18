from __future__ import annotations

import threading
from pathlib import Path

from tmh import cli
from tmh.console_client import ConsoleClient
from tmh.web.server import TMHWebServer


def test_console_client_local_status_reports_and_demo(tmp_path: Path, capsys: object) -> None:
    rc = cli.main(["--workdir", str(tmp_path), "--client", "status"])
    assert rc == 0

    rc = cli.main(["--workdir", str(tmp_path), "--client", "reports"])
    assert rc == 0

    rc = cli.main(["--workdir", str(tmp_path), "--client", "demo"])
    assert rc == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "203[.]0[.]113[.]10" in out
    assert "critical" in out
    assert "HTML-отчёт:" in out

    rc = cli.main(["--workdir", str(tmp_path), "--client", "reports"])
    assert rc == 0
    out2 = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "demo" in out2
    assert "baseline_v1" in out2


def test_console_client_non_tty_does_not_block(tmp_path: Path) -> None:
    assert cli.main(["--workdir", str(tmp_path), "--console"]) == 0


def test_console_client_against_web_server(tmp_path: Path, capsys: object) -> None:
    token = "console-client-secret-token-999"
    server = TMHWebServer(("127.0.0.1", 0), token=token, workdir=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])
    url = f"http://127.0.0.1:{port}"
    try:
        rc = cli.main(["--client", "status", "--server", url, "--token", token])
        assert rc == 0
        out = capsys.readouterr().out  # type: ignore[attr-defined]
        assert '"transport": "web"' in out
        assert token not in out

        rc = cli.main(
            ["--client", "demo", "--server", url, "--token", token, "--risk-model", "baseline_v1"]
        )
        assert rc == 0
        out2 = capsys.readouterr().out  # type: ignore[attr-defined]
        assert "report.html" in out2
        assert token not in out2

        rc = cli.main(["--client", "reports", "--server", url, "--token", token])
        assert rc == 0
        out3 = capsys.readouterr().out  # type: ignore[attr-defined]
        assert "demo" in out3
        assert "Отчётов пока нет" not in out3

        rc = cli.main(["--client", "status", "--server", url, "--token", "wrong-token"])
        assert rc == 2
    finally:
        server.shutdown()
        server.server_close()


def test_console_client_table_colors_disabled_without_tty(tmp_path: Path) -> None:
    client = ConsoleClient.create(workdir=tmp_path)
    assert client.use_color is False
    client._print_findings_table(
        [
            {
                "ioc": {"id": "ip:203.0.113.10"},
                "alert_count": 2,
                "anomaly_count": 0,
                "risk": {
                    "score": 30,
                    "level": "medium",
                    "assessment_state": "complete",
                    "coverage": {"scoring_informative": 1, "scoring_applicable": 1},
                },
            }
        ]
    )


def test_console_local_manual_uses_shared_validation_and_builder(
    tmp_path: Path, capsys: object
) -> None:
    client = ConsoleClient.create(workdir=tmp_path)
    rc = client.run_local_payload(
        {"mode": "offline", "iocs": "8.8.8.8", "risk_model": "baseline_v1"}
    )
    assert rc == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "HTML-отчёт:" in out

    rc = client.run_local_payload({"mode": "offline", "iocs": "/etc/passwd"})
    assert rc == 2
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "Проверка полей не пройдена" in out
