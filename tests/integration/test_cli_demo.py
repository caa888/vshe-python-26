from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
from defusedxml import ElementTree as ET
from PIL import Image
from tests.conftest import MockTransport
from tmh import cli
from tmh.adapters.telegram import TelegramNotifier
from tmh.domain.models import IOC, Finding, IOCOrigin, IOCType, Mode
from tmh.reporting.atomic import file_sha256


def test_cli_help_and_no_args(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    assert "usage:" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0


def test_cli_config_errors(tmp_path: Path) -> None:
    assert cli.main(["--demo", "--medium-risk", "80", "--high-risk", "50"]) == 2
    assert cli.main(["--demo", "--config", str(tmp_path / "missing.json")]) == 2
    assert cli.main(["--live"]) == 2
    assert cli.main(["--live", "--logs", "examples/eve.json"]) == 2
    assert cli.main(["--live", "--ioc-file", "examples/ioc.txt"]) == 2


def test_full_demo_end_to_end(tmp_path: Path) -> None:
    out = tmp_path / "demo"
    rc = cli.main(
        [
            "--demo",
            "--full",
            "--risk-model",
            "multi_v1",
            "--ioc-file",
            "examples/ioc.txt",
            "--output",
            str(out),
        ]
    )
    assert rc == 0

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["mode"] == "demo"
    assert manifest["status"] == "partial"
    assert manifest["counters"]["anomalies_total"] == 1
    for art in manifest["artifacts"]:
        if art["status"] == "generated" and art["path"] != "assets":
            target = out / art["path"]
            assert target.is_file(), art["path"]
            assert file_sha256(target) == art["sha256"]

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    by_id = {f["ioc"]["id"]: f for f in report["findings"]}
    assert by_id["ip:203.0.113.10"]["risk"]["score"] == 85
    assert by_id["ip:203.0.113.10"]["risk"]["level"] == "critical"
    assert by_id["ip:198.51.100.20"]["risk"]["score"] == 56
    assert by_id["ip:198.51.100.44"]["risk"]["score"] == 25
    sha256_id = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert by_id[sha256_id]["risk"]["score"] == 55
    assert by_id[sha256_id]["risk"]["level"] == "high"
    assert by_id["domain:update-sync.example.com"]["anomaly_count"] == 1
    assert by_id["ip:192.0.2.50"]["risk"]["assessment_state"] == "insufficient"
    assert by_id["ip:192.0.2.50"]["risk"]["score"] == 0

    raw_csv = (out / "report.csv").read_text(encoding="utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(raw_csv)))
    csv_by_id = {f"{r['ioc_type']}:{r['ioc_value']}": r for r in rows}
    assert int(csv_by_id["ip:203.0.113.10"]["risk_score"]) == 85
    assert csv_by_id["ip:192.0.2.50"]["assessment_state"] == "insufficient"

    for png in (
        "charts/top_indicators.png",
        "charts/risk_levels.png",
        "network/threat_map.png",
        "geo/global_map.png",
    ):
        assert (out / png).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    gif = Image.open(out / "timeline/timelapse.gif")
    assert gif.format == "GIF" and getattr(gif, "is_animated", False)
    ET.parse(out / "network/network.svg")
    ET.parse(out / "network/network.drawio")

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html
    assert "connect-src 'none'" in html
    assert 'src="http' not in html
    assert "fetch(" not in html
    assert "TMH — Отчёт" in html
    assert "Событий из логов: 75" in html
    assert 'class="skip-link"' in html
    assert "Все интеграции в этом запуске" in html


def test_baseline_model_and_format_json(tmp_path: Path) -> None:
    out = tmp_path / "p0"
    rc = cli.main(
        ["--demo", "--risk-model", "baseline_v1", "--format", "json", "--output", str(out)]
    )
    assert rc == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["risk_model"] == "baseline_v1"
    by_id = {f["ioc"]["id"]: f for f in report["findings"]}
    assert by_id["ip:203.0.113.10"]["risk"]["score"] == 100
    assert by_id["ip:198.51.100.20"]["risk"]["score"] == 68
    assert not (out / "report.csv").exists()


def _findings(report: dict) -> dict[str, dict]:
    return {f["ioc"]["id"]: f for f in report["findings"]}


def test_demo_reproducible_scores_counts_and_timeline(tmp_path: Path) -> None:
    runs = []
    for idx in range(2):
        out = tmp_path / f"run{idx}"
        rc = cli.main(["--demo", "--timeline", "--format", "json", "--output", str(out)])
        assert rc == 0
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        timeline = json.loads((out / "timeline" / "events.json").read_text(encoding="utf-8"))
        runs.append((manifest, report, timeline))

    assert runs[0][0]["counters"] == runs[1][0]["counters"]
    findings1 = _findings(runs[0][1])
    findings2 = _findings(runs[1][1])
    assert findings1.keys() == findings2.keys()
    for ioc_id, f1 in findings1.items():
        f2 = findings2[ioc_id]
        assert f1["risk"]["score"] == f2["risk"]["score"]
        assert f1["risk"]["level"] == f2["risk"]["level"]
    items1 = runs[0][2]["items"]
    items2 = runs[1][2]["items"]
    assert len(items1) == len(items2)
    assert [(i["kind"], i["id"]) for i in items1] == [(i["kind"], i["id"]) for i in items2]


def test_optional_renderer_failure_keeps_base_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("render boom")

    monkeypatch.setattr("tmh.reporting.exporter.plot_sources", _boom)
    out = tmp_path / "partial"
    rc = cli.main(["--demo", "--output", str(out)])
    assert rc == 0
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "partial"
    assert (out / "report.json").is_file()
    assert (out / "charts/top_indicators.png").is_file()


def test_empty_eve_returns_exit_3_with_diagnostic(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    out = tmp_path / "diag"
    rc = cli.main(["--offline", "--logs", str(empty), "--output", str(out)])
    assert rc == 3
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert any("пуст" in r for r in manifest["reasons"])


def test_telegram_notifier_mock_and_dedup() -> None:
    transport = MockTransport()
    notifier = TelegramNotifier(bot_token="123456:secret-token", chat_id="42", transport=transport)
    finding = Finding(ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED))
    demo_res = notifier.send_finding(
        finding, case_id="c-demo", mode=Mode.DEMO, notify_enabled=True, telegram_enabled=True
    )
    assert demo_res.simulated is True and transport.calls == []

    transport.push(200, {"ok": True, "result": {"message_id": 7}})
    live_res = notifier.send_finding(
        finding, case_id="c1", mode=Mode.LIVE, notify_enabled=True, telegram_enabled=True
    )
    assert live_res.status == "sent" and live_res.message_id == 7
    body = transport.calls[0]["json"]
    assert "8[.]8[.]8[.]8" in body["text"]

    dup = notifier.send_finding(
        finding, case_id="c1", mode=Mode.LIVE, notify_enabled=True, telegram_enabled=True
    )
    assert dup.status == "deduplicated" and len(transport.calls) == 1
