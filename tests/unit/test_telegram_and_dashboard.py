from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tmh.adapters.telegram import TelegramNotifier
from tmh.domain.models import (
    IOC,
    ActionStatus,
    ActionType,
    AssessmentState,
    Finding,
    IOCOrigin,
    IOCType,
    Mode,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    Verdict,
)
from tmh.domain.response import plan_actions
from tmh.domain.risk import assess_finding
from tmh.web.server import _report_summary

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


def _finding(origin: IOCOrigin, *, has_local: bool = True, verdict_malicious: int = 0) -> Finding:
    f = Finding(
        ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", origin),
        event_ids=["e1"] if has_local else [],
        alert_count=1 if has_local else 0,
        max_severity=3 if has_local else None,
        provider_results=[
            ProviderResult(
                provider="virustotal",
                ioc_id="ip:8.8.8.8",
                status=ProviderStatus.OK,
                verdict=Verdict.BENIGN,
                details={"last_analysis_stats": {"malicious": verdict_malicious, "suspicious": 0}},
            )
        ],
    )
    f.risk = assess_finding(f, model="baseline_v1", enabled_scoring_providers=("virustotal",))
    return f


def test_manual_low_ioc_notifies_reputation_when_notify_enabled() -> None:
    f = _finding(IOCOrigin.MANUAL, has_local=False)
    assert f.risk is not None and f.risk.level == RiskLevel.LOW
    actions = plan_actions(f, f.risk, planned_at=NOW, notify_allowed=True)
    notify = [a for a in actions if a.type == ActionType.NOTIFY]
    assert len(notify) == 1
    assert notify[0].status == ActionStatus.PLANNED
    assert notify[0].notification_status == "pending"
    assert "репутации" in notify[0].reason


def test_observed_low_ioc_records_explicit_skip_unless_notify_all() -> None:
    f = _finding(IOCOrigin.OBSERVED, has_local=True)
    assert f.risk is not None
    f.risk = type(f.risk)(
        score=4,
        level=RiskLevel.LOW,
        contributions=f.risk.contributions,
        assessment_state=AssessmentState.COMPLETE,
        coverage=f.risk.coverage,
        basis=f.risk.basis,
        model_version=f.risk.model_version,
    )
    skipped = [
        a
        for a in plan_actions(f, f.risk, planned_at=NOW, notify_allowed=True)
        if a.type == ActionType.NOTIFY
    ]
    assert len(skipped) == 1
    assert skipped[0].status == ActionStatus.SKIPPED
    assert skipped[0].notification_status == "skipped_below_threshold"
    assert "--notify-all" in skipped[0].reason

    forced = [
        a
        for a in plan_actions(f, f.risk, planned_at=NOW, notify_allowed=True, notify_all=True)
        if a.type == ActionType.NOTIFY
    ]
    assert forced[0].status == ActionStatus.PLANNED


def test_insufficient_records_explicit_notify_skip() -> None:
    f = _finding(IOCOrigin.MANUAL, has_local=False)
    f.provider_results = []
    f.risk = assess_finding(f, model="baseline_v1", enabled_scoring_providers=("virustotal",))
    assert f.risk is not None and f.risk.assessment_state == AssessmentState.INSUFFICIENT
    actions = plan_actions(f, f.risk, planned_at=NOW, notify_allowed=True)
    notify = [a for a in actions if a.type == ActionType.NOTIFY]
    assert len(notify) == 1
    assert notify[0].notification_status == "skipped_insufficient_data"


def test_telegram_api_error_description_is_surfaced() -> None:
    class FakeResp:
        status_code = 400
        body = json.dumps({"ok": False, "description": "Bad Request: chat not found"}).encode()

        def json(self) -> dict:
            return {"ok": False, "description": "Bad Request: chat not found"}

    class FakeTransport:
        def request(self, *args: object, **kwargs: object) -> FakeResp:
            return FakeResp()

    notifier = TelegramNotifier(bot_token="123:secret", chat_id="-100", transport=FakeTransport())  # type: ignore[arg-type]
    res = notifier.send_finding(
        _finding(IOCOrigin.MANUAL, has_local=False),
        case_id="c1",
        mode=Mode.LIVE,
        notify_enabled=True,
        telegram_enabled=True,
    )
    assert res.status == "failed"
    assert res.error_code == "http_400: Bad Request: chat not found"
    assert "secret" not in (res.error_code or "")


def test_suricata_docker_fallback_uses_absolute_paths_and_no_network(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import subprocess

    from tmh import demo_malware

    pcap = tmp_path / "probe.pcap"
    pcap.write_bytes(b"pcap")
    rules = tmp_path / "local.rules"
    rules.write_text("alert ip any any -> any any (sid:1;)")
    outdir = tmp_path / "out"
    outdir.mkdir()
    (outdir / "eve.json").write_text(
        json.dumps(
            {
                "event_type": "alert",
                "alert": {"signature": "demo", "severity": 1},
                "src_ip": "192.168.8.20",
                "dest_ip": "203.0.113.200",
            }
        )
        + "\n"
    )

    def fake_which(name: str) -> str | None:
        return "/usr/bin/docker" if name == "docker" else None

    captured: dict[str, list[str]] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(demo_malware.shutil, "which", fake_which)
    monkeypatch.setattr(demo_malware.subprocess, "run", fake_run)
    monkeypatch.chdir(tmp_path)

    status, alerts, _ = demo_malware._run_suricata(
        Path("probe.pcap"), Path("local.rules"), Path("out"), "example/suricata:1"
    )
    assert status == "ok"
    assert len(alerts) == 1
    cmd = captured["cmd"]
    assert "--network" in cmd and "none" in cmd
    mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--mount"]
    assert all(f"source={tmp_path}" in m for m in mounts)


def test_report_summary_api(tmp_path: Path) -> None:
    report_dir = tmp_path / "workspace" / "reports" / "case-1" / "run-1"
    report_dir.mkdir(parents=True)
    (report_dir / "report.json").write_text(
        json.dumps(
            {
                "case_id": "case-1",
                "mode": "demo",
                "risk_model": "baseline_v1",
                "time_range": {},
                "findings": [
                    {
                        "ioc": {"id": "ip:203.0.113.10", "type": "ip", "origin": "observed"},
                        "alert_count": 12,
                        "anomaly_count": 0,
                        "risk": {
                            "score": 100,
                            "level": "critical",
                            "assessment_state": "complete",
                            "model_version": "baseline_v1",
                            "contributions": {"suricata": 60, "virustotal": 40},
                            "coverage": {"scoring_informative": 1, "scoring_applicable": 1},
                        },
                        "providers": [
                            {
                                "provider": "virustotal",
                                "status": "ok",
                                "verdict": "malicious",
                                "directness": "direct",
                            }
                        ],
                        "actions": [
                            {
                                "type": "notify",
                                "status": "simulated",
                                "notification_status": "simulated_demo_offline",
                                "reason": "demo",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    summary = _report_summary(tmp_path, "case-1/run-1/report.json")
    assert summary is not None
    assert summary["risk_levels"]["critical"] == 1
    assert summary["provider_matrix"]["virustotal"]["ok"] == 1
    assert summary["top_iocs"][0]["observations"] == 12
    assert (
        summary["findings"][0]["notifications"][0]["notification_status"]
        == "simulated_demo_offline"
    )
    assert _report_summary(tmp_path, "../../../etc/passwd") is None
