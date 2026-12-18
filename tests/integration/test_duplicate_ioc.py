from __future__ import annotations

import json
from pathlib import Path

from tmh import cli


def _run_offline(workdir: Path, logs: Path, ioc: str) -> dict:
    out = workdir / "out"
    rc = cli.main(
        [
            "--workdir",
            str(workdir),
            "--offline",
            "--logs",
            str(logs),
            "--ioc",
            ioc,
            "--output",
            str(out),
        ]
    )
    assert rc == 0
    reports = sorted(out.rglob("report.json"))
    assert reports
    return json.loads(reports[-1].read_text(encoding="utf-8"))


def test_duplicate_ioc_merges_into_one_finding_with_relationships(tmp_path: Path) -> None:
    logs = tmp_path / "eve.json"
    logs.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2026-12-17T10:00:00.000Z",
                        "event_type": "alert",
                        "src_ip": "10.0.0.1",
                        "dst_ip": "203.0.113.10",
                        "flow_id": "abc",
                        "alert": {"signature": "test duplicate", "severity": 1},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-17T10:00:01.000Z",
                        "event_type": "dns",
                        "src_ip": "10.0.0.2",
                        "dst_ip": "10.0.0.3",
                        "flow_id": "abc",
                        "dns": {"rrname": "update-sync.example.com", "rrtype": "A"},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-17T10:01:00.000Z",
                        "event_type": "dns",
                        "src_ip": "10.0.0.2",
                        "dst_ip": "10.0.0.3",
                        "flow_id": "abc",
                        "dns": {"rrname": "update-sync.example.com", "rrtype": "A"},
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = _run_offline(tmp_path, logs, "update-sync.example.com")
    matching = [f for f in report["findings"] if f["ioc"]["id"] == "domain:update-sync.example.com"]
    assert len(matching) == 1
    finding = matching[0]
    assert len(finding["event_ids"]) >= 2
    assert any(rel["relation_type"] == "observed_on" for rel in finding["relationships"])
