from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from tmh.adapters.sources.eve import SuricataEveCollector
from tmh.adapters.sources.inventory import load_inventory
from tmh.adapters.sources.pcap import PcapCollector
from tmh.adapters.sources.zeek import ZeekCollector


def test_eve_missing_empty_and_limits(tmp_path: Path, eve_sample: Path) -> None:
    c = SuricataEveCollector()
    missing = c.read(tmp_path / "missing.json", max_bytes=1000, max_events=10)
    assert missing.events == [] and "не найден" in (missing.stats.error_message or "")

    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    out_empty = c.read(empty, max_bytes=1000, max_events=10)
    assert out_empty.events == [] and out_empty.stats.error_message == "Файл EVE пуст"

    out = c.read(eve_sample, max_bytes=10_000, max_events=10)
    assert len(out.events) == 2
    assert out.stats.errors == 2
    assert out.stats.error_lines == (3, 4)

    limited = c.read(eve_sample, max_bytes=100, max_events=10)
    assert limited.stats.truncated is True


def test_eve_dns_legacy_and_int_flow_id(tmp_path: Path) -> None:
    p = tmp_path / "legacy.json"
    p.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-12T10:00:00Z",
                "event_type": "dns",
                "flow_id": 9876543210123,
                "src_ip": "::ffff:192.168.1.5",
                "dest_ip": "8.8.8.8",
                "dns": {"query": "Test.Example."},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out = SuricataEveCollector().read(p, max_bytes=10_000, max_events=10)
    assert out.events[0].flow_id == "9876543210123"
    assert out.events[0].src_ip == "192.168.1.5"
    assert out.events[0].dns_query == "test.example"


def test_pcap_missing_tshark_graceful(tmp_path: Path) -> None:
    pcap = tmp_path / "a.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    with patch("tmh.adapters.sources.pcap.shutil.which", return_value=None):
        out = PcapCollector().read(pcap, max_bytes=1000, max_events=10)
    assert out.events == []
    assert "TShark не установлен" in (out.stats.error_message or "")


def test_pcap_command_is_controlled() -> None:
    cmd = PcapCollector().build_command(Path("/tmp/test.pcap"))
    assert cmd[:4] == ["tshark", "-n", "-r", "/tmp/test.pcap"]
    assert "-e" in cmd and "frame.number" in cmd


def test_zeek_and_inventory(tmp_path: Path) -> None:
    zdir = Path("examples/zeek")
    out = ZeekCollector().read_dir(zdir, max_bytes=1_000_000, max_events=100)
    assert len(out.events) == 5
    inv = load_inventory(Path("examples/inventory.json"))
    assert len(inv.hosts) == 3
    assert inv.errors == []
    assert inv.links[0].source == "inventory"

    csv_path = tmp_path / "inv.csv"
    csv_path.write_text(
        "host_id,ip,hostname,role,zone\nh1,192.168.1.5,ws1,workstation,lan\nbad,not-ip,ws2,workstation,lan\n",
        encoding="utf-8",
    )
    c_inv = load_inventory(csv_path)
    assert len(c_inv.hosts) == 1
    assert len(c_inv.errors) == 1
