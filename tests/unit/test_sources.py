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
    from tmh.adapters.sources.pcap import PCAP_FIELDS

    cmd = PcapCollector().build_command(Path("/tmp/test.pcap"))
    assert cmd[:4] == ["tshark", "-n", "-r", "/tmp/test.pcap"]
    assert cmd[4:6] == ["-T", "fields"]
    assert "separator=\t" in cmd and "header=y" in cmd and "occurrence=f" in cmd
    extracted = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-e"]
    assert extracted == PCAP_FIELDS
    assert "frame.number" in extracted and "tcp.flags" in extracted and "tcp.stream" in extracted
    assert "-V" not in cmd and "-x" not in cmd


def test_pcap_tshark_tsv_parsing() -> None:
    from datetime import UTC

    pcap = Path("examples/capture.pcap")
    collector = PcapCollector()
    row = {
        "frame.number": "7",
        "frame.time_epoch": "1765533600.000000",
        "frame.len": "78",
        "eth.src": "02:00:00:00:08:11",
        "eth.dst": "02:00:00:00:08:12",
        "vlan.id": "8",
        "ip.src": "192.168.8.11",
        "ip.dst": "192.168.8.12",
        "tcp.srcport": "52222",
        "tcp.dstport": "22",
        "tcp.flags": "0x0002",
        "tcp.stream": "3",
    }
    event = collector._normalize_packet(row, pcap, "abc")
    assert event is not None
    assert event.src_port == 52222 and event.dst_port == 22
    assert event.fields["vlan_id"] == 8
    assert event.fields["tcp_initiation"] is True
    assert event.community_id is not None and event.community_id.startswith("1:")
    assert event.timestamp.tzinfo == UTC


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
