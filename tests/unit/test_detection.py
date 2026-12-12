from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tmh.domain.detection import BoundaryResolver, detect
from tmh.domain.models import Event, EventType

BASE = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)
RESOLVER = BoundaryResolver(internal_cidrs=("192.168.8.0/24", "192.168.10.0/24"))


def dns_event(
    idx: int,
    offset: float,
    *,
    dns_id: int | None = None,
    kind: str = "query",
    domain: str = "bad.example.com",
    src: str = "192.168.8.11",
) -> Event:
    return Event(
        id=f"eve:dns:{idx}",
        timestamp=BASE + timedelta(seconds=offset),
        source="suricata_eve",
        sensor_id="s1",
        type=EventType.DNS,
        evidence_ref=f"eve.json:{idx}",
        src_ip=src,
        dst_ip="192.168.10.10",
        dns_query=domain,
        dns_type=kind,
        dns_id=str(dns_id) if dns_id is not None else None,
        flow_id="500" if dns_id is not None else None,
    )


def test_dns_spike_within_single_window_and_dedup() -> None:
    events = [dns_event(i, i * 0.5, dns_id=i) for i in range(30)]
    events += [dns_event(100 + i, i * 0.5 + 0.1, dns_id=i) for i in range(5)]
    events += [dns_event(200 + i, i * 0.5 + 0.2, dns_id=100 + i, kind="answer") for i in range(10)]
    res = detect(events, dns_window_seconds=60, dns_query_threshold=30, boundary=RESOLVER)
    assert len(res.anomalies) == 1
    assert res.anomalies[0].count == 30
    assert res.anomalies[0].counting_method == "dns_transaction_id"
    assert all(
        eid not in res.suspicious_event_ids
        for eid in [e.id for e in events if e.dns_type == "answer"]
    )


def test_dns_spike_crossing_window_boundary_not_merged() -> None:
    events = [dns_event(i, i * 2.5, dns_id=i) for i in range(50)]
    res = detect(events, dns_window_seconds=60, dns_query_threshold=30, boundary=RESOLVER)
    assert res.anomalies == []


def test_dns_normal_and_internal_domains_ignored() -> None:
    events = [dns_event(i, i, dns_id=i) for i in range(5)]
    events += [
        dns_event(100 + i, i, dns_id=100 + i, domain="host.corp.example.internal")
        for i in range(50)
    ]
    events += [dns_event(200 + i, i, dns_id=200 + i, domain="printer.local") for i in range(50)]
    res = detect(events, dns_window_seconds=60, dns_query_threshold=30, boundary=RESOLVER)
    assert res.anomalies == []


def test_alert_direction_inbound_outbound_and_unknown() -> None:
    events = [
        Event(
            "a1",
            BASE,
            "suricata_eve",
            "s",
            EventType.ALERT,
            "l1",
            src_ip="192.168.8.11",
            dst_ip="8.8.8.8",
            signature="out",
        ),
        Event(
            "a2",
            BASE,
            "suricata_eve",
            "s",
            EventType.ALERT,
            "l2",
            src_ip="8.8.4.4",
            dst_ip="192.168.8.12",
            signature="in",
        ),
        Event(
            "a3",
            BASE,
            "suricata_eve",
            "s",
            EventType.ALERT,
            "l3",
            src_ip="1.1.1.1",
            dst_ip="9.9.9.9",
            signature="ext",
        ),
    ]
    res = detect(events, boundary=RESOLVER)
    by_val = {c.ioc.value: c for c in res.candidates}
    assert by_val["8.8.8.8"].direction == "outbound"
    assert by_val["8.8.8.8"].internal_ip == "192.168.8.11"
    assert by_val["8.8.4.4"].direction == "inbound"
    assert by_val["8.8.4.4"].internal_ip == "192.168.8.12"
    unknown = detect(events, boundary=BoundaryResolver())
    ext = next(c for c in unknown.candidates if c.ioc.value in {"1.1.1.1", "9.9.9.9"})
    assert ext.direction == "unknown"
    assert ext.internal_ip is None
