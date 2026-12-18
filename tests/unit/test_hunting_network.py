from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tmh.adapters.sources.inventory import InventoryData
from tmh.domain.detection import BoundaryResolver
from tmh.domain.models import (
    IOC,
    Event,
    EventType,
    Finding,
    HostStatus,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
)
from tmh.domain.risk import assess_finding
from tmh.hunting.profile import InfrastructureProfile
from tmh.hunting.questionnaire import run_questionnaire
from tmh.hunting.templates import HuntingEngine
from tmh.network.timeline import TimelineBuilder
from tmh.network.topology import NetworkBuilder

BASE = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)
RESOLVER = BoundaryResolver(internal_cidrs=("192.168.8.0/24", "192.168.10.0/24"))


def test_questionnaire_non_tty_does_not_block() -> None:
    profile, msg = run_questionnaire(is_tty=False)
    assert profile is None
    assert "TTY" in msg


def test_questionnaire_sets_one_day_retention() -> None:
    answers = iter(["1"] * 5 + [""] * 5 + ["1"] * 8)
    profile, msg = run_questionnaire(input_fn=lambda _: next(answers), is_tty=True)
    assert profile is not None
    assert msg == "Профиль сформирован"
    assert set(profile.retention_days) == {
        "sysmon",
        "auditd",
        "journald",
        "edr",
        "siem",
        "mail",
        "suricata",
        "zeek",
    }
    assert all(value == 1 for value in profile.retention_days.values())


def test_freeipa_without_ad_recommendations() -> None:
    profile = InfrastructureProfile(
        operating_systems=["Linux"], identity=["FreeIPA"], telemetry=["journald"]
    )
    finding = Finding(
        ioc=IOC(
            "domain:bad.example.com",
            IOCType.DOMAIN,
            "bad.example.com",
            IOCOrigin.OBSERVED,
            first_local_seen=BASE,
            last_local_seen=BASE,
        ),
        event_ids=["e1"],
        alert_count=1,
        max_severity=2,
    )
    finding.risk = assess_finding(finding, enabled_scoring_providers=())
    recs = HuntingEngine().recommend(finding, profile)
    targets = " ".join(r.target_system for r in recs)
    assert "FreeIPA" in targets
    assert "Active Directory" not in targets
    assert all(r.period_start is not None and r.period_start.year == 2026 for r in recs)
    assert all(r.period_start == BASE - timedelta(days=1) for r in recs)


def test_hunting_uses_profile_one_day_retention() -> None:
    profile = InfrastructureProfile(
        operating_systems=["Linux"],
        telemetry=["auditd"],
        retention_days={"journald": 1, "suricata": 1, "siem": 1},
    )
    finding = Finding(
        ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED, last_local_seen=BASE),
        event_ids=["e1"],
        alert_count=1,
        max_severity=2,
    )
    finding.risk = assess_finding(finding, enabled_scoring_providers=())
    recs = HuntingEngine().recommend(finding, profile)
    assert recs
    assert all(r.period_start == BASE - timedelta(days=1) for r in recs)
    assert all(r.period_end == BASE + timedelta(hours=1) for r in recs)


def test_manual_ioc_no_fictional_hosts_or_arcs() -> None:
    finding = Finding(ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL))
    finding.risk = assess_finding(finding, enabled_scoring_providers=())
    graph = NetworkBuilder(resolver=RESOLVER).build([], [finding], None)
    assert len(graph.hosts) == 0
    tl = TimelineBuilder().build(
        [], [finding], risk_window_start=BASE, risk_window_end=BASE + timedelta(hours=1)
    )
    assert all(i.host_ip is None for i in tl.items)


def test_topology_inventory_and_one_hop_status() -> None:
    events = [
        Event(
            "e1",
            BASE,
            "suricata_eve",
            "s",
            EventType.ALERT,
            "l1",
            src_ip="192.168.8.11",
            dst_ip="8.8.8.8",
            severity=1,
            signature="c2",
        ),
        Event(
            "e2",
            BASE + timedelta(minutes=5),
            "suricata_eve",
            "s",
            EventType.FLOW,
            "l2",
            src_ip="192.168.8.11",
            dst_ip="192.168.8.12",
            dst_port=22,
            protocol="TCP",
        ),
        Event(
            "e3",
            BASE + timedelta(minutes=10),
            "suricata_eve",
            "s",
            EventType.FLOW,
            "l3",
            src_ip="192.168.8.12",
            dst_ip="192.168.10.10",
            dst_port=445,
            protocol="TCP",
        ),
    ]
    finding = Finding(
        ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED, last_local_seen=BASE),
        event_ids=["e1"],
        host_ids=["host:192.168.8.11"],
        alert_count=1,
        max_severity=1,
    )
    inv = InventoryData(hosts=[])
    graph = NetworkBuilder(resolver=RESOLVER).build(events, [finding], inv)
    assert graph.hosts["host:192.168.8.11"].status == HostStatus.IOC_OBSERVED
    assert graph.hosts["host:192.168.8.12"].status == HostStatus.RELATED_HOST
    assert "не является доказательством" in graph.hosts["host:192.168.8.12"].status_reason
    assert graph.hosts["host:192.168.10.10"].status != HostStatus.CONFIRMED_COMPROMISE

    confirmed = NetworkBuilder(resolver=RESOLVER).build(
        events,
        [finding],
        inv,
        confirmed_hosts={"host:192.168.8.12": "Подтверждено аналитиком INC-1"},
    )
    assert confirmed.hosts["host:192.168.8.12"].status == HostStatus.CONFIRMED_COMPROMISE


def test_timeline_stable_order_and_ti_separation() -> None:
    e2 = Event("b", BASE, "suricata_eve", "s", EventType.ALERT, "l2", severity=1, signature="s2")
    e1 = Event("a", BASE, "suricata_eve", "s", EventType.ALERT, "l1", severity=1, signature="s1")
    finding = Finding(
        ioc=IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED, first_local_seen=BASE),
        provider_results=[
            ProviderResult(
                provider="virustotal",
                ioc_id="ip:8.8.8.8",
                status=ProviderStatus.OK,
                checked_at=BASE + timedelta(hours=2),
            )
        ],
    )
    tl = TimelineBuilder().build([e2, e1], [finding])
    alert_ids = [i.id for i in tl.items if i.kind == "alert"]
    assert alert_ids == ["tl:a", "tl:b"]
    ti_items = [i for i in tl.items if i.kind == "ti_enrichment"]
    assert len(ti_items) == 1 and ti_items[0].is_external_analysis is True
    assert "не время атаки" in ti_items[0].description
