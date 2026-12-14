from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from tests.conftest import MockTransport
from tmh import cli
from tmh.adapters.providers.base import RequestBudget
from tmh.adapters.providers.hybrid import HybridAnalysisProvider
from tmh.adapters.providers.opentip import OpenTipProvider
from tmh.adapters.providers.threatfox import ThreatFoxProvider
from tmh.adapters.providers.urlscan import UrlscanProvider
from tmh.adapters.providers.virustotal import VirusTotalProvider, vt_url_id
from tmh.application.pipeline import _deduplicate_events
from tmh.domain.community_id import compute_community_id, resolve_community_id
from tmh.domain.models import (
    IOC,
    AssessmentState,
    Directness,
    Event,
    EventType,
    Finding,
    IOCOrigin,
    IOCType,
    Mode,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    Verdict,
)
from tmh.domain.privacy import OutboundPolicy
from tmh.domain.risk import assess_finding
from tmh.domain.validation import make_ioc_id


def ioc(kind: IOCType, value: str, origin: IOCOrigin = IOCOrigin.OBSERVED) -> IOC:
    return IOC(make_ioc_id(kind, value), kind, value, origin)


def test_community_id_v1_seed0_reference_vector() -> None:
    # Official Corelight baseline_deflt.json vectors (seed 0)
    cid = compute_community_id("128.232.110.120", "66.35.250.204", "TCP", 34855, 80, seed=0)
    assert cid == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    reverse = compute_community_id("66.35.250.204", "128.232.110.120", 6, 80, 34855, seed=0)
    assert reverse == cid
    udp = compute_community_id("192.168.1.52", "8.8.8.8", "UDP", 54585, 53, seed=0)
    assert udp == "1:d/FP5EW3wiY1vCndhwleRRKHowQ="
    v6 = compute_community_id(
        "2001:470:e5bf:dead:4957:2174:e82c:4887", "2607:f8b0:400c:c03::1a", "TCP", 63943, 25, seed=0
    )
    assert v6 == "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="
    other_seed = compute_community_id("128.232.110.120", "66.35.250.204", "TCP", 34855, 80, seed=1)
    assert other_seed != cid


def test_community_id_preserved_and_dedup_provenance() -> None:
    existing = Event(
        id="zeek:conn:1",
        timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=UTC),
        source="zeek",
        sensor_id="z",
        type=EventType.CONN,
        evidence_ref="conn.log:1",
        src_ip="10.0.0.1",
        dst_ip="127.0.0.1",
        src_port=1234,
        dst_port=80,
        protocol="TCP",
        community_id="1:customExistingValue=",
    )
    assert resolve_community_id(existing) == "1:customExistingValue="

    eve_dup = Event(
        id="eve:flow:1",
        timestamp=datetime(2026, 12, 12, 10, 0, 1, tzinfo=UTC),
        source="suricata_eve",
        sensor_id="s",
        type=EventType.FLOW,
        evidence_ref="eve.json:1",
        src_ip="127.0.0.1",
        dst_ip="10.0.0.1",
        src_port=80,
        dst_port=1234,
        protocol="TCP",
    )
    first = Event(
        id="pcap:c:1",
        timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=UTC),
        source="pcap_tshark",
        sensor_id="p",
        type=EventType.FLOW,
        evidence_ref="c.pcap:1",
        src_ip="10.0.0.1",
        dst_ip="127.0.0.1",
        src_port=1234,
        dst_port=80,
        protocol="TCP",
    )
    out = _deduplicate_events([eve_dup, first])
    assert len(out) == 2
    dup = next(e for e in out if e.id == "eve:flow:1")
    assert dup.fields["counted"] is False
    assert dup.fields["correlated_with"] == "pcap:c:1"


def test_vt_pacing_never_exceeds_4_per_minute_even_in_deep(mock_transport: MockTransport) -> None:
    now = [1000.0]
    sleeps: list[float] = []

    def sleeper(sec: float) -> None:
        sleeps.append(sec)
        now[0] += sec

    mock_transport.push(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})
    mock_transport.push(403, {"error": {"message": "Premium relationship"}})
    mock_transport.push(403, {"error": {"message": "Premium relationship"}})
    mock_transport.push(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}})
    vt = VirusTotalProvider(
        api_key="k",
        transport=mock_transport,
        sleeper=sleeper,
        monotonic=lambda: now[0],
        max_retries=0,
    )
    r1 = vt.lookup(ioc(IOCType.IP, "8.8.8.8"), deep=True)
    assert r1.status == ProviderStatus.OK
    assert len(r1.details["relationship_notes"]) == 2
    r2 = vt.lookup(ioc(IOCType.IP, "1.1.1.1"))
    assert r2.status == ProviderStatus.OK
    assert sleeps == [15.0, 15.0, 15.0]
    assert now[0] == 1045.0


def test_vt_daily_limit_and_url_id_unpadded(mock_transport: MockTransport) -> None:
    url_id = vt_url_id("https://example.com/" + "a" * 50)
    assert "=" not in url_id
    budget = RequestBudget(max_requests=100)
    budget.daily_counts["virustotal"] = 500
    vt = VirusTotalProvider(api_key="k", transport=mock_transport, budget=budget)
    res = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.status == ProviderStatus.RATE_LIMITED
    assert mock_transport.calls == []


def test_urlscan_rate_limit_headers_and_30s_threshold(mock_transport: MockTransport) -> None:
    now = [0.0]
    sleeps: list[float] = []
    mock_transport.push(429, {}, headers={"X-Rate-Limit-Reset": "10"})
    mock_transport.push(200, {"results": []})
    us = UrlscanProvider(
        api_key="k",
        transport=mock_transport,
        sleeper=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)),
        monotonic=lambda: now[0],
        max_retry_wait_seconds=30,
    )
    assert us.lookup(ioc(IOCType.DOMAIN, "example.com")).status == ProviderStatus.NOT_FOUND
    assert sleeps == [10.0]

    t2 = MockTransport()
    t2.push(429, {}, headers={"X-Rate-Limit-Reset": "45"})
    budget = RequestBudget()
    us2 = UrlscanProvider(api_key="k", transport=t2, budget=budget, max_retry_wait_seconds=30)
    assert us2.lookup(ioc(IOCType.DOMAIN, "example.com")).status == ProviderStatus.RATE_LIMITED
    assert "urlscan" in budget.stopped_providers
    assert len(t2.calls) == 1


def test_http_400_invalid_api_key_maps_to_auth_error(mock_transport: MockTransport) -> None:
    mock_transport.push(400, {"message": "Invalid API key format", "status": 400})
    us = UrlscanProvider(api_key="usk_invalid", transport=mock_transport)
    res = us.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.status == ProviderStatus.AUTH_ERROR
    assert res.error_code == "invalid_api_key_format"


def test_hybrid_real_hash_response_shape_and_canonical_host(mock_transport: MockTransport) -> None:
    h = ioc(IOCType.SHA256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    mock_transport.push(
        200,
        {
            "sha256s": [h.value],
            "reports": [
                {"id": "r1", "state": "ERROR", "verdict": None},
                {
                    "id": "r2",
                    "state": "SUCCESS",
                    "verdict": "malicious",
                    "sha256": h.value,
                    "environment_id": 160,
                },
            ],
        },
    )
    ha = HybridAnalysisProvider(api_key="k", transport=mock_transport)
    res = ha.lookup(h)
    assert mock_transport.calls[0]["url"].startswith("https://hybrid-analysis.com/api/v2/")
    assert res.status == ProviderStatus.OK
    assert res.verdict == Verdict.MALICIOUS
    assert res.details["report_count"] == 2
    assert res.details["error_reports"] == 1
    assert res.details["report_verdicts"] == ["malicious"]
    assert res.details["permalink"] == f"https://www.hybrid-analysis.com/sample/{h.value}"
    assert res.evidence_ids == ("hybrid:report:r2",)


def test_opentip_zones_by_type_and_url_length(mock_transport: MockTransport) -> None:
    mock_transport.push(200, {"Zone": "Orange"})
    mock_transport.push(200, {"Zone": "Orange"})
    mock_transport.push(200, {"Zone": "Red"})
    mock_transport.push(403, {"message": "API quota exceeded"})
    op = OpenTipProvider(api_key="k", transport=mock_transport)
    h = ioc(IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    r_hash_orange = op.lookup(h)
    assert r_hash_orange.verdict == Verdict.UNKNOWN
    assert r_hash_orange.details["zone"] == "unknown"

    r_host_orange = op.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert r_host_orange.verdict == Verdict.SUSPICIOUS
    assert op.lookup(ioc(IOCType.DOMAIN, "example.com")).verdict == Verdict.MALICIOUS

    r_quota = op.lookup(ioc(IOCType.DOMAIN, "example.org"))
    assert r_quota.status == ProviderStatus.RATE_LIMITED

    t2 = MockTransport()
    op2 = OpenTipProvider(api_key="k", transport=t2)
    long_url = ioc(IOCType.URL, "https://example.com/" + "x" * 2001)
    assert op2.lookup(long_url).status == ProviderStatus.UNSUPPORTED
    assert t2.calls == []


def test_threatfox_exact_match_and_wildcard_ignored(mock_transport: MockTransport) -> None:
    mock_transport.push(
        200,
        {
            "query_status": "ok",
            "data": [
                {"ioc": "*.example.com", "malware": "WildcardMalware", "confidence_level": 100},
                {"ioc": "sub.example.com", "malware": "ExactBot", "confidence_level": 90},
            ],
        },
    )
    tf = ThreatFoxProvider(api_key="k", transport=mock_transport)
    res = tf.lookup(ioc(IOCType.DOMAIN, "example.com"))
    assert mock_transport.calls[0]["json"] == {
        "query": "search_ioc",
        "search_term": "example.com",
        "exact_match": True,
    }
    assert res.status == ProviderStatus.NOT_FOUND

    mock_transport.push(
        200,
        {
            "query_status": "ok",
            "data": [
                {"ioc": "sub.example.com", "malware": "ExactBot", "confidence_level": 90},
            ],
        },
    )
    res2 = tf.lookup(ioc(IOCType.DOMAIN, "sub.example.com"))
    assert res2.status == ProviderStatus.OK
    assert res2.directness.value == "direct"
    assert res2.details["wildcard_skipped"] == 0


def test_hybrid_numeric_verdict_and_non_hash_context_only(mock_transport: MockTransport) -> None:
    h = ioc(IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    mock_transport.push(200, {"reports": [{"verdict": 5, "job_id": "j1"}]})
    mock_transport.push(200, {"reports": [{"verdict": 5, "job_id": "j2"}]})
    ha = HybridAnalysisProvider(api_key="k", transport=mock_transport)
    assert ha.lookup(h).verdict == Verdict.MALICIOUS
    r_ip = ha.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert r_ip.details["scoring_eligible"] is False


def _finding_with_all(n: int, sev: int, status_kuh: ProviderStatus) -> Finding:
    return Finding(
        ioc=ioc(IOCType.IP, "203.0.113.10"),
        event_ids=[f"e{i}" for i in range(n)],
        alert_count=n,
        max_severity=sev,
        provider_results=[
            ProviderResult(
                provider="virustotal",
                ioc_id="ip:203.0.113.10",
                status=ProviderStatus.OK,
                verdict=Verdict.MALICIOUS,
                directness=Directness.DIRECT,
                details={"last_analysis_stats": {"malicious": 8, "suspicious": 0}},
            ),
            ProviderResult(provider="opentip", ioc_id="ip:203.0.113.10", status=status_kuh),
            ProviderResult(provider="urlscan", ioc_id="ip:203.0.113.10", status=status_kuh),
            ProviderResult(provider="hybrid_analysis", ioc_id="ip:203.0.113.10", status=status_kuh),
        ],
    )


def test_at32_default_privacy_u_h_not_applicable_complete_2_of_2() -> None:
    default_policy = OutboundPolicy.from_entries(["203.0.113.0/24"])
    f = _finding_with_all(12, 1, ProviderStatus.POLICY_SKIPPED)
    r = assess_finding(
        f,
        model="multi_v1",
        policy=default_policy,
        mode=Mode.LIVE,
        enabled_scoring_providers=("virustotal", "opentip"),
    )
    assert r.coverage.scoring_applicable == 2
    assert r.coverage.scoring_informative == 1


def test_at32_default_privacy_max_75_and_complete() -> None:
    default_policy = OutboundPolicy.from_entries(["203.0.113.0/24"])
    f = Finding(
        ioc=ioc(IOCType.IP, "203.0.113.10"),
        event_ids=[f"e{i}" for i in range(12)],
        alert_count=12,
        max_severity=1,
        provider_results=[
            ProviderResult(
                provider="virustotal",
                ioc_id="ip:203.0.113.10",
                status=ProviderStatus.OK,
                verdict=Verdict.MALICIOUS,
                directness=Directness.DIRECT,
                details={"last_analysis_stats": {"malicious": 8, "suspicious": 0}},
            ),
            ProviderResult(
                provider="opentip",
                ioc_id="ip:203.0.113.10",
                status=ProviderStatus.OK,
                verdict=Verdict.MALICIOUS,
                details={"zone": "red"},
            ),
        ],
    )
    r = assess_finding(
        f,
        model="multi_v1",
        policy=default_policy,
        mode=Mode.LIVE,
        enabled_scoring_providers=("virustotal", "opentip", "urlscan", "hybrid_analysis"),
    )
    assert r.score == 75
    assert r.level == RiskLevel.CRITICAL
    assert r.assessment_state == AssessmentState.COMPLETE
    assert r.coverage.scoring_applicable == 2
    assert r.coverage.scoring_informative == 2


def test_opentip_orange_hash_scores_zero_and_policy_skipped_control_row() -> None:
    f = _finding_with_all(12, 1, ProviderStatus.POLICY_SKIPPED)
    open_policy = OutboundPolicy.from_entries(
        ["203.0.113.0/24"], allow_full_urls=True, allow_file_hashes=True
    )
    r = assess_finding(
        f,
        model="multi_v1",
        policy=open_policy,
        mode=Mode.LIVE,
        enabled_scoring_providers=("virustotal", "opentip", "urlscan", "hybrid_analysis"),
    )
    assert (r.score, r.level, r.assessment_state) == (
        55,
        RiskLevel.HIGH,
        AssessmentState.PRELIMINARY,
    )

    f_hash = Finding(
        ioc=ioc(IOCType.SHA256, "a" * 64),
        event_ids=["e1"],
        alert_count=1,
        max_severity=3,
        provider_results=[
            ProviderResult(
                provider="opentip",
                ioc_id=f"sha256:{'a' * 64}",
                status=ProviderStatus.OK,
                verdict=Verdict.SUSPICIOUS,
                details={"zone": "orange"},
            )
        ],
    )
    rh = assess_finding(
        f_hash,
        model="multi_v1",
        policy=open_policy,
        mode=Mode.LIVE,
        enabled_scoring_providers=("opentip",),
    )
    assert rh.score == 4
    assert {c.source: c.points for c in rh.contributions}["opentip"] == 0


def test_live_without_authorization_zero_http_and_no_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("HTTP transport must not be constructed/called")

    monkeypatch.setattr("tmh.cli.RequestsHttpTransport", _forbid)
    out = tmp_path / "must_not_exist"
    rc = cli.main(["--live", "--logs", "examples/eve.json", "--output", str(out)])
    assert rc == 2
    assert not out.exists()

    rc_file = cli.main(
        [
            "--live",
            "--ioc-file",
            "examples/ioc.txt",
            "--output",
            str(out),
        ]
    )
    assert rc_file == 2
    assert not out.exists()


def test_default_demo_uses_baseline_and_skips_gif(tmp_path: Path) -> None:
    out = tmp_path / "p0_default"
    rc = cli.main(["--demo", "--output", str(out)])
    assert rc == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["risk_model"] == "baseline_v1"
    by_id = {f["ioc"]["id"]: f for f in report["findings"]}
    assert by_id["ip:203.0.113.10"]["risk"]["score"] == 100
    assert by_id["ip:198.51.100.20"]["risk"]["score"] == 68
    assert by_id["ip:198.51.100.44"]["risk"]["score"] == 38
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    statuses = {a["path"]: a["status"] for a in manifest["artifacts"]}
    assert statuses["timeline/timelapse.gif"] == "skipped"
    assert statuses["geo/globe.html"] == "skipped"
    assert statuses["charts/top_indicators.png"] == "generated"
    assert statuses["charts/risk_levels.png"] == "generated"
