from __future__ import annotations

from datetime import UTC, datetime

import pytest
from tmh.domain.models import (
    IOC,
    AssessmentState,
    CacheState,
    Directness,
    Finding,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    Verdict,
)
from tmh.domain.risk import RiskThresholds, assess_finding

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


def make_result(
    provider: str,
    *,
    status: ProviderStatus = ProviderStatus.OK,
    verdict: Verdict = Verdict.UNKNOWN,
    directness: Directness = Directness.DIRECT,
    m: int = 0,
    p: int = 0,
    zone: str = "",
    cache_state: CacheState = CacheState.MISS,
) -> ProviderResult:
    details: dict = {}
    if provider == "virustotal":
        details["last_analysis_stats"] = {"malicious": m, "suspicious": p}
    if provider == "opentip":
        details["zone"] = zone
    return ProviderResult(
        provider=provider,
        ioc_id="ip:203.0.113.10",
        status=status,
        verdict=verdict,
        directness=directness,
        details=details,
        checked_at=NOW,
        cache_state=cache_state,
    )


def make_finding(
    n: int,
    severity: int | None,
    results: list[ProviderResult],
    *,
    has_local: bool = True,
    ioc_type: IOCType = IOCType.IP,
) -> Finding:
    value = "203.0.113.10" if ioc_type == IOCType.IP else "a" * 64
    return Finding(
        ioc=IOC(
            f"{ioc_type.value}:{value}",
            ioc_type,
            value,
            IOCOrigin.OBSERVED if has_local else IOCOrigin.MANUAL,
        ),
        event_ids=[f"eve:{i}" for i in range(n)] if has_local else [],
        alert_count=n if has_local else 0,
        max_severity=severity,
        provider_results=results,
    )


def test_multi_control_examples() -> None:
    # 1: N=1, sev=3, VT 0/0, K/U/H unknown -> 4 low
    f1 = make_finding(
        1,
        3,
        [
            make_result("virustotal", verdict=Verdict.BENIGN, m=0, p=0),
            make_result("opentip", zone="unknown"),
        ],
    )
    r1 = assess_finding(f1, model="multi_v1")
    assert (r1.score, r1.level, r1.assessment_state) == (
        4,
        RiskLevel.LOW,
        AssessmentState.PRELIMINARY,
    )

    # 2: N=5, sev=2, VT 1/0, K=Yellow -> 25 medium
    f2 = make_finding(
        5,
        2,
        [
            make_result("virustotal", verdict=Verdict.SUSPICIOUS, m=1, p=0),
            make_result("opentip", verdict=Verdict.SUSPICIOUS, zone="yellow"),
            make_result("urlscan", status=ProviderStatus.NOT_FOUND),
            make_result("hybrid_analysis", status=ProviderStatus.NOT_FOUND),
        ],
    )
    r2 = assess_finding(f2, model="multi_v1")
    assert (r2.score, r2.level, r2.assessment_state) == (
        25,
        RiskLevel.MEDIUM,
        AssessmentState.COMPLETE,
    )

    # 3: N=8, sev=1, VT 2/0, K=Red -> 56 high
    f3 = make_finding(
        8,
        1,
        [
            make_result("virustotal", verdict=Verdict.MALICIOUS, m=2, p=0),
            make_result("opentip", verdict=Verdict.MALICIOUS, zone="red"),
            make_result("urlscan", status=ProviderStatus.NOT_FOUND),
            make_result("hybrid_analysis", status=ProviderStatus.NOT_FOUND),
        ],
    )
    assert assess_finding(f3, model="multi_v1").score == 56

    # 4: N=12, sev=1, VT 8/0, K=Red, U/H direct malicious -> 100 critical
    f4 = make_finding(
        12,
        1,
        [
            make_result("virustotal", verdict=Verdict.MALICIOUS, m=8, p=0),
            make_result("opentip", verdict=Verdict.MALICIOUS, zone="red"),
            make_result("urlscan", verdict=Verdict.MALICIOUS),
            make_result("hybrid_analysis", verdict=Verdict.MALICIOUS),
        ],
        ioc_type=IOCType.SHA256,
    )
    r4 = assess_finding(f4, model="multi_v1")
    assert (r4.score, r4.level) == (100, RiskLevel.CRITICAL)

    # 5: N=12, sev=1, VT 8/0, K/U/H unavailable -> 55 high preliminary
    f5 = make_finding(
        12,
        1,
        [
            make_result("virustotal", verdict=Verdict.MALICIOUS, m=8, p=0),
            make_result("opentip", status=ProviderStatus.MISSING_KEY),
            make_result("urlscan", status=ProviderStatus.MISSING_KEY),
            make_result("hybrid_analysis", status=ProviderStatus.TIMEOUT),
        ],
    )
    r5 = assess_finding(f5, model="multi_v1")
    assert (r5.score, r5.level, r5.assessment_state) == (
        55,
        RiskLevel.HIGH,
        AssessmentState.PRELIMINARY,
    )


def test_baseline_v1_examples() -> None:
    vt = make_result("virustotal", verdict=Verdict.MALICIOUS, m=8, p=0)
    r = assess_finding(
        make_finding(12, 1, [vt]), model="baseline_v1", enabled_scoring_providers=("virustotal",)
    )
    assert (r.score, r.level, r.model_version) == (100, RiskLevel.CRITICAL, "baseline_v1")
    r2 = assess_finding(
        make_finding(8, 1, [make_result("virustotal", verdict=Verdict.MALICIOUS, m=2)]),
        model="baseline_v1",
        enabled_scoring_providers=("virustotal",),
    )
    assert r2.score == 68


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (19, RiskLevel.LOW),
        (20, RiskLevel.MEDIUM),
        (49, RiskLevel.MEDIUM),
        (50, RiskLevel.HIGH),
        (74, RiskLevel.HIGH),
        (75, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_level_boundaries(score: int, expected: RiskLevel) -> None:
    assert RiskThresholds().level_for(score) == expected


@pytest.mark.parametrize("bounds", [(0, 50, 75), (20, 20, 75), (50, 20, 75), (20, 50, 101)])
def test_invalid_thresholds(bounds: tuple[int, int, int]) -> None:
    with pytest.raises(ValueError):
        RiskThresholds(*bounds)


def test_stale_excluded_and_preliminary() -> None:
    stale_vt = make_result(
        "virustotal", verdict=Verdict.MALICIOUS, m=10, cache_state=CacheState.STALE
    )
    r = assess_finding(
        make_finding(1, 3, [stale_vt]), model="multi_v1", enabled_scoring_providers=("virustotal",)
    )
    assert r.score == 4
    assert r.assessment_state == AssessmentState.PRELIMINARY
    assert r.coverage.freshness == "stale_present"


def test_manual_ioc_without_local_evidence() -> None:
    vt = make_result("virustotal", verdict=Verdict.MALICIOUS, m=8)
    r = assess_finding(
        make_finding(0, None, [vt], has_local=False),
        model="multi_v1",
        enabled_scoring_providers=("virustotal",),
    )
    assert r.score == 25
    assert r.assessment_state == AssessmentState.PRELIMINARY
    assert "no_local_evidence" in r.basis


def test_insufficient_zero_score_not_benign() -> None:
    r = assess_finding(
        make_finding(
            0, None, [make_result("virustotal", status=ProviderStatus.MISSING_KEY)], has_local=False
        ),
        model="multi_v1",
        enabled_scoring_providers=("virustotal",),
    )
    assert (r.score, r.level, r.assessment_state) == (
        0,
        RiskLevel.LOW,
        AssessmentState.INSUFFICIENT,
    )
    assert "не означает безопасность" in r.basis


def test_context_providers_do_not_increase_score() -> None:
    base = [make_result("virustotal", verdict=Verdict.BENIGN, m=0)]
    with_ctx = base + [
        make_result("otx", verdict=Verdict.RELATED, directness=Directness.INDIRECT),
        make_result("threatfox", verdict=Verdict.MALICIOUS, directness=Directness.INDIRECT),
    ]
    r1 = assess_finding(make_finding(1, 3, base), model="multi_v1")
    r2 = assess_finding(make_finding(1, 3, with_ctx), model="multi_v1")
    assert r1.score == r2.score == 4
