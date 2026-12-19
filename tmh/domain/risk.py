from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tmh.domain.models import (
    RISK_MODEL_BASELINE,
    RISK_MODEL_MULTI,
    AssessmentState,
    Contribution,
    Coverage,
    Finding,
    IOCType,
    Mode,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskLevel,
    Verdict,
)
from tmh.domain.privacy import OutboundPolicy


@dataclass(frozen=True)
class RiskThresholds:
    medium: int = 20
    high: int = 50
    critical: int = 75

    def __post_init__(self) -> None:
        if not (1 <= self.medium < self.high < self.critical <= 100):
            raise ValueError(
                "Пороги риска должны удовлетворять 1 <= medium < high < critical <= 100"
            )

    def level_for(self, score: int) -> RiskLevel:
        if score >= self.critical:
            return RiskLevel.CRITICAL
        if score >= self.high:
            return RiskLevel.HIGH
        if score >= self.medium:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW


SCORING_PROVIDERS = ("virustotal", "opentip", "urlscan", "hybrid_analysis", "vulners")
CONTEXT_PROVIDERS = ("otx", "threatfox")
ALL_PROVIDERS = SCORING_PROVIDERS + CONTEXT_PROVIDERS

PROVIDER_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "name": "virustotal",
        "title": "VirusTotal",
        "env_key": "VT_API_KEY",
        "role": "scoring",
        "description": "Репутация IP, доменов, URL и хешей файлов",
    },
    {
        "name": "vulners",
        "title": "Vulners",
        "env_key": "VULNERS_API_KEY",
        "role": "scoring",
        "description": "Уязвимости CVE: CVSS (NVD/CNA), EPSS, CISA KEV",
    },
    {
        "name": "opentip",
        "title": "Kaspersky OpenTIP",
        "env_key": "OPENTIP_API_KEY",
        "role": "scoring",
        "description": "Зоны репутации IP, доменов, URL и хешей",
    },
    {
        "name": "urlscan",
        "title": "urlscan.io",
        "env_key": "URLSCAN_API_KEY",
        "role": "scoring",
        "description": "Архивные сканы URL, доменов и IP",
    },
    {
        "name": "hybrid_analysis",
        "title": "Hybrid Analysis",
        "env_key": "HYBRID_API_KEY",
        "role": "scoring",
        "description": "Поведенческие отчёты по хешам файлов",
    },
    {
        "name": "otx",
        "title": "AlienVault OTX",
        "env_key": "OTX_API_KEY",
        "role": "context",
        "description": "Пульсы и контекст угроз (без баллов в score v1)",
    },
    {
        "name": "threatfox",
        "title": "ThreatFox (abuse.ch)",
        "env_key": "THREATFOX_AUTH_KEY",
        "role": "context",
        "description": "Индикаторы вредоносного ПО (без баллов в score v1)",
    },
)

OPENTIP_ZONE_POINTS = {"red": 20, "orange": 10, "yellow": 5}
OPENTIP_HASH_ZONE_POINTS = {"red": 20, "yellow": 5}


def _non_negative_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float) and not value.is_integer():
        return 0
    return max(0, int(value))


def _severity_points(severity: int | None, mapping: dict[int, int]) -> int:
    if severity is None:
        return 0
    return mapping.get(severity, 0)


def _is_informative(result: ProviderResult) -> bool:
    if result.status == ProviderStatus.NOT_FOUND:
        return True
    if result.status != ProviderStatus.OK or result.is_stale:
        return False
    return result.verdict != Verdict.UNKNOWN or bool(result.details)


def _provider_contribution(result: ProviderResult | None) -> tuple[int, str]:
    if result is None:
        return 0, "нет результата"
    if result.is_stale:
        return 0, "устаревший кэш (stale) исключён из балла"
    if result.status == ProviderStatus.NOT_FOUND:
        return 0, "объект не найден (not_found), вердикт unknown"
    if result.status != ProviderStatus.OK:
        return 0, f"статус {result.status.value}, вклад 0"
    if result.verdict == Verdict.UNKNOWN:
        return 0, "вердикт unknown, вклад 0"
    return -1, ""


def _vulners_contribution(
    result: ProviderResult | None, *, multiplier: int, cap: int
) -> tuple[int, str]:
    if result is None:
        return 0, "Vulners не опрошен"
    base, reason = _provider_contribution(result)
    if base != -1:
        return 0, reason
    if result.directness.value != "direct":
        return 0, "косвенный результат Vulners не учитывается в score"
    raw_score = result.details.get("cvss_score")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or raw_score <= 0:
        return 0, "CVSS отсутствует или равен 0 (уязвимость без оценки)"
    cvss = min(10.0, float(raw_score))
    pts = min(round(cvss * multiplier), cap)
    severity = result.details.get("cvss_severity", "")
    return (
        pts,
        f"Vulners {result.details.get('record_kind', 'nvd')}: CVSS {cvss:g} ({severity}) -> "
        f"min({multiplier}*CVSS,{cap})={pts}",
    )


def score_baseline(
    *,
    n: int,
    severity: int | None,
    vt_result: ProviderResult | None,
    vulners_result: ProviderResult | None = None,
) -> tuple[int, list[Contribution]]:
    s0 = _severity_points(severity, {1: 20, 2: 10, 3: 5})
    local_pts = min(4 * max(0, n), 40) + s0
    contributions = [
        Contribution(
            source="suricata",
            points=local_pts,
            max_points=60,
            reason=f"N={n} уникальных наблюдений (min(4N,40)={min(4 * max(0, n), 40)}) + "
            f"severity {severity or 'нет'} ({s0})",
        )
    ]
    vt_pts = 0
    vt_reason = "VirusTotal не опрошен"
    if vt_result is not None:
        base, reason = _provider_contribution(vt_result)
        if base == -1 and vt_result.directness.value == "direct":
            stats = vt_result.details.get("last_analysis_stats", {})
            if isinstance(stats, dict):
                m = _non_negative_int(stats.get("malicious"))
                p = _non_negative_int(stats.get("suspicious"))
                vt_pts = min(8 * m + 4 * p, 40)
                vt_reason = f"direct VT: M={m}, P={p} -> min(8M+4P,40)={vt_pts}"
            else:
                vt_reason = "некорректная структура last_analysis_stats"
        else:
            vt_reason = reason or "косвенный результат VT не учитывается в baseline_v1"
    contributions.append(
        Contribution(source="virustotal", points=vt_pts, max_points=40, reason=vt_reason)
    )
    vul_pts, vul_reason = _vulners_contribution(vulners_result, multiplier=5, cap=50)
    contributions.append(
        Contribution(source="vulners", points=vul_pts, max_points=50, reason=vul_reason)
    )
    return max(0, min(100, local_pts + vt_pts + vul_pts)), contributions


def score_multi(
    *,
    n: int,
    has_local_observations: bool,
    severity: int | None,
    results_by_provider: dict[str, ProviderResult],
    ioc_type: IOCType | None = None,
    u_applicable: bool = True,
    h_applicable: bool = True,
) -> tuple[int, list[Contribution]]:
    s = _severity_points(severity, {1: 10, 2: 5, 3: 2})
    local_pts = min(2 * max(0, n), 20) + s if has_local_observations else 0
    contributions = [
        Contribution(
            source="suricata",
            points=local_pts,
            max_points=30,
            reason=(
                f"N={n} (min(2N,20)={min(2 * max(0, n), 20)}) + severity {severity or 'нет'} ({s})"
                if has_local_observations
                else "no_local_evidence: ручной/связанный IOC без локальных наблюдений, L=0"
            ),
        )
    ]

    vt = results_by_provider.get("virustotal")
    v_pts = 0
    v_reason = "VirusTotal не опрошен"
    if vt is not None:
        base, reason = _provider_contribution(vt)
        if base == -1 and vt.directness.value == "direct":
            stats = vt.details.get("last_analysis_stats", {})
            if isinstance(stats, dict):
                m = _non_negative_int(stats.get("malicious"))
                p = _non_negative_int(stats.get("suspicious"))
                v_pts = min(5 * m + 2 * p, 25)
                v_reason = f"direct VT: M={m}, P={p} -> min(5M+2P,25)={v_pts}"
            else:
                v_reason = "некорректная структура last_analysis_stats"
        else:
            v_reason = reason or "косвенный результат VT не учитывается в V"
    contributions.append(
        Contribution(source="virustotal", points=v_pts, max_points=25, reason=v_reason)
    )

    k = results_by_provider.get("opentip")
    k_pts = 0
    k_reason = "OpenTIP не опрошен"
    if k is not None:
        base, reason = _provider_contribution(k)
        if base == -1:
            zone = str(k.details.get("zone", "")).lower()
            zone_map = (
                OPENTIP_HASH_ZONE_POINTS if (ioc_type and ioc_type.is_hash) else OPENTIP_ZONE_POINTS
            )
            if zone in zone_map:
                k_pts = zone_map[zone]
                k_reason = f"подтверждённая зона OpenTIP {zone} ({k.details.get('object_kind', 'host')}) -> {k_pts}"
            else:
                k_reason = f"неизвестная/неприменимая зона OpenTIP {zone!r} -> 0 (unknown)"
        else:
            k_reason = reason
    contributions.append(
        Contribution(source="opentip", points=k_pts, max_points=20, reason=k_reason)
    )

    u = results_by_provider.get("urlscan")
    u_pts = 0
    u_reason = "urlscan не опрошен"
    if not u_applicable:
        u_reason = "не applicable: lookup URL не разрешён политикой (allow_full_urls=false)"
    elif u is not None:
        base, reason = _provider_contribution(u)
        if base == -1:
            verdicts = u.details.get("report_verdicts")
            if isinstance(verdicts, list) and verdicts:
                best = max((_urlscan_points(v, u.directness.value) for v in verdicts), default=0)
                u_pts = best
                u_reason = f"максимум по {len(verdicts)} релевантным отчётам ({u.directness.value}) -> {u_pts}"
            else:
                u_pts = _urlscan_points(u.verdict.value, u.directness.value)
                u_reason = f"вердикт {u.verdict.value} ({u.directness.value}) -> {u_pts}"
        else:
            u_reason = reason
    contributions.append(
        Contribution(source="urlscan", points=u_pts, max_points=10, reason=u_reason)
    )

    h = results_by_provider.get("hybrid_analysis")
    h_pts = 0
    h_reason = "Hybrid Analysis не опрошен"
    if not h_applicable:
        h_reason = "не applicable: IOC не является хешем или lookup хешей запрещён (allow_file_hashes=false)"
    elif h is not None:
        base, reason = _provider_contribution(h)
        if base == -1:
            reports = h.details.get("report_verdicts")
            if isinstance(reports, list) and reports:
                best = max((_hybrid_points(v, h.directness.value) for v in reports), default=0)
                h_pts = best
                h_reason = f"максимум по {len(reports)} отчётам ({h.directness.value}) -> {h_pts}"
            else:
                h_pts = _hybrid_points(h.verdict.value, h.directness.value)
                h_reason = f"вердикт {h.verdict.value} ({h.directness.value}) -> {h_pts}"
        else:
            h_reason = reason
    contributions.append(
        Contribution(source="hybrid_analysis", points=h_pts, max_points=15, reason=h_reason)
    )

    vul_pts, vul_reason = _vulners_contribution(
        results_by_provider.get("vulners"), multiplier=4, cap=40
    )
    contributions.append(
        Contribution(source="vulners", points=vul_pts, max_points=40, reason=vul_reason)
    )

    for ctx_name in CONTEXT_PROVIDERS:
        ctx = results_by_provider.get(ctx_name)
        if ctx is not None:
            contributions.append(
                Contribution(
                    source=ctx_name,
                    points=0,
                    max_points=0,
                    reason=f"контекст ({ctx.status.value}/{ctx.verdict.value}) — в score v1 не входит",
                )
            )

    total = local_pts + v_pts + k_pts + u_pts + h_pts + vul_pts
    return max(0, min(100, total)), contributions


def _urlscan_points(verdict: str, directness: str) -> int:
    if directness == "direct":
        if verdict == "malicious":
            return 10
        if verdict == "suspicious":
            return 5
    elif directness == "indirect" and verdict == "malicious":
        return 3
    return 0


def _hybrid_points(verdict: str, directness: str) -> int:
    if directness == "direct":
        if verdict == "malicious":
            return 15
        if verdict == "suspicious":
            return 7
    elif directness == "indirect" and verdict == "malicious":
        return 5
    return 0


def assess_finding(
    finding: Finding,
    *,
    model: str = RISK_MODEL_MULTI,
    thresholds: RiskThresholds | None = None,
    enabled_scoring_providers: tuple[str, ...] = SCORING_PROVIDERS,
    enabled_context_providers: tuple[str, ...] = CONTEXT_PROVIDERS,
    policy: OutboundPolicy | None = None,
    mode: Mode | None = None,
) -> RiskAssessment:
    th = thresholds or RiskThresholds()
    results_by_provider = {r.provider: r for r in finding.provider_results}
    ioc_type = finding.ioc.type
    n = finding.suspicious_observations
    has_local = bool(finding.event_ids)

    applicable: tuple[str, ...]
    if model == RISK_MODEL_BASELINE:
        applicable = tuple(p for p in ("virustotal", "vulners") if p in enabled_scoring_providers)
    elif model == RISK_MODEL_MULTI:
        applicable = tuple(p for p in enabled_scoring_providers if p in SCORING_PROVIDERS)
    else:
        raise ValueError(f"Неизвестная модель риска: {model}")

    def is_applicable(provider: str) -> bool:
        if provider == "vulners" and ioc_type != IOCType.CVE:
            return False
        res = results_by_provider.get(provider)
        if res is not None and res.status == ProviderStatus.UNSUPPORTED:
            return False
        if provider == "urlscan":
            if res is not None and res.details.get("coarser_match") == "host_only_lookup":
                return False
            if (
                policy is not None
                and mode != Mode.DEMO
                and not policy.is_scoring_type_allowed(IOCType.URL)
            ):
                return False
        if provider == "hybrid_analysis":
            if not ioc_type.is_hash:
                return False
            if policy is not None and mode != Mode.DEMO and not policy.allow_file_hashes:
                return False
            if res is not None and res.details.get("scoring_eligible") is False:
                return False
        return True

    scoring_applicable = tuple(p for p in applicable if is_applicable(p))
    scoring_results = [
        results_by_provider[p] for p in scoring_applicable if p in results_by_provider
    ]
    scoring_successful = [r for r in scoring_results if r.status.is_successful and not r.is_stale]
    scoring_informative = [r for r in scoring_results if _is_informative(r)]
    has_stale = any(r.is_stale for r in finding.provider_results)

    if model == RISK_MODEL_BASELINE:
        score, contributions = score_baseline(
            n=n,
            severity=finding.max_severity,
            vt_result=results_by_provider.get("virustotal"),
            vulners_result=results_by_provider.get("vulners"),
        )
    else:
        score, contributions = score_multi(
            n=n,
            has_local_observations=has_local,
            severity=finding.max_severity,
            results_by_provider=results_by_provider,
            ioc_type=ioc_type,
            u_applicable="urlscan" in scoring_applicable,
            h_applicable="hybrid_analysis" in scoring_applicable,
        )

    context_results = [
        results_by_provider[p] for p in enabled_context_providers if p in results_by_provider
    ]
    context_informative = [r for r in context_results if _is_informative(r)]
    all_informative_count = len(scoring_informative) + len(context_informative)
    total_applicable = len(scoring_applicable) + sum(
        1
        for p in enabled_context_providers
        if results_by_provider.get(p) is None
        or results_by_provider[p].status != ProviderStatus.UNSUPPORTED
    )

    if not has_local and all_informative_count == 0:
        state = AssessmentState.INSUFFICIENT
        score = 0
        level = RiskLevel.LOW
        basis = (
            "Не оценено достоверно: нет содержательных локальных наблюдений и внешних вердиктов. "
            "Нулевой балл не означает безопасность."
        )
    else:
        missing_scoring = len(scoring_informative) < len(scoring_applicable)
        if not has_local or missing_scoring or has_stale or total_applicable == 0:
            state = AssessmentState.PRELIMINARY
            level = th.level_for(score)
            reasons: list[str] = []
            if not has_local:
                reasons.append("no_local_evidence")
            if missing_scoring:
                reasons.append(
                    f"информативно {len(scoring_informative)}/{len(scoring_applicable)} scoring-источников"
                )
            if has_stale:
                reasons.append("есть stale-данные кэша")
            basis = "Предварительная оценка (" + "; ".join(reasons or ["неполное покрытие"]) + ")"
        else:
            state = AssessmentState.COMPLETE
            level = th.level_for(score)
            basis = (
                f"Полнота в рамках применимых источников: "
                f"{len(scoring_informative)}/{len(scoring_applicable)} scoring-источников информативны"
            )

    if state != AssessmentState.INSUFFICIENT:
        level = th.level_for(score)

    freshness = "fresh"
    if has_stale:
        freshness = "stale_present"
    elif not finding.provider_results:
        freshness = "no_external_data"

    coverage = Coverage(
        configured=len(finding.provider_results),
        applicable=total_applicable,
        attempted=len(finding.provider_results),
        successful=sum(
            1 for r in finding.provider_results if r.status.is_successful and not r.is_stale
        ),
        informative=all_informative_count,
        scoring_configured=len(enabled_scoring_providers),
        scoring_applicable=len(scoring_applicable),
        scoring_attempted=len(scoring_results),
        scoring_successful=len(scoring_successful),
        scoring_informative=len(scoring_informative),
        freshness=freshness,
    )
    return RiskAssessment(
        score=score,
        level=level,
        contributions=tuple(contributions),
        assessment_state=state,
        coverage=coverage,
        basis=basis,
        model_version=model,
    )
