from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tmh import __version__
from tmh.adapters.geoip import GeoIPResolver
from tmh.adapters.sources.eve import SuricataEveCollector
from tmh.adapters.sources.inventory import InventoryData, load_inventory
from tmh.adapters.sources.pcap import PcapCollector
from tmh.adapters.sources.zeek import ZeekCollector
from tmh.adapters.telegram import TelegramNotifier
from tmh.application.ports import CollectorOutput, Provider
from tmh.domain.community_id import directed_tuple_key, resolve_community_id
from tmh.domain.correlation import correlate, intersect_observed
from tmh.domain.detection import BoundaryResolver, detect
from tmh.domain.models import (
    IOC,
    CacheState,
    Directness,
    Event,
    Finding,
    Mode,
    ProviderResult,
    ProviderStatus,
)
from tmh.domain.privacy import OutboundPolicy, PolicyDecision
from tmh.domain.response import plan_actions
from tmh.domain.risk import assess_finding
from tmh.hunting.profile import InfrastructureProfile
from tmh.hunting.templates import HuntingEngine
from tmh.network.relationships import build_ioc_graph
from tmh.network.timeline import Timeline, TimelineBuilder
from tmh.network.topology import NetworkBuilder, NetworkGraph
from tmh.reporting.tables import build_report_dict
from tmh.settings import Settings


@dataclass
class CaseResult:
    case_id: str
    run_id: str
    mode: Mode
    status: str
    reasons: list[str]
    events: list[Event]
    source_stats: list[dict[str, Any]]
    input_checksums: dict[str, str | None]
    findings: list[Finding]
    graph: NetworkGraph
    ioc_graph: dict[str, Any]
    timeline: Timeline
    geo_markers: list[dict[str, Any]]
    geo_arcs: list[dict[str, Any]]
    missing_geo: list[str]
    time_range: dict[str, Any]
    settings_digest: str
    tool_versions: dict[str, str]
    counters: dict[str, int]
    report_dict: dict[str, Any]
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    detection_methods: list[str] = field(default_factory=list)
    policy_warnings: list[str] = field(default_factory=list)


def _merge_related_results(finding: Finding, results: list[ProviderResult]) -> bool:
    """Добавить результаты в finding, не дублируя провайдеров."""
    by_provider = {result.provider: result for result in finding.provider_results}
    changed = False
    for result in results:
        if result.provider in by_provider:
            continue
        finding.provider_results.append(result)
        by_provider[result.provider] = result
        changed = True
    return changed


def _add_related_finding(
    ioc: IOC,
    results: list[ProviderResult],
    *,
    findings: list[Finding],
    existing: dict[str, Finding],
    summary: dict[str, Any],
) -> None:
    finding = existing.get(ioc.id)
    if finding is None:
        finding = Finding(ioc=ioc, provider_results=list(results))
        findings.append(finding)
        existing[ioc.id] = finding
        summary["findings_added"] += 1
        return
    _merge_related_results(finding, results)
    summary["merged_existing"] += 1


def _coarser_related_result(
    result: ProviderResult,
    ioc: IOC,
    decision: PolicyDecision,
) -> ProviderResult:
    if not decision.coarser_match:
        return result
    return ProviderResult(
        provider=result.provider,
        ioc_id=ioc.id,
        status=result.status,
        verdict=result.verdict,
        directness=Directness.INDIRECT,
        checked_at=result.checked_at,
        data_as_of=result.data_as_of,
        evidence_ids=result.evidence_ids,
        details={**result.details, "coarser_match": "host_only_lookup"},
        error_code=result.error_code,
        cache_state=result.cache_state,
        cache_age_seconds=result.cache_age_seconds,
        related=result.related,
    )


def _is_budget_limited(result: ProviderResult) -> bool:
    return result.status == ProviderStatus.RATE_LIMITED and result.error_code == "budget_exceeded"


def run_pipeline(
    *,
    settings: Settings,
    mode: Mode,
    eve_paths: list[Path] | None = None,
    pcap_paths: list[Path] | None = None,
    zeek_dir: Path | None = None,
    inventory_path: Path | None = None,
    manual_iocs: list[IOC] | None = None,
    policy: OutboundPolicy | None = None,
    profile: InfrastructureProfile | None = None,
    providers: list[Provider] | None = None,
    notifier: TelegramNotifier | None = None,
    geo_resolver: GeoIPResolver | None = None,
    deep: bool = False,
    related_pass: bool = False,
    notify: bool = False,
    notify_all: bool = False,
    now: datetime | None = None,
    logger: logging.Logger | None = None,
) -> CaseResult:
    log = logger or logging.getLogger(__name__)
    run_now = now or datetime.now(UTC)
    case_id = f"case-{run_now.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
    run_id = f"run-{uuid.uuid4().hex[:10]}"
    analysis_cfg = settings.section("analysis")
    enrichment_cfg = settings.section("enrichment")
    max_bytes = analysis_cfg["max_input_bytes"]
    max_events = analysis_cfg["max_events_per_source"]

    events: list[Event] = []
    source_stats: list[dict[str, Any]] = []
    input_checksums: dict[str, str | None] = {}
    reasons: list[str] = []
    truncated_any = False

    collectors: list[tuple[Any, Path]] = []
    for p in eve_paths or []:
        collectors.append((SuricataEveCollector(), p))
    for p in pcap_paths or []:
        collectors.append((PcapCollector(), p))
    for collector, path in collectors:
        out: CollectorOutput = collector.read(path, max_bytes=max_bytes, max_events=max_events)
        events.extend(out.events)
        input_checksums[str(path)] = out.stats.input_sha256
        source_stats.append(_stats_dict(out.stats))
        if out.stats.error_message:
            reasons.append(f"{path.name}: {out.stats.error_message}")
            log.warning("source_issue path=%s reason=%s", path, out.stats.error_message)
        if out.stats.errors:
            reasons.append(f"{path.name}: пропущено повреждённых строк: {out.stats.errors}")
        truncated_any = truncated_any or out.stats.truncated

    if zeek_dir is not None:
        z_out = ZeekCollector().read_dir(zeek_dir, max_bytes=max_bytes, max_events=max_events)
        events.extend(z_out.events)
        input_checksums[str(zeek_dir)] = z_out.stats.input_sha256
        source_stats.append(_stats_dict(z_out.stats))
        if z_out.stats.error_message:
            reasons.append(f"Zeek: {z_out.stats.error_message}")
        truncated_any = truncated_any or z_out.stats.truncated

    inventory: InventoryData | None = None
    if inventory_path is not None:
        inventory = load_inventory(inventory_path)
        input_checksums[str(inventory_path)] = None
        if inventory.errors:
            reasons.extend(inventory.errors)

    events = _deduplicate_events(events)
    window_end = max((e.timestamp for e in events), default=None) or run_now
    window_start = window_end - timedelta(minutes=analysis_cfg["window_minutes"])
    capture_start = min((e.timestamp for e in events), default=None)
    capture_end = max((e.timestamp for e in events), default=None)
    time_range = {
        "capture_start": capture_start.isoformat() if capture_start else None,
        "capture_end": capture_end.isoformat() if capture_end else None,
        "risk_window_start": window_start.isoformat(),
        "risk_window_end": window_end.isoformat(),
        "window_minutes": analysis_cfg["window_minutes"],
    }

    boundary = BoundaryResolver(
        internal_cidrs=tuple(profile.internal_cidrs) if profile else (),
        internal_domains=tuple(profile.internal_domains) if profile else (),
    )
    excluded_domains = tuple(boundary.internal_domains)
    detection = detect(
        events,
        dns_window_seconds=analysis_cfg["dns_window_seconds"],
        dns_query_threshold=analysis_cfg["dns_query_threshold"],
        boundary=boundary,
        excluded_domains=excluded_domains,
    )
    log.info(
        "detection_complete candidates=%d anomalies=%d methods=%s",
        len(detection.candidates),
        len(detection.anomalies),
        detection.methods,
    )

    validated_manual = list(manual_iocs or [])
    candidates_by_id = {c.ioc.id: c.ioc for c in detection.candidates}
    for ioc in validated_manual:
        candidates_by_id.setdefault(ioc.id, ioc)
    selected_iocs = list(candidates_by_id.values())[: analysis_cfg["max_indicators"]]
    if len(candidates_by_id) > len(selected_iocs):
        reasons.append(
            f"Обогащение усечено до {len(selected_iocs)} IOC из {len(candidates_by_id)} (analysis.max_indicators)"
        )

    policy = policy or OutboundPolicy()
    policy_warnings: list[str] = []
    results_by_ioc: dict[str, list[ProviderResult]] = {}
    for ioc in selected_iocs:
        results_by_ioc[ioc.id] = []
        decision = policy.check(ioc, mode)
        for provider in providers or []:
            if not provider.supports(ioc.type):
                results_by_ioc[ioc.id].append(
                    ProviderResult(
                        provider=provider.name,
                        ioc_id=ioc.id,
                        status=ProviderStatus.UNSUPPORTED,
                        checked_at=run_now,
                        error_code="unsupported_ioc_type",
                    )
                )
                continue
            if mode == Mode.LIVE and not decision.allowed:
                results_by_ioc[ioc.id].append(
                    ProviderResult(
                        provider=provider.name,
                        ioc_id=ioc.id,
                        status=ProviderStatus.POLICY_SKIPPED,
                        checked_at=run_now,
                        error_code=decision.reason,
                        cache_state=CacheState.BYPASS,
                    )
                )
                continue
            if mode == Mode.OFFLINE:
                results_by_ioc[ioc.id].append(
                    ProviderResult(
                        provider=provider.name,
                        ioc_id=ioc.id,
                        status=ProviderStatus.POLICY_SKIPPED,
                        checked_at=run_now,
                        error_code="offline_mode_no_network",
                        cache_state=CacheState.BYPASS,
                    )
                )
                continue
            lookup_ioc = decision.outbound_ioc or ioc
            res = provider.lookup(
                lookup_ioc, deep=deep, max_related=enrichment_cfg["max_related_per_ioc"]
            )
            if decision.coarser_match:
                res = ProviderResult(
                    provider=res.provider,
                    ioc_id=ioc.id,
                    status=res.status,
                    verdict=res.verdict,
                    directness=Directness.INDIRECT,
                    checked_at=res.checked_at,
                    data_as_of=res.data_as_of,
                    evidence_ids=res.evidence_ids,
                    details={**res.details, "coarser_match": "host_only_lookup"},
                    error_code=res.error_code,
                    cache_state=res.cache_state,
                    cache_age_seconds=res.cache_age_seconds,
                    related=res.related,
                )
            results_by_ioc[ioc.id].append(res)
        statuses = {r.provider: r.status.value for r in results_by_ioc[ioc.id]}
        log.info("enrichment_ioc ioc=%s statuses=%s", ioc.id, statuses)

    findings = correlate(
        events,
        detection.candidates,
        results_by_ioc,
        anomalies=detection.anomalies,
        window_end=window_end,
        window_minutes=analysis_cfg["window_minutes"],
    )
    manual_only = {i.id: i for i in validated_manual if i.id not in {f.ioc.id for f in findings}}
    for ioc in manual_only.values():
        findings.append(Finding(ioc=ioc, provider_results=results_by_ioc.get(ioc.id, [])))

    existing_findings = {finding.ioc.id: finding for finding in findings}
    related_summary: dict[str, Any] = {
        "enabled": False,
        "candidates": 0,
        "queried": 0,
        "findings_added": 0,
        "policy_denied": 0,
        "budget_limited": 0,
        "truncated_by_limit": 0,
        "merged_existing": 0,
        "unsupported": 0,
        "skipped_reason": None,
    }
    if related_pass:
        related_candidates: dict[str, IOC] = {}
        for ioc in selected_iocs:
            for res in results_by_ioc.get(ioc.id, []):
                for rel in res.related:
                    if rel.ioc.id not in {c.id for c in selected_iocs}:
                        related_candidates.setdefault(rel.ioc.id, rel.ioc)
        related_summary["candidates"] = len(related_candidates)
        limit = max(0, int(enrichment_cfg.get("related_pass_limit", 20)))
        if mode != Mode.LIVE:
            related_summary["skipped_reason"] = "mode_not_live"
        elif limit == 0:
            related_summary["skipped_reason"] = "limit_zero"
        else:
            related_summary["enabled"] = True
            related_summary["truncated_by_limit"] = max(0, len(related_candidates) - limit)
            provider_name = providers[0].name if providers else "tmh"
            for ioc in list(related_candidates.values())[:limit]:
                decision = policy.check(ioc, mode)
                if not decision.allowed:
                    result = ProviderResult(
                        provider=provider_name,
                        ioc_id=ioc.id,
                        status=ProviderStatus.POLICY_SKIPPED,
                        checked_at=run_now,
                        error_code=decision.reason,
                        cache_state=CacheState.BYPASS,
                    )
                    _add_related_finding(
                        ioc,
                        [result],
                        findings=findings,
                        existing=existing_findings,
                        summary=related_summary,
                    )
                    related_summary["policy_denied"] += 1
                    continue

                lookup_ioc = decision.outbound_ioc or ioc
                results: list[ProviderResult] = []
                for provider in providers or []:
                    if provider.supports(ioc.type):
                        result = provider.lookup(lookup_ioc, deep=False, max_related=0)
                        results.append(_coarser_related_result(result, ioc, decision))
                if not results:
                    results = [
                        ProviderResult(
                            provider="tmh",
                            ioc_id=ioc.id,
                            status=ProviderStatus.UNSUPPORTED,
                            checked_at=run_now,
                            error_code="no_provider_supports_ioc",
                            cache_state=CacheState.BYPASS,
                        )
                    ]
                    related_summary["unsupported"] += 1
                if any(_is_budget_limited(result) for result in results):
                    related_summary["budget_limited"] += 1
                else:
                    related_summary["queried"] += 1
                _add_related_finding(
                    ioc,
                    results,
                    findings=findings,
                    existing=existing_findings,
                    summary=related_summary,
                )
        log.info(
            "related_pass=%s",
            json.dumps(related_summary, ensure_ascii=False, sort_keys=True),
        )

    enabled_scoring = tuple(p.name for p in (providers or []) if p.scoring and _provider_enabled(p))
    enabled_context = tuple(
        p.name for p in (providers or []) if not p.scoring and _provider_enabled(p)
    )
    hunting = HuntingEngine(settings.section("response").get("retrospective_days"))
    notifier = notifier or TelegramNotifier()
    for finding in findings:
        finding.risk = assess_finding(
            finding,
            model=settings.section("risk")["model"],
            thresholds=settings.risk_thresholds,
            enabled_scoring_providers=enabled_scoring
            or ("virustotal", "opentip", "urlscan", "hybrid_analysis"),
            enabled_context_providers=enabled_context,
            policy=policy,
            mode=mode,
        )
        finding.recommendations = hunting.recommend(finding, profile)
        finding.actions = plan_actions(
            finding,
            finding.risk,
            planned_at=run_now,
            simulate_blocking=settings.section("response")["simulate_blocking"],
            notify_allowed=notify and settings.section("response")["telegram_enabled"],
            notify_all=notify_all or bool(settings.section("response").get("notify_all", False)),
        )
        for idx, action in enumerate(finding.actions):
            if action.type.value == "notify":
                n_res = notifier.send_finding(
                    finding,
                    case_id=case_id,
                    mode=mode,
                    notify_enabled=notify,
                    telegram_enabled=settings.section("response")["telegram_enabled"],
                )
                from dataclasses import replace

                finding.actions[idx] = replace(
                    action,
                    completed_at=run_now if not n_res.simulated else None,
                    status=_notification_action_status(n_res.status),
                    simulated=n_res.simulated,
                    notification_status=n_res.status,
                    error_code=n_res.error_code,
                    reason=f"{action.reason}; фактический статус: {n_res.status}",
                )

    graph = NetworkBuilder(
        resolver=boundary, max_nodes=settings.section("limits")["graph_nodes"]
    ).build(events, findings, inventory)
    ioc_graph = build_ioc_graph(findings)
    timeline = TimelineBuilder().build(
        events,
        findings,
        anomalies=detection.anomalies,
        risk_window_start=window_start,
        risk_window_end=window_end,
        timezone=profile.timezone if profile else "UTC",
    )
    geo_markers, geo_arcs, missing_geo = _build_geo(findings, graph, profile, geo_resolver, mode)

    status = "complete"
    if (
        reasons
        or truncated_any
        or any(
            r.status
            in {
                ProviderStatus.TIMEOUT,
                ProviderStatus.NETWORK_ERROR,
                ProviderStatus.RATE_LIMITED,
                ProviderStatus.AUTH_ERROR,
                ProviderStatus.INVALID_RESPONSE,
                ProviderStatus.MISSING_KEY,
            }
            for f in findings
            for r in f.provider_results
        )
    ):
        status = "partial"

    counters = {
        "events_total": len(events),
        "alerts_total": sum(f.alert_count for f in findings),
        "anomalies_total": len(detection.anomalies),
        "iocs_total": len(findings),
        "hosts_total": len(graph.hosts),
        "connections_total": len(graph.connections),
        "http_requests_used": getattr(getattr(providers[0], "budget", None), "used", 0)
        if providers
        else 0,
    }
    report_dict = build_report_dict(
        case_id=case_id,
        run_id=run_id,
        mode=mode,
        findings=findings,
        time_range=time_range,
        settings_digest=settings.digest,
        risk_model=settings.section("risk")["model"],
        source_stats=source_stats,
    )
    report_dict.setdefault("enrichment", {})["related_pass"] = related_summary
    intersections = intersect_observed({ioc.id for ioc in selected_iocs}, results_by_ioc)
    report_dict["enrichment"]["intersections"] = intersections
    log.info("enrichment_intersections count=%d", len(intersections))
    return CaseResult(
        case_id=case_id,
        run_id=run_id,
        mode=mode,
        status=status,
        reasons=reasons,
        events=events,
        source_stats=source_stats,
        input_checksums=input_checksums,
        findings=findings,
        graph=graph,
        ioc_graph=ioc_graph,
        timeline=timeline,
        geo_markers=geo_markers,
        geo_arcs=geo_arcs,
        missing_geo=missing_geo,
        time_range=time_range,
        settings_digest=settings.digest,
        tool_versions={"tmh": __version__, "risk_model": settings.section("risk")["model"]},
        counters=counters,
        report_dict=report_dict,
        anomalies=[a.to_dict() for a in detection.anomalies],
        detection_methods=detection.methods,
        policy_warnings=policy_warnings,
    )


def _provider_enabled(provider: Provider) -> bool:
    return bool(getattr(provider, "enabled", True))


def _stats_dict(stats: Any) -> dict[str, Any]:
    return {
        "source": stats.source,
        "path": stats.path,
        "input_sha256": stats.input_sha256,
        "records_read": stats.records_read,
        "events_emitted": stats.events_emitted,
        "errors": stats.errors,
        "truncated": stats.truncated,
        "error_message": stats.error_message,
        "error_lines": list(stats.error_lines),
    }


def _deduplicate_events(events: list[Event]) -> list[Event]:
    from dataclasses import replace

    seen_ids: set[str] = set()
    seen_community: dict[tuple[str, str], str] = {}
    seen_tuples: dict[tuple[str, str, str, int, int, str], list[tuple[float, str]]] = {}
    result: list[Event] = []
    flow_like = {"flow", "conn", "tls", "http", "dns"}
    for event in sorted(events, key=lambda e: (e.timestamp, e.source, e.id)):
        if event.id in seen_ids:
            continue
        seen_ids.add(event.id)
        if event.type.value in flow_like:
            cid = resolve_community_id(event)
            if cid:
                if cid != event.community_id:
                    event = replace(event, community_id=cid)
                ckey = (cid, event.type.value)
                if ckey in seen_community:
                    primary = seen_community[ckey]
                    result.append(
                        replace(
                            event,
                            fields={**event.fields, "correlated_with": primary, "counted": False},
                        )
                    )
                    continue
                seen_community[ckey] = event.id
            else:
                tkey = directed_tuple_key(event)
                if tkey is not None:
                    tkey_full = (*tkey, event.type.value)
                    ts = event.timestamp.timestamp()
                    overlaps = [
                        eid
                        for prev_ts, eid in seen_tuples.get(tkey_full, [])
                        if abs(ts - prev_ts) <= 2.0
                    ]
                    if overlaps:
                        result.append(
                            replace(
                                event,
                                fields={
                                    **event.fields,
                                    "correlated_with": overlaps[0],
                                    "dedup_method": "directed_5tuple_time_overlap",
                                    "counted": False,
                                },
                            )
                        )
                        continue
                    seen_tuples.setdefault(tkey_full, []).append((ts, event.id))
        result.append(event)
    return result


def _notification_action_status(status: str) -> Any:
    from tmh.domain.models import ActionStatus

    if status in {"sent", "simulated_demo_offline"}:
        return ActionStatus.SIMULATED if status.startswith("simulated") else ActionStatus.EXECUTED
    if status in {"skipped_not_enabled", "deduplicated"}:
        return ActionStatus.SKIPPED
    return ActionStatus.FAILED


def _build_geo(
    findings: list[Finding],
    graph: NetworkGraph,
    profile: InfrastructureProfile | None,
    geo_resolver: GeoIPResolver | None,
    mode: Mode,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    markers: list[dict[str, Any]] = []
    arcs: list[dict[str, Any]] = []
    missing: list[str] = []
    local_loc = (profile.local_location if profile else None) or {}
    local_lat = local_loc.get("latitude")
    local_lon = local_loc.get("longitude")
    for finding in findings:
        if finding.ioc.type.value != "ip":
            continue
        ip = finding.ioc.value
        if graph.hosts.get(f"host:{ip}") and graph.hosts[f"host:{ip}"].zone not in {
            "external",
            "unknown",
        }:
            continue
        loc = geo_resolver.lookup(ip) if geo_resolver else None
        if loc is None or loc.latitude is None or loc.longitude is None:
            missing.append(ip)
            continue
        marker = loc.to_dict()
        marker.update(
            {
                "ioc_id": finding.ioc.id,
                "origin": finding.ioc.origin.value,
                "risk_level": finding.risk.level.value if finding.risk else "low",
                "observations": finding.suspicious_observations,
                "hosts": finding.host_ids,
                "first_seen": finding.ioc.first_local_seen.isoformat()
                if finding.ioc.first_local_seen
                else None,
                "last_seen": finding.ioc.last_local_seen.isoformat()
                if finding.ioc.last_local_seen
                else None,
            }
        )
        markers.append(marker)
        if (
            finding.ioc.origin.value == "observed"
            and local_lat is not None
            and local_lon is not None
            and finding.host_ids
        ):
            arcs.append(
                {
                    "src_lon": local_lon,
                    "src_lat": local_lat,
                    "dst_lon": loc.longitude,
                    "dst_lat": loc.latitude,
                    "label": f"{finding.host_ids[0]} ↔ {ip} (наблюдавшаяся пара endpoints)",
                }
            )
    return markers, arcs, missing
