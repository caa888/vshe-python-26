from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from tmh.domain.detection import extract_event_iocs
from tmh.domain.models import (
    IOC,
    CacheState,
    Candidate,
    Directness,
    Event,
    EventType,
    Finding,
    IOCType,
    ProviderResult,
    Relationship,
    Sighting,
    TimeKind,
)
from tmh.domain.validation import InvalidIOCError, normalize_domain, normalize_url

if TYPE_CHECKING:
    from tmh.domain.detection import Anomaly


def correlate(
    events: list[Event],
    candidates: list[Candidate],
    provider_results: dict[str, list[ProviderResult]],
    *,
    anomalies: list[Anomaly] | None = None,
    window_end: datetime | None = None,
    window_minutes: int = 60,
) -> list[Finding]:
    events_by_id = {e.id: e for e in events}
    by_id: dict[str, Finding] = {}
    anomaly_counts: Counter[str] = Counter()
    for anomaly in anomalies or []:
        anomaly_counts[anomaly.ioc.id] += 1

    for candidate in candidates:
        ioc = _with_local_window(candidate.ioc, events_by_id, candidate.event_ids)
        finding = by_id.get(ioc.id)
        if finding is None:
            finding = Finding(ioc=ioc)
            by_id[ioc.id] = finding
        for eid in candidate.event_ids:
            if eid not in finding.event_ids:
                finding.event_ids.append(eid)
        if candidate.internal_ip:
            host_id = f"host:{candidate.internal_ip}"
            if host_id not in finding.host_ids:
                finding.host_ids.append(host_id)

    for event in events:
        if window_end is not None and event.timestamp < window_end - timedelta(
            minutes=window_minutes
        ):
            continue
        for ioc in extract_event_iocs(event):
            finding = by_id.get(ioc.id)
            if finding is not None and event.id not in finding.event_ids:
                _attach_event(finding, event)

    for ioc_id, finding in by_id.items():
        related_events = [events_by_id[eid] for eid in finding.event_ids if eid in events_by_id]
        finding.alert_count = sum(
            1
            for e in related_events
            if e.type == EventType.ALERT and e.fields.get("counted") is not False
        )
        finding.anomaly_count = anomaly_counts.get(ioc_id, 0)
        severities = [e.severity for e in related_events if e.severity is not None]
        finding.max_severity = min(severities) if severities else None
        finding.provider_results = list(provider_results.get(ioc_id, []))
        for res in finding.provider_results:
            for rel in res.related:
                finding.relationships.append(
                    Relationship(
                        from_id=ioc_id,
                        to_id=rel.ioc.id,
                        relation_type=rel.relation_type,
                        source=res.provider,
                        directness=rel.directness,
                        observed_at=rel.observed_at,
                        evidence_ids=res.evidence_ids,
                    )
                )
            finding.sightings.extend(_provider_sightings(ioc_id, res))
        finding.relationships.extend(_local_host_relationships(finding))

    return sorted(by_id.values(), key=lambda f: (-f.suspicious_observations, f.ioc.id))


def _with_local_window(ioc: IOC, events_by_id: dict[str, Event], event_ids: tuple[str, ...]) -> IOC:
    timestamps = [events_by_id[eid].timestamp for eid in event_ids if eid in events_by_id]
    return IOC(
        id=ioc.id,
        type=ioc.type,
        value=ioc.value,
        origin=ioc.origin,
        first_local_seen=min(timestamps) if timestamps else ioc.first_local_seen,
        last_local_seen=max(timestamps) if timestamps else ioc.last_local_seen,
        evidence_ids=event_ids,
    )


def _attach_event(finding: Finding, event: Event) -> None:
    if event.fields.get("counted") is False:
        return
    finding.event_ids.append(event.id)
    if event.type == EventType.ALERT:
        finding.alert_count += 1
        if event.severity is not None and (
            finding.max_severity is None or event.severity < finding.max_severity
        ):
            finding.max_severity = event.severity


def _local_host_relationships(finding: Finding) -> list[Relationship]:
    return [
        Relationship(
            from_id=finding.ioc.id,
            to_id=host_id,
            relation_type="observed_on",
            source="local",
            directness=Directness.DIRECT,
            observed_at=finding.ioc.last_local_seen,
            evidence_ids=tuple(finding.event_ids[:20]),
        )
        for host_id in finding.host_ids
    ]


def _provider_sightings(ioc_id: str, res: ProviderResult) -> list[Sighting]:
    sightings: list[Sighting] = []
    details = res.details
    date_fields = (
        ("first_seen", TimeKind.FIRST_SEEN, "first_seen"),
        ("last_seen", TimeKind.LAST_SEEN, "last_seen"),
        ("last_analysis_date", TimeKind.ANALYZED, "last_analysis_date"),
        ("scan_date", TimeKind.ANALYZED, "scan_date"),
        ("published_at", TimeKind.PUBLISHED, "published"),
        ("created_at", TimeKind.PUBLISHED, "created_at"),
    )
    for key, kind, label in date_fields:
        raw = details.get(key)
        if isinstance(raw, datetime):
            sightings.append(
                Sighting(
                    ioc_id=ioc_id,
                    source=res.provider,
                    kind=label,
                    timestamp=raw,
                    time_kind=kind,
                    reference=_safe_ref(details.get("permalink") or details.get("reference")),
                    description=f"{res.provider}: {label} ({res.verdict.value})",
                )
            )
    if res.checked_at is not None:
        sightings.append(
            Sighting(
                ioc_id=ioc_id,
                source=res.provider,
                kind="retrieved",
                timestamp=res.checked_at,
                time_kind=TimeKind.RETRIEVED,
                reference=None,
                description=f"Получение сведений {res.provider}: {res.status.value}",
            )
        )
    return sightings


def _safe_ref(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith(("https://", "http://")):
        return None
    return value


def build_manual_finding(ioc: IOC, results: list[ProviderResult]) -> Finding:
    return Finding(ioc=ioc, provider_results=list(results))


def match_ioc_to_event(ioc: IOC, event: Event) -> bool:
    if ioc.type == IOCType.IP:
        return ioc.value in {event.src_ip, event.dst_ip}
    if ioc.type == IOCType.DOMAIN:
        for raw in (event.dns_query, event.tls_sni, event.http_host):
            if not raw:
                continue
            try:
                if normalize_domain(raw) == ioc.value:
                    return True
            except InvalidIOCError:
                continue
        return False
    if ioc.type == IOCType.URL:
        if not event.http_host or not event.http_path:
            return False
        try:
            normalized, _ = normalize_url(f"http://{event.http_host}{event.http_path}")
            normalized_tls, _ = normalize_url(f"https://{event.http_host}{event.http_path}")
            return ioc.value in {normalized, normalized_tls}
        except InvalidIOCError:
            return False
    if ioc.type.is_hash:
        return event.hashes.get(ioc.type.value) == ioc.value
    return False


def intersect_observed(
    local_ids: set[str],
    results_by_ioc: dict[str, list[ProviderResult]],
) -> list[dict[str, object]]:
    """Шаг 3: один и тот же IOC встретился в локальных данных и в кэше или ответе API."""
    seen: dict[str, set[str]] = {ioc_id: {"local"} for ioc_id in local_ids}
    for results in results_by_ioc.values():
        for result in results:
            if result.cache_state == CacheState.BYPASS:
                continue
            origin = "cache" if result.cache_state == CacheState.HIT else "api"
            if result.status.is_successful or result.cache_state == CacheState.HIT:
                seen.setdefault(result.ioc_id, set()).add(f"{origin}:{result.provider}")
            for related in result.related:
                seen.setdefault(related.ioc.id, set()).add(f"{origin}:{result.provider}")
    return [
        {"ioc_id": ioc_id, "sources": sorted(sources)}
        for ioc_id, sources in sorted(seen.items())
        if len(sources) >= 2
    ]


__all__ = [
    "build_manual_finding",
    "correlate",
    "intersect_observed",
    "match_ioc_to_event",
]
