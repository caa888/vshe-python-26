from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from tmh.domain.detection import Anomaly
from tmh.domain.models import Event, EventType, Finding


@dataclass(frozen=True)
class TimelineItem:
    id: str
    timestamp: datetime | None
    display_time: str | None
    kind: str
    source: str
    ioc_id: str | None
    host_ip: str | None
    description: str
    evidence_ref: str | None
    is_external_analysis: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "display_time": self.display_time,
            "kind": self.kind,
            "source": self.source,
            "ioc_id": self.ioc_id,
            "host_ip": self.host_ip,
            "description": self.description,
            "evidence_ref": self.evidence_ref,
            "is_external_analysis": self.is_external_analysis,
        }


@dataclass(frozen=True)
class Timeline:
    items: list[TimelineItem]
    capture_start: datetime | None
    capture_end: datetime | None
    risk_window_start: datetime | None
    risk_window_end: datetime | None
    timezone: str
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [i.to_dict() for i in self.items],
            "capture_start": self.capture_start.isoformat() if self.capture_start else None,
            "capture_end": self.capture_end.isoformat() if self.capture_end else None,
            "risk_window_start": self.risk_window_start.isoformat()
            if self.risk_window_start
            else None,
            "risk_window_end": self.risk_window_end.isoformat() if self.risk_window_end else None,
            "timezone": self.timezone,
            "notes": self.notes,
        }


class TimelineBuilder:
    def build(
        self,
        events: list[Event],
        findings: list[Finding],
        *,
        anomalies: list[Anomaly] | None = None,
        risk_window_start: datetime | None = None,
        risk_window_end: datetime | None = None,
        timezone: str = "UTC",
    ) -> Timeline:
        try:
            tz = ZoneInfo(timezone)
        except ZoneInfoNotFoundError:
            tz = ZoneInfo("UTC")
            timezone = "UTC"
        items: list[TimelineItem] = []
        notes: list[str] = []
        capture_start = min((e.timestamp for e in events), default=None)
        capture_end = max((e.timestamp for e in events), default=None)

        for anomaly in anomalies or []:
            items.append(
                TimelineItem(
                    id=anomaly.id,
                    timestamp=datetime.fromisoformat(anomaly.window_start),
                    display_time=_display(datetime.fromisoformat(anomaly.window_start), tz),
                    kind="anomaly",
                    source="local_detector",
                    ioc_id=anomaly.ioc.id,
                    host_ip=anomaly.internal_ip,
                    description=f"DNS-аномалия: {anomaly.count} запросов (порог {anomaly.threshold}); {anomaly.limitations[-1]}",
                    evidence_ref=anomaly.event_ids[0] if anomaly.event_ids else None,
                )
            )

        seen_iocs: set[str] = set()
        suspicious_ids = {eid for f in findings for eid in f.event_ids}
        for event in sorted(events, key=lambda e: (e.timestamp, e.source, e.id)):
            if event.type == EventType.ALERT:
                items.append(
                    TimelineItem(
                        id=f"tl:{event.id}",
                        timestamp=event.timestamp,
                        display_time=_display(event.timestamp, tz),
                        kind="alert",
                        source=event.source,
                        ioc_id=None,
                        host_ip=event.src_ip,
                        description=f"Suricata alert (severity {event.severity}): {event.signature}",
                        evidence_ref=event.evidence_ref,
                    )
                )
            elif event.id in suspicious_ids:
                items.append(
                    TimelineItem(
                        id=f"tl:{event.id}",
                        timestamp=event.timestamp,
                        display_time=_display(event.timestamp, tz),
                        kind="observation",
                        source=event.source,
                        ioc_id=None,
                        host_ip=event.src_ip,
                        description=f"Наблюдение {event.type.value}: {event.src_ip} -> {event.dst_ip}",
                        evidence_ref=event.evidence_ref,
                    )
                )

        for finding in findings:
            if finding.ioc.first_local_seen is not None:
                items.append(
                    TimelineItem(
                        id=f"tl:first:{finding.ioc.id}",
                        timestamp=finding.ioc.first_local_seen,
                        display_time=_display(finding.ioc.first_local_seen, tz),
                        kind="first_observed",
                        source="correlation",
                        ioc_id=finding.ioc.id,
                        host_ip=None,
                        description=f"Первое локальное наблюдение IOC {finding.ioc.id}",
                        evidence_ref=finding.event_ids[0] if finding.event_ids else None,
                    )
                )
            for res in finding.provider_results:
                if res.checked_at is not None:
                    items.append(
                        TimelineItem(
                            id=f"tl:ti:{res.provider}:{finding.ioc.id}",
                            timestamp=res.checked_at,
                            display_time=_display(res.checked_at, tz),
                            kind="ti_enrichment",
                            source=res.provider,
                            ioc_id=finding.ioc.id,
                            host_ip=None,
                            description=f"Время обогащения TI ({res.provider}: {res.status.value}) — не время атаки",
                            evidence_ref=res.evidence_ids[0] if res.evidence_ids else None,
                            is_external_analysis=True,
                        )
                    )
        del seen_iocs
        items.sort(key=lambda i: (i.timestamp or datetime.max.replace(tzinfo=None), i.source, i.id))
        if not items:
            notes.append("В выбранном наборе нет событий для временной реконструкции")
        notes.append("Порядок при равных метках: source, event ID; причинная связь не выводится")
        notes.append("Дата TI enrichment — время анализа, а не момент атаки")
        return Timeline(
            items=items,
            capture_start=capture_start,
            capture_end=capture_end,
            risk_window_start=risk_window_start,
            risk_window_end=risk_window_end,
            timezone=timezone,
            notes=notes,
        )


def _display(ts: datetime, tz: ZoneInfo) -> str:
    return ts.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")
