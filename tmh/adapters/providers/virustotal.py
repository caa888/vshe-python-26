from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

from tmh.adapters.providers.base import BaseProvider, ProviderCapabilities
from tmh.domain.models import (
    IOC,
    Directness,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
    Verdict,
)
from tmh.domain.validation import InvalidIOCError, make_ioc_id, normalize_ioc

VT_COLLECTIONS = {
    IOCType.IP: "ip_addresses",
    IOCType.DOMAIN: "domains",
    IOCType.URL: "urls",
    IOCType.MD5: "files",
    IOCType.SHA1: "files",
    IOCType.SHA256: "files",
}

DEEP_RELATIONSHIPS = {
    IOCType.IP: ("resolutions", "communicating_files"),
    IOCType.DOMAIN: ("resolutions", "communicating_files", "historical_whois"),
    IOCType.URL: ("contacted_domains", "contacted_ips", "downloaded_files"),
    IOCType.MD5: ("contacted_domains", "contacted_ips"),
    IOCType.SHA1: ("contacted_domains", "contacted_ips"),
    IOCType.SHA256: ("contacted_domains", "contacted_ips"),
}

RELATION_MAP = {
    "resolutions": "resolved_to",
    "communicating_files": "contacted",
    "contacted_domains": "contacted",
    "contacted_ips": "contacted",
    "downloaded_files": "hosted",
    "historical_whois": "mentioned_in",
}


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotalProvider(BaseProvider):
    name = "virustotal"
    scoring = True
    api_key_env = "VT_API_KEY"
    base_url = "https://www.virustotal.com/api/v3"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(VT_COLLECTIONS),
        min_interval_seconds=15.0,
        daily_limit=500,
        supports_deep=True,
        notes="Public API: 4 req/min, 500 req/day, только учебное/некоммерческое использование",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        collection = VT_COLLECTIONS[ioc.type]
        object_id = vt_url_id(ioc.value) if ioc.type == IOCType.URL else ioc.value
        url = f"{self.base_url}/{collection}/{object_id}"
        headers = {"x-apikey": self.api_key, "Accept": "application/vnd.api+json"}
        payload, error = self._request_json("GET", url, headers=headers, ioc=ioc)
        if error is not None:
            return error
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_data_object",
            )
        attributes = payload["data"].get("attributes", {})
        if not isinstance(attributes, dict):
            attributes = {}
        stats = attributes.get("last_analysis_stats")
        verdict = _vt_verdict(stats)
        details: dict[str, Any] = {
            "last_analysis_stats": stats if isinstance(stats, dict) else {},
            "reputation": attributes.get("reputation"),
            "permalink": f"https://www.virustotal.com/gui/{collection}/{object_id}",
        }
        for src_key, dst_key in (
            ("last_analysis_date", "last_analysis_date"),
            ("first_seen", "first_seen"),
            ("last_seen", "last_seen"),
            ("creation_date", "created_at"),
        ):
            dt = _epoch_to_dt(attributes.get(src_key))
            if dt is not None:
                details[dst_key] = dt
        related: tuple[RelatedIOC, ...] = ()
        if deep and self.capabilities.supports_deep:
            related, rel_notes = self._fetch_relationships(
                collection, object_id, ioc, headers, max_related
            )
            if rel_notes:
                details["relationship_notes"] = rel_notes
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=verdict,
            directness=Directness.DIRECT,
            details=details,
            evidence_ids=(f"vt:{collection}:{object_id}",),
            related=related,
            data_as_of=details.get("last_analysis_date"),
        )

    def _fetch_relationships(
        self,
        collection: str,
        object_id: str,
        ioc: IOC,
        headers: dict[str, str],
        max_related: int,
    ) -> tuple[tuple[RelatedIOC, ...], list[str]]:
        related: list[RelatedIOC] = []
        notes: list[str] = []
        for rel in DEEP_RELATIONSHIPS.get(ioc.type, ()):
            if len(related) >= max_related:
                notes.append(f"достигнут лимит {max_related} связей")
                self.budget.truncated_notes.append(
                    f"{self.name}: достигнут лимит {max_related} связей"
                )
                break
            url = f"{self.base_url}/{collection}/{object_id}/relationships/{rel}"
            payload, error = self._request_json(
                "GET", url, headers=headers, ioc=ioc, optional_context=True
            )
            if error is not None:
                notes.append(f"{rel}: {error.status.value} ({error.error_code})")
                continue
            if not isinstance(payload, dict):
                continue
            items = payload.get("data", [])
            if not isinstance(items, list):
                continue
            if len(items) + len(related) > max_related:
                notes.append(f"связи {rel} усечены до {max_related}")
                self.budget.truncated_notes.append(
                    f"{self.name}: связи {rel} усечены до {max_related}"
                )
            for item in items[: max(0, max_related - len(related))]:
                parsed = _parse_related(item, RELATION_MAP.get(rel, "associated_with"), self.name)
                if parsed is not None and parsed.ioc.id != ioc.id:
                    related.append(parsed)
        return tuple(related), notes


def _vt_verdict(stats: Any) -> Verdict:
    if not isinstance(stats, dict):
        return Verdict.UNKNOWN
    m = stats.get("malicious", 0)
    s = stats.get("suspicious", 0)
    h = stats.get("harmless", 0)
    if isinstance(m, int) and m >= 3:
        return Verdict.MALICIOUS
    if (isinstance(m, int) and m >= 1) or (isinstance(s, int) and s >= 1):
        return Verdict.SUSPICIOUS
    if isinstance(h, int) and h > 0 and m == 0 and s == 0:
        return Verdict.BENIGN
    return Verdict.UNKNOWN


def _epoch_to_dt(value: Any) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _parse_related(item: Any, relation: str, source: str) -> RelatedIOC | None:
    if not isinstance(item, dict):
        return None
    vt_type = item.get("type")
    item_id = item.get("id")
    if not isinstance(item_id, str):
        return None
    raw_value = item_id.split(":", 1)[-1]
    if vt_type == "url":
        raw_value = item.get("attributes", {}).get("url", raw_value)
    try:
        kind, canonical = normalize_ioc(raw_value)
    except InvalidIOCError:
        return None
    return RelatedIOC(
        ioc=IOC(make_ioc_id(kind, canonical), kind, canonical, IOCOrigin.RELATED),
        relation_type=relation,
        directness=Directness.INDIRECT,
        reference=f"https://www.virustotal.com/gui/{vt_type}/{item_id}",
    )
