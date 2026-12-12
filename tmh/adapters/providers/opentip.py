from __future__ import annotations

from typing import Any

from tmh.adapters.providers.base import BaseProvider, ProviderCapabilities
from tmh.domain.models import (
    IOC,
    Directness,
    IOCType,
    ProviderResult,
    ProviderStatus,
    Verdict,
)

OPENTIP_PATHS = {
    IOCType.IP: "ip",
    IOCType.DOMAIN: "domain",
    IOCType.URL: "url",
    IOCType.MD5: "hash",
    IOCType.SHA1: "hash",
    IOCType.SHA256: "hash",
}

HOST_ZONE_VERDICTS = {
    "red": Verdict.MALICIOUS,
    "orange": Verdict.SUSPICIOUS,
    "yellow": Verdict.SUSPICIOUS,
    "green": Verdict.BENIGN,
}

HASH_ZONE_VERDICTS = {
    "red": Verdict.MALICIOUS,
    "yellow": Verdict.SUSPICIOUS,
    "green": Verdict.BENIGN,
}


class OpenTipProvider(BaseProvider):
    name = "opentip"
    scoring = True
    api_key_env = "OPENTIP_API_KEY"
    base_url = "https://opentip.kaspersky.com/api/v1"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(OPENTIP_PATHS),
        min_interval_seconds=1.0,
        supports_deep=False,
        notes="Только lookup существующих сведений; URL >2000 символов не запрашивается; scan/file не вызывается",
    )

    def validate_ioc(self, ioc: IOC) -> ProviderResult | None:
        if ioc.type == IOCType.URL and len(ioc.value) > 2000:
            return self._result(
                ioc,
                ProviderStatus.UNSUPPORTED,
                checked_at=self.clock(),
                error_code="url_exceeds_2000_chars",
            )
        return None

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        del deep, max_related
        path = OPENTIP_PATHS[ioc.type]
        headers = {"x-api-key": self.api_key, "Accept": "application/json"}
        payload, error = self._request_json(
            "GET",
            f"{self.base_url}/search/{path}",
            headers=headers,
            params={"request": ioc.value},
            ioc=ioc,
        )
        if error is not None:
            return error
        if not isinstance(payload, dict):
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="expected_object",
            )
        raw_zone = payload.get("Zone", payload.get("zone"))
        zone = str(raw_zone).strip().lower() if raw_zone else ""
        mapping = HASH_ZONE_VERDICTS if ioc.type.is_hash else HOST_ZONE_VERDICTS
        verdict = mapping.get(zone, Verdict.UNKNOWN)
        categories = payload.get("Categories") or payload.get("categories") or []
        details: dict[str, Any] = {
            "zone": zone if zone in mapping else "unknown",
            "raw_zone": raw_zone,
            "object_kind": "hash" if ioc.type.is_hash else "host",
            "categories": categories if isinstance(categories, list) else [],
            "permalink": f"https://opentip.kaspersky.com/{ioc.value}",
        }
        if zone == "orange" and ioc.type.is_hash:
            details["zone_note"] = (
                "Orange не используется для хешей OpenTIP — трактуется как unknown"
            )
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=verdict,
            directness=Directness.DIRECT,
            details=details,
            evidence_ids=(f"opentip:{path}:{ioc.value}",),
        )
