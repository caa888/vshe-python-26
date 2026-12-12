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

ZONE_VERDICTS = {
    "red": Verdict.MALICIOUS,
    "orange": Verdict.SUSPICIOUS,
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
        notes="Только lookup существующих сведений; scan/file не вызывается",
    )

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
        verdict = ZONE_VERDICTS.get(zone, Verdict.UNKNOWN)
        categories = payload.get("Categories") or payload.get("categories") or []
        details: dict[str, Any] = {
            "zone": zone if zone in ZONE_VERDICTS else "unknown",
            "raw_zone": raw_zone,
            "categories": categories if isinstance(categories, list) else [],
            "permalink": f"https://opentip.kaspersky.com/{ioc.value}",
        }
        if not zone or zone not in ZONE_VERDICTS:
            return self._result(
                ioc,
                ProviderStatus.OK,
                checked_at=self.clock(),
                verdict=Verdict.UNKNOWN,
                directness=Directness.DIRECT,
                details=details,
                evidence_ids=(f"opentip:{path}:{ioc.value}",),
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
