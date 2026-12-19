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
from tmh.domain.validation import parse_timestamp


class OtxProvider(BaseProvider):
    name = "otx"
    scoring = False
    api_key_env = "OTX_API_KEY"
    base_url = "https://otx.alienvault.com/api/v1/indicators"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(
            {IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
        ),
        min_interval_seconds=1.0,
        supports_deep=False,
        notes="Публикация в Pulse — контекст угрозы, а не доказательство компрометации",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        del deep, max_related
        if ioc.type == IOCType.IP:
            otx_type = "IPv6" if ":" in ioc.value else "IPv4"
        elif ioc.type == IOCType.DOMAIN:
            otx_type = "domain"
        elif ioc.type == IOCType.URL:
            otx_type = "url"
        else:
            otx_type = "file_hash"
        headers = {"X-OTX-API-KEY": self.api_key, "Accept": "application/json"}
        payload, error = self._request_json(
            "GET",
            f"{self.base_url}/{otx_type}/{ioc.value}/general",
            headers=headers,
            ioc=ioc,
        )
        if error is not None:
            return error
        if not isinstance(payload, dict) or not isinstance(payload.get("pulse_info"), dict):
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_pulse_info",
            )
        pulse_info = payload["pulse_info"]
        count = pulse_info.get("count", 0)
        pulses_raw = pulse_info.get("pulses", [])
        if not isinstance(count, int) or count == 0 or not pulses_raw:
            return self._result(
                ioc,
                ProviderStatus.NOT_FOUND,
                checked_at=self.clock(),
                details={"pulse_count": 0},
            )
        pulses: list[dict[str, Any]] = []
        references: list[str] = []
        tags: set[str] = set()
        latest_created = None
        for pulse in pulses_raw[:10]:
            if not isinstance(pulse, dict):
                continue
            pulse_id = pulse.get("id")
            created = parse_timestamp(pulse.get("created"))
            if created is not None and (latest_created is None or created > latest_created):
                latest_created = created
            for tag in pulse.get("tags", []) or []:
                if isinstance(tag, str):
                    tags.add(tag)
            for ref in pulse.get("references", []) or []:
                if isinstance(ref, str) and ref.startswith(("https://", "http://")):
                    references.append(ref)
            pulses.append(
                {
                    "id": pulse_id,
                    "name": pulse.get("name"),
                    "author": pulse.get("author_name"),
                    "created": created,
                    "modified": parse_timestamp(pulse.get("modified")),
                    "tags": pulse.get("tags", []),
                }
            )
        permalink = f"https://otx.alienvault.com/indicator/{otx_type}/{ioc.value}"
        details: dict[str, Any] = {
            "pulse_count": count,
            "pulses": pulses,
            "tags": sorted(tags),
            "references": list(dict.fromkeys(references))[:10],
            "permalink": permalink,
        }
        if latest_created is not None:
            details["published_at"] = latest_created
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=Verdict.RELATED,
            directness=Directness.INDIRECT,
            details=details,
            evidence_ids=tuple(f"otx:{p['id']}" for p in pulses if p.get("id")),
            data_as_of=latest_created,
        )
