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


class ThreatFoxProvider(BaseProvider):
    name = "threatfox"
    scoring = False
    api_key_env = "THREATFOX_AUTH_KEY"
    base_url = "https://threatfox-api.abuse.ch/api/v1/"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(
            {IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
        ),
        min_interval_seconds=1.0,
        supports_deep=False,
        notes="IP может храниться как ip:port; submit не вызывается",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        del deep, max_related
        headers = {"Auth-Key": self.api_key, "Accept": "application/json"}
        body = (
            {"query": "search_hash", "hash": ioc.value}
            if ioc.type.is_hash
            else {"query": "search_ioc", "search_term": ioc.value, "exact_match": True}
        )
        payload, error = self._request_json(
            "POST", self.base_url, headers=headers, json_body=body, ioc=ioc
        )
        if error is not None:
            return error
        if not isinstance(payload, dict) or "query_status" not in payload:
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_query_status",
            )
        status = payload.get("query_status")
        if status == "no_result":
            return self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())
        if status != "ok":
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code=f"query_status_{status}",
            )
        records = payload.get("data")
        if not isinstance(records, list) or not records:
            return self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())

        matched_records: list[dict[str, Any]] = []
        has_exact = False
        references: list[str] = []
        malware_names: set[str] = set()
        max_confidence = 0
        first_seen = None
        last_seen = None
        wildcard_skipped = 0
        for rec in records:
            if not isinstance(rec, dict):
                continue
            raw_ioc = str(rec.get("ioc", "")).strip()
            if _is_wildcard(raw_ioc):
                wildcard_skipped += 1
                continue
            is_exact = raw_ioc == ioc.value
            if not is_exact and ioc.type == IOCType.IP and raw_ioc.startswith(f"{ioc.value}:"):
                port_part = raw_ioc.rsplit(":", 1)[-1]
                if not port_part.isdigit():
                    continue
            elif not is_exact:
                continue
            has_exact = has_exact or raw_ioc == ioc.value
            confidence = rec.get("confidence_level")
            if isinstance(confidence, int) and not isinstance(confidence, bool):
                max_confidence = max(max_confidence, confidence)
            family = rec.get("malware_printable") or rec.get("malware")
            if isinstance(family, str) and family:
                malware_names.add(family)
            ref = rec.get("reference")
            if isinstance(ref, str) and ref.startswith(("https://", "http://")):
                references.append(ref)
            fs = parse_timestamp(rec.get("first_seen"))
            ls = parse_timestamp(rec.get("last_seen"))
            if fs is not None and (first_seen is None or fs < first_seen):
                first_seen = fs
            if ls is not None and (last_seen is None or ls > last_seen):
                last_seen = ls
            matched_records.append(
                {
                    "ioc": raw_ioc,
                    "threat_type": rec.get("threat_type"),
                    "malware": family,
                    "confidence_level": confidence,
                    "first_seen": fs,
                    "last_seen": ls,
                    "reporter": rec.get("reporter"),
                }
            )
        if not matched_records:
            return self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())
        verdict = Verdict.MALICIOUS if max_confidence >= 75 or malware_names else Verdict.SUSPICIOUS
        details: dict[str, Any] = {
            "matched_records": matched_records[:10],
            "wildcard_skipped": wildcard_skipped,
            "match_precision": "exact" if has_exact else "ip_part_of_ip_port",
            "confidence_level": max_confidence,
            "malware_families": sorted(malware_names),
            "references": list(dict.fromkeys(references))[:5],
            "permalink": references[0] if references else "https://threatfox.abuse.ch/",
        }
        if first_seen is not None:
            details["first_seen"] = first_seen
        if last_seen is not None:
            details["last_seen"] = last_seen
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=verdict,
            directness=Directness.DIRECT if has_exact else Directness.INDIRECT,
            details=details,
            evidence_ids=tuple(f"threatfox:{r['ioc']}" for r in matched_records[:10]),
            data_as_of=last_seen,
        )


def _is_wildcard(value: str) -> bool:
    return (
        not value
        or "*" in value
        or value.startswith(("/", "^"))
        or value.endswith((".*", "$"))
        or ".*" in value
    )
