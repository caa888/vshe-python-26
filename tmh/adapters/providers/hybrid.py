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

HA_VERDICTS = {
    "malicious": Verdict.MALICIOUS,
    "suspicious": Verdict.SUSPICIOUS,
    "no specific threat": Verdict.BENIGN,
    "whitelisted": Verdict.BENIGN,
}


class HybridAnalysisProvider(BaseProvider):
    name = "hybrid_analysis"
    scoring = True
    api_key_env = "HYBRID_API_KEY"
    base_url = "https://www.hybrid-analysis.com/api/v2"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(IOCType),
        min_interval_seconds=1.0,
        supports_deep=False,
        notes="Поиск существующих отчётов о поведении образцов; скачивание образцов не выполняется",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        del deep, max_related
        headers = {
            "api-key": self.api_key,
            "User-Agent": "Falcon Sandbox",
            "Accept": "application/json",
        }
        if ioc.type.is_hash:
            payload, error = self._request_json(
                "GET",
                f"{self.base_url}/search/hash",
                headers=headers,
                params={"hash": ioc.value},
                ioc=ioc,
            )
        else:
            query = f"{ioc.type.value}:{ioc.value}"
            payload, error = self._request_json(
                "POST",
                f"{self.base_url}/search/terms",
                headers=headers,
                json_body={"query": query},
                ioc=ioc,
            )
        if error is not None:
            return error
        if not isinstance(payload, dict) or not isinstance(payload.get("reports"), list):
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_reports",
            )
        reports = payload["reports"]
        if not reports:
            return self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())
        report_verdicts: list[str] = []
        references: list[str] = []
        families: set[str] = set()
        latest = None
        has_direct = ioc.type.is_hash
        for report in reports:
            if not isinstance(report, dict):
                continue
            mapped = _map_ha_verdict(report.get("verdict"), report.get("threat_level"))
            report_verdicts.append(mapped.value)
            rep_type = str(report.get("type", "")).lower()
            if (ioc.type == IOCType.URL and rep_type == "url") or (
                ioc.type == IOCType.DOMAIN and rep_type in {"url", "domain"}
            ):
                has_direct = True
            job_id = report.get("job_id") or report.get("id") or report.get("sha256")
            if job_id:
                references.append(f"https://www.hybrid-analysis.com/sample/{job_id}")
            family = report.get("vx_family") or report.get("malware_family")
            if isinstance(family, str) and family:
                families.add(family)
            submitted = parse_timestamp(report.get("submitted_at") or report.get("created_at"))
            if submitted is not None and (latest is None or submitted > latest):
                latest = submitted
        best = _best_verdict(report_verdicts)
        details: dict[str, Any] = {
            "report_count": len(reports),
            "report_verdicts": report_verdicts,
            "scoring_eligible": ioc.type.is_hash,
            "malware_families": sorted(families),
            "references": references[:5],
            "permalink": references[0] if references else "https://www.hybrid-analysis.com/",
        }
        if latest is not None:
            details["analyzed_at"] = latest
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=best,
            directness=Directness.DIRECT if has_direct else Directness.INDIRECT,
            details=details,
            evidence_ids=tuple(f"hybrid:{r.split('/')[-1]}" for r in references[:10]),
            data_as_of=latest,
        )


def _map_ha_verdict(raw_verdict: Any, threat_level: Any) -> Verdict:
    if isinstance(raw_verdict, str) and raw_verdict.lower() in HA_VERDICTS:
        return HA_VERDICTS[raw_verdict.lower()]
    if isinstance(raw_verdict, int) and not isinstance(raw_verdict, bool):
        if raw_verdict == 5:
            return Verdict.MALICIOUS
        if raw_verdict in {3, 4}:
            return Verdict.SUSPICIOUS
        if raw_verdict in {1, 2}:
            return Verdict.BENIGN
    if isinstance(threat_level, int) and not isinstance(threat_level, bool):
        return {1: Verdict.SUSPICIOUS, 2: Verdict.MALICIOUS, 3: Verdict.UNKNOWN}.get(
            threat_level, Verdict.UNKNOWN
        )
    return Verdict.UNKNOWN


def _best_verdict(verdicts: list[str]) -> Verdict:
    for candidate in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.BENIGN):
        if candidate.value in verdicts:
            return candidate
    return Verdict.UNKNOWN
