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
    base_url = "https://hybrid-analysis.com/api/v2"
    capabilities = ProviderCapabilities(
        supported_types=frozenset(
            {IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
        ),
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
        if isinstance(payload, dict) and isinstance(payload.get("reports"), list):
            reports = payload["reports"]
        elif isinstance(payload, list):
            reports = payload
        else:
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_reports",
            )
        if not reports:
            return self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())

        report_verdicts: list[str] = []
        references: list[str] = []
        evidence_ids: list[str] = []
        families: set[str] = set()
        latest = None
        error_reports = 0
        has_direct = ioc.type.is_hash
        for report in reports:
            if not isinstance(report, dict):
                continue
            if str(report.get("state", "")).upper() == "ERROR" and report.get("verdict") is None:
                error_reports += 1
                continue
            mapped = _map_ha_verdict(report.get("verdict"), report.get("threat_level"))
            report_verdicts.append(mapped.value)
            rep_type = str(report.get("type") or "").lower()
            if (ioc.type == IOCType.URL and rep_type == "url") or (
                ioc.type == IOCType.DOMAIN and rep_type in {"url", "domain"}
            ):
                has_direct = True
            sha256 = report.get("sha256")
            env_id = report.get("environment_id")
            sample_hash = ioc.value if ioc.type.is_hash else sha256
            if isinstance(sample_hash, str) and sample_hash:
                suffix = f"?environmentId={env_id}" if isinstance(env_id, int) else ""
                references.append(f"https://www.hybrid-analysis.com/sample/{sample_hash}{suffix}")
            report_id = report.get("id") or report.get("job_id")
            if report_id:
                evidence_ids.append(f"hybrid:report:{report_id}")
            family = report.get("vx_family") or report.get("malware_family")
            if isinstance(family, str) and family:
                families.add(family)
            submitted = parse_timestamp(
                report.get("analysis_start_time")
                or report.get("submitted_at")
                or report.get("created_at")
            )
            if submitted is not None and (latest is None or submitted > latest):
                latest = submitted

        if not report_verdicts:
            return self._result(
                ioc,
                ProviderStatus.OK,
                checked_at=self.clock(),
                verdict=Verdict.UNKNOWN,
                directness=Directness.DIRECT if has_direct else Directness.INDIRECT,
                details={
                    "report_count": len(reports),
                    "error_reports": error_reports,
                    "report_verdicts": [],
                    "scoring_eligible": ioc.type.is_hash,
                    "note": "Все отчёты завершились с ошибкой анализа (state=ERROR)",
                },
            )

        best = _best_verdict(report_verdicts)
        permalink = (
            f"https://www.hybrid-analysis.com/sample/{ioc.value}"
            if ioc.type.is_hash
            else (references[0] if references else "https://www.hybrid-analysis.com/")
        )
        details: dict[str, Any] = {
            "report_count": len(reports),
            "successful_reports": len(report_verdicts),
            "error_reports": error_reports,
            "report_verdicts": report_verdicts,
            "scoring_eligible": ioc.type.is_hash,
            "malware_families": sorted(families),
            "references": list(dict.fromkeys(references))[:5],
            "permalink": permalink,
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
            evidence_ids=tuple(evidence_ids[:10]),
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
