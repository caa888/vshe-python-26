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


class UrlscanProvider(BaseProvider):
    name = "urlscan"
    scoring = True
    api_key_env = "URLSCAN_API_KEY"
    base_url = "https://urlscan.io/api/v1"
    capabilities = ProviderCapabilities(
        supported_types=frozenset({IOCType.IP, IOCType.DOMAIN, IOCType.URL}),
        min_interval_seconds=1.0,
        supports_deep=True,
        notes="Поиск по архивным сканам; /scan/ и отправка новых сканирований не вызываются",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        if ioc.type == IOCType.IP:
            query = f"ip:{ioc.value}"
        elif ioc.type == IOCType.DOMAIN:
            query = f"domain:{ioc.value}"
        else:
            query = f'page.url:"{ioc.value}"'
        headers = {"API-Key": self.api_key, "Accept": "application/json"}
        payload, error = self._request_json(
            "GET",
            f"{self.base_url}/search/",
            headers=headers,
            params={"q": query, "size": "10"},
            ioc=ioc,
        )
        if error is not None:
            return error
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=self.clock(),
                error_code="missing_results",
            )
        results = payload["results"]
        if not results:
            return self._result(
                ioc,
                ProviderStatus.NOT_FOUND,
                checked_at=self.clock(),
                details={"permalink": f"https://urlscan.io/search/#{query}"},
            )
        report_verdicts: list[str] = []
        has_direct = False
        malicious_count = 0
        suspicious_count = 0
        latest_scan = None
        references: list[str] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            page = item.get("page", {}) if isinstance(item.get("page"), dict) else {}
            verdicts = item.get("verdicts", {}) if isinstance(item.get("verdicts"), dict) else {}
            overall = (
                verdicts.get("overall", {}) if isinstance(verdicts.get("overall"), dict) else {}
            )
            page_domain = page.get("domain")
            page_ip = page.get("ip")
            page_url = page.get("url")
            is_direct = (
                (ioc.type == IOCType.DOMAIN and page_domain == ioc.value)
                or (ioc.type == IOCType.IP and page_ip == ioc.value)
                or (ioc.type == IOCType.URL and page_url == ioc.value)
            )
            has_direct = has_direct or is_direct
            is_malicious = overall.get("malicious") is True
            score = overall.get("score") or 0
            is_suspicious = (isinstance(score, (int, float)) and score >= 50) or (
                verdicts.get("urlscan", {}).get("verdict") == "suspicious"
                if isinstance(verdicts.get("urlscan"), dict)
                else False
            )
            if is_malicious:
                malicious_count += 1
                report_verdicts.append("malicious")
            elif is_suspicious:
                suspicious_count += 1
                report_verdicts.append("suspicious")
            else:
                report_verdicts.append("unknown")
            scan_time = parse_timestamp(
                item.get("task", {}).get("time") if isinstance(item.get("task"), dict) else None
            )
            if scan_time is not None and (latest_scan is None or scan_time > latest_scan):
                latest_scan = scan_time
            uuid = item.get("_id") or (item.get("task", {}) or {}).get("uuid")
            if isinstance(uuid, str):
                references.append(f"https://urlscan.io/result/{uuid}/")

        if malicious_count > 0:
            verdict = Verdict.MALICIOUS
        elif suspicious_count > 0:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.UNKNOWN
        directness = Directness.DIRECT if has_direct else Directness.INDIRECT
        details: dict[str, Any] = {
            "total_scans": len(results),
            "malicious_scans": malicious_count,
            "suspicious_scans": suspicious_count,
            "report_verdicts": report_verdicts,
            "references": references[:5],
            "permalink": references[0] if references else f"https://urlscan.io/search/#{query}",
        }
        if latest_scan is not None:
            details["scan_date"] = latest_scan
        if deep and references:
            details["deep_note"] = (
                "Получены метаданные поисковой выдачи; содержимое страниц не загружается"
            )
        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=verdict,
            directness=directness,
            details=details,
            evidence_ids=tuple(f"urlscan:{r.split('/')[-2]}" for r in references[:10]),
            data_as_of=latest_scan,
        )
