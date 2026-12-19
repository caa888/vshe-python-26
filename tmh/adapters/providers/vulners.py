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


class VulnersProvider(BaseProvider):
    name = "vulners"
    scoring = True
    api_key_env = "VULNERS_API_KEY"
    base_url = "https://vulners.com/api/v3"
    capabilities = ProviderCapabilities(
        supported_types=frozenset({IOCType.CVE}),
        min_interval_seconds=1.0,
        supports_deep=False,
        notes="Уязвимости CVE: официальный CVSS (NVD/CNA), EPSS, CISA KEV и AI-скор Vulners",
    )

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        del deep, max_related
        headers = {
            "X-Api-Key": self.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        doc, error = self._search_nvd(ioc, headers)
        if error is not None:
            return error
        record_kind = "nvd"
        if doc is None:
            doc, error = self._search_cvelist(ioc, headers)
            record_kind = "cvelist"
            if error is not None:
                return error
        if doc is None:
            return self._result(
                ioc,
                ProviderStatus.NOT_FOUND,
                checked_at=self.clock(),
                details={"cve": ioc.value},
            )
        return self._parse_document(ioc, doc, record_kind)

    def _search_nvd(
        self, ioc: IOC, headers: dict[str, str]
    ) -> tuple[dict[str, Any] | None, ProviderResult | None]:
        payload, error = self._request_json(
            "POST",
            f"{self.base_url}/search/lucene/",
            headers=headers,
            json_body={
                "query": f"id:{ioc.value} AND type:cve",
                "size": 3,
                "fields": ["*"],
            },
            ioc=ioc,
        )
        if error is not None:
            return None, error
        if not isinstance(payload, dict):
            return None, self._invalid_response(ioc, "unexpected_payload")
        if payload.get("result") not in {None, "OK"}:
            return None, self._api_error(ioc, payload)
        data = payload.get("data")
        if not isinstance(data, dict):
            return None, self._invalid_response(ioc, "missing_data_object")
        items = data.get("search")
        if items is None:
            return None, None
        if not isinstance(items, list):
            return None, self._invalid_response(ioc, "invalid_search_list")
        fallback: dict[str, Any] | None = None
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("_source"), dict):
                continue
            src = item["_source"]
            if src.get("id") == ioc.value or item.get("_id") == ioc.value:
                return src, None
            cvelist = src.get("cvelist")
            if fallback is None and isinstance(cvelist, list) and ioc.value in cvelist:
                fallback = src
        return fallback, None

    def _search_cvelist(
        self, ioc: IOC, headers: dict[str, str]
    ) -> tuple[dict[str, Any] | None, ProviderResult | None]:
        payload, error = self._request_json(
            "POST",
            f"{self.base_url}/search/id",
            headers=headers,
            json_body={"id": ioc.value, "fields": ["*"]},
            ioc=ioc,
        )
        if error is not None:
            return None, error
        if not isinstance(payload, dict):
            return None, self._invalid_response(ioc, "unexpected_payload")
        if payload.get("result") not in {None, "OK"}:
            return None, self._api_error(ioc, payload)
        data = payload.get("data")
        if not isinstance(data, dict):
            return None, self._invalid_response(ioc, "missing_data_object")
        raw_docs = data.get("documents")
        if raw_docs is None:
            return None, None
        if isinstance(raw_docs, dict):
            docs = [v for v in raw_docs.values() if isinstance(v, dict)]
        elif isinstance(raw_docs, list):
            docs = [v for v in raw_docs if isinstance(v, dict)]
        else:
            return None, self._invalid_response(ioc, "invalid_documents_type")
        for doc in docs:
            if doc.get("title") == ioc.value or doc.get("id") == f"CVELIST:{ioc.value}":
                return doc, None
        for doc in docs:
            cvelist = doc.get("cvelist")
            if isinstance(cvelist, list) and ioc.value in cvelist:
                return doc, None
        return (docs[0], None) if docs else (None, None)

    def _parse_document(self, ioc: IOC, doc: dict[str, Any], record_kind: str) -> ProviderResult:
        cvss = _extract_cvss(doc)
        cvss_score = cvss["score"]
        epss = _extract_epss(doc, ioc.value)
        raw_ench = doc.get("enchantments")
        enchantments: dict[str, Any] = raw_ench if isinstance(raw_ench, dict) else {}
        ai = _extract_ai_score(enchantments.get("score"))
        exploitation = _extract_exploitation(enchantments.get("exploitation"))

        if exploitation["cisa_kev"] or cvss_score >= 7.0:
            verdict = Verdict.MALICIOUS
        elif cvss_score >= 4.0:
            verdict = Verdict.SUSPICIOUS
        elif cvss_score > 0.0:
            verdict = Verdict.BENIGN
        else:
            verdict = Verdict.UNKNOWN

        published = parse_timestamp(doc.get("published"))
        modified = parse_timestamp(doc.get("modified"))
        data_as_of = modified or published

        cwe = (
            [c for c in doc.get("cwe", []) if isinstance(c, str)]
            if isinstance(doc.get("cwe"), list)
            else []
        )
        description = doc.get("description")
        if isinstance(description, str) and len(description) > 2000:
            description = description[:2000] + "…"

        references: list[str] = []
        href = doc.get("href")
        if isinstance(href, str) and href.startswith(("https://", "http://")):
            references.append(href)
        if record_kind == "nvd":
            references.append(f"https://nvd.nist.gov/vuln/detail/{ioc.value}")

        details: dict[str, Any] = {
            "cve": ioc.value,
            "record_kind": record_kind,
            "title": doc.get("title") if isinstance(doc.get("title"), str) else ioc.value,
            "description": description if isinstance(description, str) else "",
            "cvss_score": cvss_score,
            "cvss_severity": cvss["severity"],
            "cvss_version": cvss["version"],
            "cvss_vector": cvss["vector"],
            "cvss_source": cvss["source"],
            "epss_score": epss["score"],
            "epss_percentile": epss["percentile"],
            "epss_date": epss["date"],
            "vulners_ai_score": ai["value"],
            "cisa_kev": exploitation["cisa_kev"],
            "wild_exploited": exploitation["wild_exploited"],
            "exploit_sources_count": exploitation["exploit_sources_count"],
            "cwe": cwe,
            "references": references,
            "permalink": f"https://vulners.com/cve/{ioc.value}",
        }
        if published is not None:
            details["published_at"] = published
        if data_as_of is not None:
            details["modified_at"] = data_as_of

        return self._result(
            ioc,
            ProviderStatus.OK,
            checked_at=self.clock(),
            verdict=verdict,
            directness=Directness.DIRECT,
            details=details,
            evidence_ids=(f"vulners:{record_kind}:{ioc.value}",),
            data_as_of=data_as_of,
        )

    def _invalid_response(self, ioc: IOC, code: str) -> ProviderResult:
        return self._result(
            ioc, ProviderStatus.INVALID_RESPONSE, checked_at=self.clock(), error_code=code
        )

    def _api_error(self, ioc: IOC, payload: dict[str, Any]) -> ProviderResult:
        data = payload.get("data")
        err = payload.get("error") or (data.get("error") if isinstance(data, dict) else None)
        message = err if isinstance(err, str) else "vulners_api_error"
        return self._result(
            ioc,
            ProviderStatus.PROVIDER_ERROR,
            checked_at=self.clock(),
            error_code=message[:200],
        )


def _safe_score(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return max(0.0, min(10.0, float(value)))


def _extract_cvss(doc: dict[str, Any]) -> dict[str, Any]:
    primary = doc.get("cvss")
    if isinstance(primary, dict):
        score = _safe_score(primary.get("score"))
        if score > 0.0:
            return {
                "score": score,
                "severity": str(primary.get("severity") or _severity_for(score)).upper(),
                "version": str(primary.get("version") or ""),
                "vector": str(primary.get("vector") or ""),
                "source": str(primary.get("source") or ""),
            }
    candidates: list[Any] = []
    for container_key, sub_keys in (
        ("cvss4", ("cvssV40",)),
        ("cvss3", ("cvssV31", "cvssV30")),
        ("cvss2", ("cvssV2", "cvssV20")),
    ):
        container = doc.get(container_key)
        if isinstance(container, dict):
            for sub in sub_keys:
                entry = container.get(sub)
                if isinstance(entry, dict):
                    candidates.append((entry, container_key.replace("cvss", "")))
    for entry, default_version in candidates:
        score = _safe_score(entry.get("baseScore"))
        if score > 0.0:
            return {
                "score": score,
                "severity": str(entry.get("baseSeverity") or _severity_for(score)).upper(),
                "version": str(entry.get("version") or default_version),
                "vector": str(entry.get("vectorString") or ""),
                "source": str(entry.get("source") or ""),
            }
    return {"score": 0.0, "severity": "NONE", "version": "", "vector": "", "source": ""}


def _severity_for(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _extract_epss(doc: dict[str, Any], cve_id: str) -> dict[str, Any]:
    raw = doc.get("epss")
    entries = [e for e in raw if isinstance(e, dict)] if isinstance(raw, list) else []
    matching = [e for e in entries if e.get("cve") in {None, cve_id}] or entries
    best_score = 0.0
    best: dict[str, Any] = {}
    for entry in matching:
        val = entry.get("epss")
        if isinstance(val, (int, float)) and not isinstance(val, bool) and float(val) >= best_score:
            best_score = max(0.0, min(1.0, float(val)))
            best = entry
    percentile = best.get("percentile")
    return {
        "score": round(best_score, 5),
        "percentile": round(float(percentile), 5)
        if isinstance(percentile, (int, float)) and not isinstance(percentile, bool)
        else None,
        "date": best.get("date") if isinstance(best.get("date"), str) else None,
    }


def _extract_ai_score(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"value": None}
    val = raw.get("value")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return {"value": round(float(val), 2)}
    return {"value": None}


def _extract_exploitation(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"cisa_kev": False, "wild_exploited": False, "exploit_sources_count": 0}
    wild = [s for s in raw.get("wildExploitedSources", []) if isinstance(s, dict)]
    public = raw.get("exploitSources") or raw.get("exploits") or []
    public_list = [s for s in public if isinstance(s, dict)] if isinstance(public, list) else []
    return {
        "cisa_kev": any(s.get("type") == "cisa_kev" for s in wild),
        "wild_exploited": bool(wild),
        "exploit_sources_count": len(public_list),
    }
