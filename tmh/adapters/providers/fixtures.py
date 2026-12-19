from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from tmh.adapters.providers.base import BaseProvider, ProviderCapabilities
from tmh.domain.models import (
    IOC,
    CacheState,
    Directness,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
    Verdict,
)

DEMO_NOW = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)

SYNTHETIC_RESPONSES: dict[str, dict[str, dict[str, Any]]] = {
    "virustotal": {
        "ip:203.0.113.10": {
            "verdict": "malicious",
            "stats": {"malicious": 8, "suspicious": 0, "harmless": 55, "undetected": 29},
            "last_analysis_date": datetime(2026, 12, 12, 10, 0, tzinfo=UTC),
            "related": [("domain:update-sync.example.com", "resolved_to")],
        },
        "ip:198.51.100.20": {
            "verdict": "malicious",
            "stats": {"malicious": 2, "suspicious": 0, "harmless": 60, "undetected": 30},
            "last_analysis_date": datetime(2026, 12, 11, 9, 30, tzinfo=UTC),
        },
        "ip:198.51.100.44": {
            "verdict": "suspicious",
            "stats": {"malicious": 1, "suspicious": 0, "harmless": 62, "undetected": 29},
            "last_analysis_date": datetime(2026, 12, 10, 8, 15, tzinfo=UTC),
        },
        "domain:update-sync.example.com": {
            "verdict": "benign",
            "stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 22},
            "last_analysis_date": datetime(2026, 12, 12, 11, 0, tzinfo=UTC),
        },
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
            "verdict": "malicious",
            "stats": {"malicious": 4, "suspicious": 0, "harmless": 50, "undetected": 38},
            "last_analysis_date": datetime(2026, 12, 12, 9, 45, tzinfo=UTC),
        },
    },
    "opentip": {
        "ip:203.0.113.10": {"verdict": "malicious", "zone": "red"},
        "ip:198.51.100.20": {"verdict": "malicious", "zone": "red"},
        "ip:198.51.100.44": {"verdict": "suspicious", "zone": "yellow"},
        "domain:update-sync.example.com": {"verdict": "benign", "zone": "green"},
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
            "verdict": "malicious",
            "zone": "red",
        },
    },
    "urlscan": {
        "ip:203.0.113.10": {
            "verdict": "malicious",
            "report_verdicts": ["malicious", "malicious"],
            "scan_date": datetime(2026, 12, 11, 14, 20, tzinfo=UTC),
            "permalink": "https://urlscan.io/result/00000000-0000-4000-8000-000000000010/",
        },
        "ip:198.51.100.44": {
            "verdict": "unknown",
            "report_verdicts": ["unknown"],
            "scan_date": datetime(2026, 12, 10, 7, 0, tzinfo=UTC),
            "permalink": "https://urlscan.io/result/00000000-0000-4000-8000-000000000044/",
        },
    },
    "hybrid_analysis": {
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
            "verdict": "malicious",
            "report_verdicts": ["malicious"],
            "analyzed_at": datetime(2026, 12, 11, 18, 0, tzinfo=UTC),
            "permalink": "https://www.hybrid-analysis.com/sample/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "malware_families": ["demo_dropper"],
        },
        "ip:203.0.113.10": {
            "verdict": "malicious",
            "report_verdicts": ["malicious", "suspicious"],
            "analyzed_at": datetime(2026, 12, 9, 16, 45, tzinfo=UTC),
            "permalink": "https://www.hybrid-analysis.com/sample/0000000000000000000000000000000000000000000000000000000000000010",
            "malware_families": ["demo_loader"],
        },
    },
    "otx": {
        "ip:203.0.113.10": {
            "verdict": "related",
            "pulse_count": 3,
            "pulses": [
                {
                    "id": "demo-pulse-1",
                    "name": "DEMO Synthetic C2 Infrastructure",
                    "author": "demo_analyst",
                    "created": datetime(2026, 11, 20, 12, 0, tzinfo=UTC),
                    "modified": datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
                    "tags": ["demo", "synthetic"],
                }
            ],
            "published_at": datetime(2026, 11, 20, 12, 0, tzinfo=UTC),
            "permalink": "https://otx.alienvault.com/indicator/IPv4/203.0.113.10",
        },
        "domain:update-sync.example.com": {
            "verdict": "related",
            "pulse_count": 1,
            "pulses": [
                {
                    "id": "demo-pulse-2",
                    "name": "DEMO DNS Beaconing Research",
                    "author": "demo_analyst",
                    "created": datetime(2026, 12, 5, 12, 0, tzinfo=UTC),
                    "modified": None,
                    "tags": ["demo", "dns"],
                }
            ],
            "published_at": datetime(2026, 12, 5, 12, 0, tzinfo=UTC),
            "permalink": "https://otx.alienvault.com/indicator/domain/update-sync.example.com",
        },
    },
    "vulners": {
        "cve:CVE-2026-3909": {
            "verdict": "malicious",
            "cve": "CVE-2026-3909",
            "record_kind": "nvd",
            "title": "CVE-2026-3909",
            "description": "DEMO: Out of bounds write in Skia in Google Chrome prior to 146.0.7680.75.",
            "cvss_score": 8.8,
            "cvss_severity": "HIGH",
            "cvss_version": "3.1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
            "cvss_source": "nvd",
            "epss_score": 0.02521,
            "epss_percentile": 0.85681,
            "epss_date": "2026-12-18",
            "vulners_ai_score": 7.6,
            "cisa_kev": False,
            "wild_exploited": False,
            "exploit_sources_count": 0,
            "cwe": ["CWE-787"],
            "modified_at": datetime(2026, 3, 24, 21, 17, 8, tzinfo=UTC),
            "published_at": datetime(2026, 3, 12, 21, 30, 51, tzinfo=UTC),
            "permalink": "https://vulners.com/cve/CVE-2026-3909",
        },
    },
    "threatfox": {
        "ip:203.0.113.10": {
            "verdict": "malicious",
            "confidence_level": 100,
            "malware_families": ["DemoBot"],
            "first_seen": datetime(2026, 11, 18, 0, 0, tzinfo=UTC),
            "last_seen": datetime(2026, 12, 11, 0, 0, tzinfo=UTC),
            "permalink": "https://threatfox.abuse.ch/ioc/1/",
        },
        "ip:198.51.100.20": {
            "verdict": "suspicious",
            "confidence_level": 50,
            "malware_families": [],
            "first_seen": datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
            "last_seen": datetime(2026, 12, 10, 0, 0, tzinfo=UTC),
            "permalink": "https://threatfox.abuse.ch/ioc/2/",
        },
    },
}


class FixtureProvider(BaseProvider):
    def __init__(
        self,
        name: str,
        *,
        scoring: bool,
        enabled: bool = True,
        supported_types: frozenset[IOCType] | None = None,
    ) -> None:
        super().__init__(api_key="demo-fixture-key", enabled=enabled)
        self.name = name
        self.scoring = scoring
        self.capabilities = ProviderCapabilities(
            supported_types=supported_types or frozenset(IOCType), supports_deep=True
        )

    def lookup(self, ioc: IOC, *, deep: bool = False, max_related: int = 20) -> ProviderResult:
        if not self.enabled:
            return ProviderResult(provider=self.name, ioc_id=ioc.id, status=ProviderStatus.DISABLED)
        if ioc.id == "ip:192.0.2.50":
            return ProviderResult(
                provider=self.name,
                ioc_id=ioc.id,
                status=ProviderStatus.TIMEOUT,
                error_code="demo_simulated_timeout",
                checked_at=DEMO_NOW,
                cache_state=CacheState.BYPASS,
            )
        table = SYNTHETIC_RESPONSES.get(self.name, {})
        entry = table.get(ioc.id)
        if entry is None:
            return ProviderResult(
                provider=self.name,
                ioc_id=ioc.id,
                status=ProviderStatus.NOT_FOUND,
                checked_at=DEMO_NOW,
                details={"fixture": True},
                cache_state=CacheState.BYPASS,
            )
        details: dict[str, Any] = {
            k: v for k, v in entry.items() if k not in {"verdict", "related", "stats"}
        }
        details["fixture"] = True
        details["permalink"] = entry.get(
            "permalink", f"https://example.com/demo/{self.name}/{ioc.value}"
        )
        if "stats" in entry:
            details["last_analysis_stats"] = entry["stats"]
        related: list[RelatedIOC] = []
        if deep:
            for rel_id, rel_type in entry.get("related", [])[:max_related]:
                kind_raw, _, value = rel_id.partition(":")
                kind = IOCType(kind_raw)
                related.append(
                    RelatedIOC(
                        ioc=IOC(rel_id, kind, value, IOCOrigin.RELATED),
                        relation_type=rel_type,
                        directness=Directness.INDIRECT,
                        reference=details["permalink"],
                    )
                )
        return ProviderResult(
            provider=self.name,
            ioc_id=ioc.id,
            status=ProviderStatus.OK,
            verdict=Verdict(entry.get("verdict", "unknown")),
            directness=Directness.DIRECT,
            checked_at=DEMO_NOW,
            data_as_of=details.get("last_analysis_date") or details.get("modified_at"),
            evidence_ids=(f"demo:{self.name}:{ioc.id}",),
            details=details,
            cache_state=CacheState.BYPASS,
            related=tuple(related),
        )
