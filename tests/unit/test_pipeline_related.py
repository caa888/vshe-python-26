from __future__ import annotations

from datetime import UTC, datetime

from tmh.adapters.providers.base import BaseProvider
from tmh.application.pipeline import run_pipeline
from tmh.domain.models import (
    IOC,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
    Verdict,
)
from tmh.domain.privacy import OutboundPolicy
from tmh.settings import load_settings

DEMO_NOW = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
IP_ID = "ip:8.8.8.8"
DOMAIN_ID = "domain:update-sync.example.com"


class RecordingRelatedProvider(BaseProvider):
    name = "recording_related"
    scoring = True
    capabilities = BaseProvider.capabilities.__class__(supported_types=frozenset(IOCType))

    def __init__(self) -> None:
        super().__init__(api_key="test", enabled=True)
        self.calls: list[str] = []

    def supports(self, kind: IOCType) -> bool:
        return True

    def lookup(
        self,
        ioc: IOC,
        *,
        deep: bool = False,
        max_related: int = 20,
    ) -> ProviderResult:
        self.calls.append(ioc.id)
        if ioc.id == IP_ID:
            return ProviderResult(
                provider=self.name,
                ioc_id=ioc.id,
                status=ProviderStatus.OK,
                verdict=Verdict.MALICIOUS,
                directness=__import__(
                    "tmh.domain.models", fromlist=["Directness"]
                ).Directness.DIRECT,
                checked_at=DEMO_NOW,
                evidence_ids=("test:ip",),
                details={"fixture": True},
                related=(
                    RelatedIOC(
                        ioc=IOC(
                            DOMAIN_ID, IOCType.DOMAIN, "update-sync.example.com", IOCOrigin.RELATED
                        ),
                        relation_type="resolved_to",
                        directness=__import__(
                            "tmh.domain.models", fromlist=["Directness"]
                        ).Directness.INDIRECT,
                        reference="https://example.com/test",
                    ),
                ),
            )
        if ioc.id == DOMAIN_ID:
            return ProviderResult(
                provider=self.name,
                ioc_id=ioc.id,
                status=ProviderStatus.OK,
                verdict=Verdict.BENIGN,
                directness=__import__(
                    "tmh.domain.models", fromlist=["Directness"]
                ).Directness.DIRECT,
                checked_at=DEMO_NOW,
                evidence_ids=("test:domain",),
                details={"fixture": True},
            )
        return ProviderResult(
            provider=self.name,
            ioc_id=ioc.id,
            status=ProviderStatus.NOT_FOUND,
            checked_at=DEMO_NOW,
            details={"fixture": True},
        )


def test_related_pass_queries_related_iocs_after_match() -> None:
    settings = load_settings()
    provider = RecordingRelatedProvider()
    case = run_pipeline(
        settings=settings,
        mode=__import__("tmh.domain.models", fromlist=["Mode"]).Mode.LIVE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=OutboundPolicy(policy="open"),
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == [IP_ID, DOMAIN_ID]
    by_id = {finding.ioc.id: finding for finding in case.findings}
    assert IP_ID in by_id and DOMAIN_ID in by_id
    assert by_id[DOMAIN_ID].ioc.origin.value == "related"
    assert case.report_dict["enrichment"]["related_pass"] == {
        "enabled": True,
        "candidates": 1,
        "queried": 1,
        "findings_added": 1,
    }
