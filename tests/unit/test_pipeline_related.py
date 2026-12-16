from __future__ import annotations

from datetime import UTC, datetime

import pytest
from tmh.adapters.providers.base import BaseProvider, ProviderCapabilities
from tmh.application.pipeline import run_pipeline
from tmh.domain.models import (
    IOC,
    Directness,
    IOCOrigin,
    IOCType,
    Mode,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
    Verdict,
)
from tmh.domain.privacy import OutboundPolicy
from tmh.settings import ConfigError, Settings, load_settings

DEMO_NOW = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
IP_ID = "ip:8.8.8.8"
DOMAIN_ID = "domain:update-sync.example.com"
URL_ID = "url:https://allowed.example.com/path?token=secret123"
HOST_ID = "domain:allowed.example.com"
EVIL_ID = "domain:evil.example.net"


def _result(
    ioc: IOC,
    *,
    status: ProviderStatus = ProviderStatus.OK,
    verdict: Verdict = Verdict.BENIGN,
    directness: Directness = Directness.DIRECT,
    details: dict | None = None,
    related: tuple[RelatedIOC, ...] = (),
    error_code: str | None = None,
) -> ProviderResult:
    return ProviderResult(
        provider="recording_related",
        ioc_id=ioc.id,
        status=status,
        verdict=verdict,
        directness=directness,
        checked_at=DEMO_NOW,
        evidence_ids=(f"test:{ioc.id}",),
        details={"fixture": True, **(details or {})},
        error_code=error_code,
        related=related,
    )


class RecordingRelatedProvider(BaseProvider):
    name = "recording_related"
    scoring = True
    capabilities = ProviderCapabilities(supported_types=frozenset(IOCType))

    def __init__(
        self,
        *,
        related_map: dict[str, tuple[RelatedIOC, ...]] | None = None,
        responses: dict[str, ProviderResult] | None = None,
    ) -> None:
        super().__init__(api_key="test", enabled=True)
        self.related_map = related_map or {}
        self.responses = responses or {}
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
        allowed, _reason = self.budget.can_request(self.name)
        if not allowed:
            self.calls.append(ioc.id)
            return _result(
                ioc,
                status=ProviderStatus.RATE_LIMITED,
                verdict=Verdict.UNKNOWN,
                directness=Directness.NONE,
                error_code="budget_exceeded",
            )
        self.budget.record(self.name)
        self.calls.append(ioc.id)
        if ioc.id in self.responses:
            return self.responses[ioc.id]
        if ioc.id == IP_ID:
            related = self.related_map.get(
                IP_ID,
                (
                    RelatedIOC(
                        ioc=IOC(
                            DOMAIN_ID, IOCType.DOMAIN, "update-sync.example.com", IOCOrigin.RELATED
                        ),
                        relation_type="resolved_to",
                        directness=Directness.INDIRECT,
                        reference="https://example.com/test",
                    ),
                ),
            )
            return _result(ioc, verdict=Verdict.MALICIOUS, related=related)
        if ioc.id == DOMAIN_ID:
            return _result(ioc, verdict=Verdict.BENIGN)
        return _result(
            ioc,
            status=ProviderStatus.NOT_FOUND,
            verdict=Verdict.UNKNOWN,
            directness=Directness.NONE,
        )


def _related(ioc: IOC, relation_type: str = "resolved_to") -> RelatedIOC:
    return RelatedIOC(
        ioc=ioc,
        relation_type=relation_type,
        directness=Directness.INDIRECT,
        reference="https://example.com/related",
    )


def _settings(**overrides: object) -> Settings:
    return load_settings(cli_overrides=overrides)


def test_related_pass_queries_related_iocs_after_match() -> None:
    provider = RecordingRelatedProvider()
    case = run_pipeline(
        settings=_settings(),
        mode=Mode.LIVE,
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
    summary = case.report_dict["enrichment"]["related_pass"]
    assert summary["enabled"] is True
    assert summary["candidates"] == 1
    assert summary["queried"] == 1
    assert summary["findings_added"] == 1
    assert summary["policy_denied"] == 0
    assert summary["budget_limited"] == 0
    assert summary["merged_existing"] == 0
    assert summary["truncated_by_limit"] == 0


def test_related_pass_uses_coarser_lookup_for_url() -> None:
    url_ioc = IOC(
        URL_ID, IOCType.URL, "https://allowed.example.com/path?token=secret123", IOCOrigin.RELATED
    )
    host_ioc = IOC(HOST_ID, IOCType.DOMAIN, "allowed.example.com", IOCOrigin.RELATED)
    provider = RecordingRelatedProvider(
        related_map={IP_ID: (_related(url_ioc, "redirect_to"),)},
        responses={HOST_ID: _result(host_ioc, verdict=Verdict.BENIGN, details={"host_only": True})},
    )
    policy = OutboundPolicy(
        policy="allowlist",
        allow_full_urls=False,
        has_allowlist=True,
        allowed_exact=frozenset({IP_ID, HOST_ID}),
        allowed_domains=frozenset({"allowed.example.com"}),
    )
    case = run_pipeline(
        settings=_settings(),
        mode=Mode.LIVE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=policy,
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == [IP_ID, HOST_ID]
    assert all("secret" not in call for call in provider.calls)
    by_id = {finding.ioc.id: finding for finding in case.findings}
    url_results = by_id[URL_ID].provider_results
    assert any(
        result.ioc_id == URL_ID
        and result.details.get("coarser_match") == "host_only_lookup"
        and result.directness == Directness.INDIRECT
        for result in url_results
    )


def test_related_pass_merges_existing_finding_and_denies_unlisted_ioc() -> None:
    evil_ioc = IOC(EVIL_ID, IOCType.DOMAIN, "evil.example.net", IOCOrigin.MANUAL)
    provider = RecordingRelatedProvider(
        related_map={IP_ID: (_related(evil_ioc),)},
        responses={EVIL_ID: _result(evil_ioc, verdict=Verdict.MALICIOUS)},
    )
    policy = OutboundPolicy(
        policy="allowlist",
        has_allowlist=True,
        allowed_exact=frozenset({IP_ID}),
    )
    case = run_pipeline(
        settings=_settings(**{"analysis": {"max_indicators": 1}}),
        mode=Mode.LIVE,
        manual_iocs=[
            IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL),
            evil_ioc,
        ],
        policy=policy,
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == [IP_ID]
    matching = [finding for finding in case.findings if finding.ioc.id == EVIL_ID]
    assert len(matching) == 1
    assert any(
        result.status == ProviderStatus.POLICY_SKIPPED for result in matching[0].provider_results
    )
    summary = case.report_dict["enrichment"]["related_pass"]
    assert summary["candidates"] == 1
    assert summary["queried"] == 0
    assert summary["policy_denied"] == 1
    assert summary["findings_added"] == 0
    assert summary["merged_existing"] == 1


def test_related_pass_without_related_makes_no_second_call() -> None:
    provider = RecordingRelatedProvider(related_map={IP_ID: ()})
    case = run_pipeline(
        settings=_settings(),
        mode=Mode.LIVE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=OutboundPolicy(policy="open"),
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == [IP_ID]
    summary = case.report_dict["enrichment"]["related_pass"]
    assert summary["candidates"] == 0
    assert summary["queried"] == 0
    assert summary["findings_added"] == 0
    assert summary["enabled"] is True


def test_related_pass_respects_limit_and_marks_truncation() -> None:
    related_ids = [f"domain:related{i}.example" for i in range(3)]
    related_map = {
        IP_ID: tuple(
            _related(IOC(name, IOCType.DOMAIN, name, IOCOrigin.RELATED)) for name in related_ids
        )
    }
    provider = RecordingRelatedProvider(
        related_map=related_map,
        responses={
            name: _result(IOC(name, IOCType.DOMAIN, name, IOCOrigin.RELATED))
            for name in related_ids
        },
    )
    case = run_pipeline(
        settings=_settings(**{"enrichment": {"related_pass_limit": 2}}),
        mode=Mode.LIVE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=OutboundPolicy(policy="open"),
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == [IP_ID, "domain:related0.example", "domain:related1.example"]
    summary = case.report_dict["enrichment"]["related_pass"]
    assert summary["candidates"] == 3
    assert summary["queried"] == 2
    assert summary["truncated_by_limit"] == 1
    assert summary["findings_added"] == 2


def test_related_pass_budget_limited_not_counted_as_queried() -> None:
    related_ids = ["domain:budget0.example", "domain:budget1.example"]
    related_map = {
        IP_ID: tuple(
            _related(IOC(name, IOCType.DOMAIN, name, IOCOrigin.RELATED)) for name in related_ids
        )
    }
    provider = RecordingRelatedProvider(
        related_map=related_map,
        responses={
            name: _result(IOC(name, IOCType.DOMAIN, name, IOCOrigin.RELATED))
            for name in related_ids
        },
    )
    provider.budget.max_requests = 1
    case = run_pipeline(
        settings=_settings(),
        mode=Mode.LIVE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=OutboundPolicy(policy="open"),
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    summary = case.report_dict["enrichment"]["related_pass"]
    assert len(provider.calls) == 3
    assert summary["candidates"] == 2
    assert summary["budget_limited"] == 2
    assert summary["queried"] == 0
    assert summary["findings_added"] == 2


def test_related_pass_disabled_offline() -> None:
    provider = RecordingRelatedProvider()
    case = run_pipeline(
        settings=_settings(),
        mode=Mode.OFFLINE,
        manual_iocs=[IOC(IP_ID, IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)],
        policy=OutboundPolicy(policy="open"),
        providers=[provider],
        deep=True,
        related_pass=True,
        now=DEMO_NOW,
    )
    assert provider.calls == []
    summary = case.report_dict["enrichment"]["related_pass"]
    assert summary["enabled"] is False
    assert summary["skipped_reason"] == "mode_not_live"


def test_related_pass_limit_negative_is_config_error() -> None:
    with pytest.raises(ConfigError):
        _settings(**{"enrichment": {"related_pass_limit": -1}})
