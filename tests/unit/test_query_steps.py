from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from tests.conftest import MockTransport
from tmh.adapters.cache import FileCache
from tmh.adapters.providers.virustotal import VirusTotalProvider
from tmh.domain.correlation import intersect_observed
from tmh.domain.models import (
    IOC,
    CacheState,
    Directness,
    IOCOrigin,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
)
from tmh.domain.validation import make_ioc_id


def test_lookup_uses_cache_before_api(tmp_path: Path) -> None:
    transport = MockTransport()
    transport.push(
        200,
        {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}}},
    )
    cache = FileCache(tmp_path, ttl_hours=24)
    provider = VirusTotalProvider(api_key="secret", transport=transport, cache=cache)
    indicator = IOC(make_ioc_id(IOCType.IP, "8.8.8.8"), IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED)

    first = provider.lookup(indicator)
    second = provider.lookup(indicator)

    assert first.details["query"] == {
        "step_1_cache": "miss",
        "step_2_api": "called",
        "step_3_overlap_with_previous": [],
    }
    assert second.cache_state == CacheState.HIT
    assert second.details["query"]["step_1_cache"] == "hit"
    assert second.details["query"]["step_2_api"] == "not_called"
    assert len(transport.calls) == 1


def test_intersection_links_local_ioc_with_api_and_cache() -> None:
    local = IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.OBSERVED)
    related = RelatedIOC(
        ioc=IOC("domain:evil.example", IOCType.DOMAIN, "evil.example", IOCOrigin.RELATED),
        relation_type="resolved_to",
        directness=Directness.DIRECT,
    )
    api_result = ProviderResult(
        provider="virustotal",
        ioc_id=local.id,
        status=ProviderStatus.OK,
        cache_state=CacheState.MISS,
        checked_at=datetime.now(UTC),
        related=(related,),
    )
    cached = ProviderResult(
        provider="otx",
        ioc_id=local.id,
        status=ProviderStatus.OK,
        cache_state=CacheState.HIT,
        checked_at=datetime.now(UTC),
        related=(related,),
    )
    found = intersect_observed(
        {local.id},
        {local.id: [api_result, cached]},
    )
    by_id = {item["ioc_id"]: item["sources"] for item in found}
    assert "local" in by_id[local.id]
    assert "api:virustotal" in by_id[local.id]
    assert "cache:otx" in by_id[local.id]
    assert by_id["domain:evil.example"] == ["api:virustotal", "cache:otx"]
