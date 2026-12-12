from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
import requests
from tests.conftest import MockTransport
from tmh.adapters.cache import FileCache
from tmh.adapters.providers.base import RequestBudget
from tmh.adapters.providers.hybrid import HybridAnalysisProvider
from tmh.adapters.providers.opentip import OpenTipProvider
from tmh.adapters.providers.otx import OtxProvider
from tmh.adapters.providers.threatfox import ThreatFoxProvider
from tmh.adapters.providers.urlscan import UrlscanProvider
from tmh.adapters.providers.virustotal import VirusTotalProvider, vt_url_id
from tmh.domain.models import IOC, CacheState, IOCOrigin, IOCType, Mode, ProviderStatus, Verdict
from tmh.domain.validation import make_ioc_id


def ioc(kind: IOCType, value: str) -> IOC:
    return IOC(make_ioc_id(kind, value), kind, value, IOCOrigin.OBSERVED)


def test_virustotal_ip_ok_and_cache(tmp_path: Path, mock_transport: MockTransport) -> None:
    cache = FileCache(tmp_path, ttl_hours=24, mode=Mode.LIVE)
    mock_transport.push(
        200,
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 8, "suspicious": 1, "harmless": 50},
                    "last_analysis_date": 1765500000,
                }
            }
        },
    )
    vt = VirusTotalProvider(api_key="secret-key", transport=mock_transport, cache=cache)
    res = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.status == ProviderStatus.OK
    assert res.verdict == Verdict.MALICIOUS
    assert res.details["last_analysis_stats"]["malicious"] == 8
    assert mock_transport.calls[0]["headers"]["x-apikey"] == "secret-key"

    cached = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert cached.cache_state == CacheState.HIT
    assert len(mock_transport.calls) == 1


def test_virustotal_url_id_and_not_found(mock_transport: MockTransport) -> None:
    mock_transport.push(404, {})
    vt = VirusTotalProvider(api_key="k", transport=mock_transport)
    res = vt.lookup(ioc(IOCType.URL, "https://example.com/a?b=1"))
    assert res.status == ProviderStatus.NOT_FOUND
    assert res.verdict == Verdict.UNKNOWN
    assert vt_url_id("https://example.com/a?b=1") in mock_transport.calls[0]["url"]


@pytest.mark.parametrize("status", [401, 403])
def test_auth_error_no_retry(mock_transport: MockTransport, status: int) -> None:
    mock_transport.push(status, {})
    vt = VirusTotalProvider(api_key="bad", transport=mock_transport, max_retries=1)
    res = vt.lookup(ioc(IOCType.DOMAIN, "example.com"))
    assert res.status == ProviderStatus.AUTH_ERROR
    assert len(mock_transport.calls) == 1


def test_rate_limit_429_stops_provider(mock_transport: MockTransport) -> None:
    mock_transport.push(429, {}, headers={"Retry-After": "60"})
    budget = RequestBudget(max_requests=10)
    vt = VirusTotalProvider(api_key="k", transport=mock_transport, budget=budget)
    res = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.status == ProviderStatus.RATE_LIMITED
    assert "virustotal" in budget.stopped_providers
    second = vt.lookup(ioc(IOCType.IP, "1.1.1.1"))
    assert second.status == ProviderStatus.RATE_LIMITED
    assert len(mock_transport.calls) == 1


def test_timeout_single_retry_and_5xx(mock_transport: MockTransport) -> None:
    mock_transport.push_error(requests.exceptions.Timeout("t"))
    mock_transport.push_error(requests.exceptions.Timeout("t"))
    vt = VirusTotalProvider(api_key="k", transport=mock_transport, max_retries=1)
    res = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.status == ProviderStatus.TIMEOUT
    assert len(mock_transport.calls) == 2

    t2 = MockTransport()
    t2.push(503, {})
    t2.push(
        200,
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 10}
                }
            }
        },
    )
    vt2 = VirusTotalProvider(api_key="k", transport=t2, max_retries=1)
    assert vt2.lookup(ioc(IOCType.IP, "8.8.8.8")).status == ProviderStatus.OK
    assert len(t2.calls) == 2


def test_invalid_json_and_missing_key_and_unsupported(mock_transport: MockTransport) -> None:
    mock_transport.push(200, raw=b"{broken")
    vt = VirusTotalProvider(api_key="k", transport=mock_transport)
    assert vt.lookup(ioc(IOCType.IP, "8.8.8.8")).status == ProviderStatus.INVALID_RESPONSE

    no_key = VirusTotalProvider(api_key="", transport=mock_transport)
    assert no_key.lookup(ioc(IOCType.IP, "8.8.8.8")).status == ProviderStatus.MISSING_KEY

    us = UrlscanProvider(api_key="k", transport=mock_transport)
    res = us.lookup(
        ioc(IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    )
    assert res.status == ProviderStatus.UNSUPPORTED
    assert len(mock_transport.calls) == 1


def test_urlscan_empty_search_is_not_benign(mock_transport: MockTransport) -> None:
    mock_transport.push(200, {"results": []})
    us = UrlscanProvider(api_key="k", transport=mock_transport)
    res = us.lookup(ioc(IOCType.DOMAIN, "example.com"))
    assert res.status == ProviderStatus.NOT_FOUND
    assert res.verdict == Verdict.UNKNOWN
    assert "/scan/" not in mock_transport.calls[0]["url"]


def test_opentip_zone_and_unknown(mock_transport: MockTransport) -> None:
    mock_transport.push(200, {"Zone": "Red", "Categories": ["Malware"]})
    mock_transport.push(200, {"Zone": "UnexpectedZone"})
    op = OpenTipProvider(api_key="k", transport=mock_transport)
    r1 = op.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert r1.verdict == Verdict.MALICIOUS and r1.details["zone"] == "red"
    r2 = op.lookup(ioc(IOCType.IP, "1.1.1.1"))
    assert r2.verdict == Verdict.UNKNOWN and r2.details["zone"] == "unknown"


def test_hybrid_hash_and_terms(mock_transport: MockTransport) -> None:
    mock_transport.push(
        200,
        {
            "reports": [
                {"verdict": "malicious", "job_id": "abc", "submitted_at": "2026-12-01T00:00:00Z"}
            ]
        },
    )
    ha = HybridAnalysisProvider(api_key="k", transport=mock_transport)
    h = ioc(IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    res = ha.lookup(h)
    assert res.status == ProviderStatus.OK and res.verdict == Verdict.MALICIOUS
    assert mock_transport.calls[0]["method"] == "GET"

    mock_transport.push(200, {"reports": []})
    assert ha.lookup(ioc(IOCType.DOMAIN, "example.com")).status == ProviderStatus.NOT_FOUND
    assert mock_transport.calls[1]["method"] == "POST"


def test_otx_pulses_and_threatfox_ip_port(mock_transport: MockTransport) -> None:
    mock_transport.push(
        200,
        {
            "pulse_info": {
                "count": 1,
                "pulses": [
                    {
                        "id": "p1",
                        "name": "Test",
                        "created": "2026-11-01T00:00:00Z",
                        "references": ["https://example.com/ref"],
                    }
                ],
            }
        },
    )
    otx = OtxProvider(api_key="k", transport=mock_transport)
    r = otx.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert r.status == ProviderStatus.OK and r.verdict == Verdict.RELATED
    assert "published_at" in r.details and "first_seen" not in r.details

    mock_transport.push(
        200,
        {
            "query_status": "ok",
            "data": [
                {
                    "ioc": "8.8.8.8:4444",
                    "malware": "demo",
                    "confidence_level": 90,
                    "first_seen": "2026-11-01 00:00:00",
                    "last_seen": "2026-12-01 00:00:00",
                }
            ],
        },
    )
    tf = ThreatFoxProvider(api_key="k", transport=mock_transport)
    rt = tf.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert rt.status == ProviderStatus.OK
    assert mock_transport.calls[-1]["json"]["exact_match"] is True
    assert rt.details["match_precision"] == "ip_part_of_ip_port"
    assert rt.directness.value == "indirect"
    assert "submit" not in mock_transport.calls[-1]["url"]


def test_stale_cache_returned_on_network_failure(
    tmp_path: Path, mock_transport: MockTransport
) -> None:
    cache = FileCache(tmp_path, ttl_hours=0, mode=Mode.LIVE)
    old = datetime(2026, 12, 1, tzinfo=UTC)
    key = FileCache.make_key("virustotal", "ip", "8.8.8.8", "base")
    cache.save(
        "virustotal",
        key,
        {
            "provider": "virustotal",
            "ioc_id": "ip:8.8.8.8",
            "status": "ok",
            "verdict": "malicious",
            "directness": "direct",
            "checked_at": old.isoformat(),
            "details": {"last_analysis_stats": {"malicious": 5}},
        },
        now=old,
    )
    mock_transport.push_error(requests.exceptions.Timeout("t"))
    mock_transport.push_error(requests.exceptions.Timeout("t"))
    vt = VirusTotalProvider(
        api_key="k",
        transport=mock_transport,
        cache=cache,
        max_retries=0,
        clock=lambda: datetime(2026, 12, 12, tzinfo=UTC),
    )
    res = vt.lookup(ioc(IOCType.IP, "8.8.8.8"))
    assert res.cache_state == CacheState.STALE
    assert res.verdict == Verdict.MALICIOUS
