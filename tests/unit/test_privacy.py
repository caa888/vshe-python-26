from __future__ import annotations

import pytest
from tmh.domain.models import IOC, IOCOrigin, IOCType, Mode, ProviderStatus
from tmh.domain.privacy import OutboundPolicy
from tmh.domain.validation import make_ioc_id


def ioc(kind: IOCType, value: str, origin: IOCOrigin = IOCOrigin.OBSERVED) -> IOC:
    return IOC(make_ioc_id(kind, value), kind, value, origin)


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (IOCType.IP, "10.0.0.5"),
        (IOCType.IP, "172.16.1.1"),
        (IOCType.IP, "192.168.1.1"),
        (IOCType.IP, "127.0.0.1"),
        (IOCType.IP, "169.254.1.1"),
        (IOCType.IP, "224.0.0.1"),
        (IOCType.IP, "100.64.1.1"),
        (IOCType.IP, "fd00::1"),
        (IOCType.IP, "203.0.113.10"),
        (IOCType.DOMAIN, "localhost"),
        (IOCType.DOMAIN, "printer.local"),
        (IOCType.DOMAIN, "dc01.corp.example.internal"),
    ],
)
def test_private_and_reserved_blocked_even_in_allowlist(kind: IOCType, value: str) -> None:
    policy = OutboundPolicy.from_entries([value], internal_domains=["corp.example.internal"])
    decision = policy.check(ioc(kind, value), Mode.LIVE)
    assert decision.allowed is False
    assert decision.status == ProviderStatus.POLICY_SKIPPED


def test_deny_by_default_and_allowlist() -> None:
    policy = OutboundPolicy.from_entries(["8.8.8.0/24", "approved.example.com"])
    assert policy.check(ioc(IOCType.IP, "8.8.8.8"), Mode.LIVE).allowed is True
    assert policy.check(ioc(IOCType.IP, "1.1.1.1"), Mode.LIVE).allowed is False
    assert policy.check(ioc(IOCType.DOMAIN, "approved.example.com"), Mode.LIVE).allowed is True
    assert policy.check(ioc(IOCType.DOMAIN, "sub.approved.example.com"), Mode.LIVE).allowed is False


def test_hash_and_url_permissions() -> None:
    policy = OutboundPolicy.from_entries(
        ["example.com", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
    )
    h = ioc(IOCType.SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert policy.check(h, Mode.LIVE).allowed is False
    policy_hashes = OutboundPolicy.from_entries(
        ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"], allow_file_hashes=True
    )
    assert policy_hashes.check(h, Mode.LIVE).allowed is True

    url = ioc(IOCType.URL, "https://example.com/path?token=secret")
    decision = policy.check(url, Mode.LIVE)
    assert decision.allowed is True
    assert decision.coarser_match is True
    assert decision.outbound_ioc is not None and decision.outbound_ioc.value == "example.com"


def test_demo_and_offline_never_send() -> None:
    policy = OutboundPolicy.from_entries(["8.8.8.8"])
    assert policy.check(ioc(IOCType.IP, "8.8.8.8"), Mode.DEMO).allowed is False
    assert policy.check(ioc(IOCType.IP, "8.8.8.8"), Mode.OFFLINE).allowed is False


def test_manual_ioc_requires_explicit_authorization() -> None:
    manual = ioc(IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)
    assert OutboundPolicy().check(manual, Mode.LIVE).allowed is False
    via_flag = OutboundPolicy(manual_exact=frozenset({"ip:8.8.8.8"}))
    assert via_flag.check(manual, Mode.LIVE).allowed is True
    via_file = OutboundPolicy(allow_manual_file=True, manual_file_exact=frozenset({"ip:8.8.8.8"}))
    assert via_file.check(manual, Mode.LIVE).allowed is True
    no_flag = OutboundPolicy(manual_file_exact=frozenset({"ip:8.8.8.8"}))
    assert no_flag.check(manual, Mode.LIVE).allowed is False


def test_allowlist_intersection_narrows_manual_authorization() -> None:
    manual = ioc(IOCType.DOMAIN, "example.com", IOCOrigin.MANUAL)
    narrowing = OutboundPolicy.from_entries(["8.8.8.8"], manual_iocs=[manual])
    assert narrowing.check(manual, Mode.LIVE).allowed is False
    both = OutboundPolicy.from_entries(["example.com"], manual_iocs=[manual])
    assert both.check(manual, Mode.LIVE).allowed is True
