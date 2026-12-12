from __future__ import annotations

from datetime import UTC, datetime

import pytest
from tmh.adapters.sources.manual import parse_manual_iocs
from tmh.domain.models import IOCOrigin, IOCType
from tmh.domain.validation import (
    InvalidIOCError,
    defang,
    escape_csv_formula,
    normalize_ioc,
    normalize_url,
    parse_timestamp,
)


@pytest.mark.parametrize(
    ("raw", "expected_type", "expected_value"),
    [
        (" 203.0.113.10 ", IOCType.IP, "203.0.113.10"),
        ("::ffff:192.168.1.10", IOCType.IP, "192.168.1.10"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", IOCType.IP, "2001:db8::1"),
        ("Example.COM.", IOCType.DOMAIN, "example.com"),
        ("ПРИМЕР.РФ", IOCType.DOMAIN, "xn--e1afmkfd.xn--p1ai"),
        ("D41D8CD98F00B204E9800998ECF8427E", IOCType.MD5, "d41d8cd98f00b204e9800998ecf8427e"),
        (
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            IOCType.SHA1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            IOCType.SHA256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ],
)
def test_normalize_ioc_valid(raw: str, expected_type: IOCType, expected_value: str) -> None:
    kind, value = normalize_ioc(raw)
    assert kind == expected_type
    assert value == expected_value


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "999.999.1.1",
        "a" * 300,
        "http://user:pass@example.com/",
        "javascript:alert(1)",
        "not a domain with spaces",
    ],
)
def test_normalize_ioc_invalid(raw: str) -> None:
    with pytest.raises(InvalidIOCError):
        normalize_ioc(raw)


def test_normalize_url_preserves_path_and_query() -> None:
    url, host = normalize_url("HTTPS://Example.COM:8443/Path/Case?a=1&b=%2F")
    assert url == "https://example.com:8443/Path/Case?a=1&b=%2F"
    assert host == "example.com"


def test_defang() -> None:
    assert defang("https://evil.example.com/a.b") == "hxxps://evil[.]example[.]com/a[.]b"


@pytest.mark.parametrize(
    "bad", ["=cmd|'/c calc'!A1", "+SUM(1,2)", "-2+3", "@import", "  =1+1", "\t=1"]
)
def test_csv_formula_escaping(bad: str) -> None:
    escaped = escape_csv_formula(bad)
    assert isinstance(escaped, str) and escaped.startswith("'")
    assert escape_csv_formula(123) == 123
    assert escape_csv_formula("normal") == "normal"


def test_parse_timestamp_variants() -> None:
    expected = datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC)
    assert parse_timestamp("2026-12-12T10:00:00Z") == expected
    assert parse_timestamp("2026-12-12T10:00:00.000000+0000") == expected
    assert parse_timestamp("2026-12-12T10:00:00") == expected
    assert parse_timestamp(expected.timestamp()) == expected
    assert parse_timestamp(str(expected.timestamp())) == expected
    assert parse_timestamp("not-a-date") is None
    assert parse_timestamp(None) is None


def test_manual_iocs_deduplicate_and_report_errors() -> None:
    res = parse_manual_iocs(["Example.com.", "example.com", "8.8.8.8", "bad ioc", "# comment", ""])
    assert [i.id for i in res.iocs] == ["domain:example.com", "ip:8.8.8.8"]
    assert all(i.origin == IOCOrigin.MANUAL for i in res.iocs)
    assert len(res.errors) == 1
