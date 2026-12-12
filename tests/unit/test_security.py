from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from tmh.adapters.http import EgressBlockedError, RequestsHttpTransport, SecretRedactor
from tmh.domain.models import (
    IOC,
    Finding,
    Host,
    HostStatus,
    IOCOrigin,
    IOCType,
    Mode,
    RiskLevel,
)
from tmh.hunting.templates import HuntingEngine, escape_kql_literal, escape_shell_literal
from tmh.network.topology import NetworkGraph
from tmh.reporting.diagrams import render_drawio
from tmh.reporting.html import render_network_html, safe_json_for_html


def test_safe_json_escapes_script_breakout() -> None:
    payload = {"xss": "</script><script>alert(1)</script>", "tag": "<img src=x onerror=alert(1)>"}
    encoded = safe_json_for_html(payload)
    assert "<script>" not in encoded
    assert "</script>" not in encoded
    assert "\\u003c" in encoded


def test_network_html_escapes_xss() -> None:
    graph = NetworkGraph()
    graph.hosts["host:192.168.1.5"] = Host(
        id="host:192.168.1.5",
        addresses=["192.168.1.5"],
        hostname="<script>alert(1)</script>",
        status=HostStatus.NO_MATCHES,
    )
    html = render_network_html(graph, case_id="case-xss", mode=Mode.DEMO)
    assert "Content-Security-Policy" in html
    assert "<script>alert(1)</script>" not in html
    assert "\\u003cscript\\u003e" in html


def test_hunting_literals_escaped() -> None:
    evil = "example.com'; DROP TABLE users; --"
    assert escape_shell_literal(evil) == "example.com'\\''; DROP TABLE users; --"
    assert '\\"' in escape_kql_literal('a"b\nc')
    finding = Finding(
        ioc=IOC(f"domain:{evil}", IOCType.DOMAIN, evil, IOCOrigin.MANUAL),
        risk=MagicMock(level=RiskLevel.HIGH),
    )
    recs = HuntingEngine().recommend(finding, None)
    for rec in recs:
        if "grep -F -- '" in rec.query_example:
            assert "grep -F -- 'example.com'\\'';" in rec.query_example


def test_drawio_xml_escaped() -> None:
    graph = NetworkGraph()
    graph.hosts["h1"] = Host(id="h1", addresses=['1.2.3.4"><script>alert(1)</script>'], zone="z")
    xml = render_drawio(graph)
    assert "<script>" not in xml
    assert "&lt;script&gt;" in xml


def test_egress_blocks_non_https_and_unknown_hosts() -> None:
    transport = RequestsHttpTransport()
    with pytest.raises(EgressBlockedError):
        transport.request("GET", "http://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
    with pytest.raises(EgressBlockedError):
        transport.request("GET", "https://evil.example.com/collect")
    with pytest.raises(EgressBlockedError):
        transport.request("GET", "https://127.0.0.1/api")


def test_egress_blocks_redirect() -> None:
    session = MagicMock()
    resp = MagicMock()
    resp.status_code = 302
    resp.headers = {"Location": "https://evil.example.com/"}
    resp.__enter__.return_value = resp
    session.request.return_value = resp
    transport = RequestsHttpTransport(session=session)
    with pytest.raises(EgressBlockedError):
        transport.request("GET", "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
    assert session.request.call_args.kwargs["allow_redirects"] is False
    assert session.request.call_args.kwargs["verify"] is True


def test_secret_redactor() -> None:
    redactor = SecretRedactor(["super-secret-token-123"])
    assert (
        redactor.redact("url=https://api.telegram.org/botsuper-secret-token-123/sendMessage")
        == "url=https://api.telegram.org/bot***REDACTED***/sendMessage"
    )
