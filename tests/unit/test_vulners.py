from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from tests.conftest import MockTransport
from tmh.adapters.providers.vulners import VulnersProvider
from tmh.adapters.sources.eve import SuricataEveCollector
from tmh.domain.detection import detect
from tmh.domain.models import (
    IOC,
    Directness,
    EventType,
    Finding,
    IOCOrigin,
    IOCType,
    Mode,
    ProviderResult,
    ProviderStatus,
    Verdict,
)
from tmh.domain.risk import RiskThresholds, assess_finding
from tmh.domain.validation import InvalidIOCError, make_ioc_id, normalize_cve, normalize_ioc
from tmh.reporting.tables import build_csv_rows, build_report_dict


def cve_ioc(value: str = "CVE-2026-3909", origin: IOCOrigin = IOCOrigin.MANUAL) -> IOC:
    return IOC(make_ioc_id(IOCType.CVE, value), IOCType.CVE, value, origin)


def vulners_result(
    score: float, *, severity: str = "HIGH", cisa_kev: bool = False
) -> ProviderResult:
    return ProviderResult(
        provider="vulners",
        ioc_id="cve:CVE-2026-3909",
        status=ProviderStatus.OK,
        verdict=Verdict.MALICIOUS if score >= 7.0 or cisa_kev else Verdict.SUSPICIOUS,
        directness=Directness.DIRECT,
        checked_at=datetime(2026, 12, 19, tzinfo=UTC),
        details={
            "record_kind": "nvd",
            "cvss_score": score,
            "cvss_severity": severity,
            "cisa_kev": cisa_kev,
        },
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CVE-2026-3909", "CVE-2026-3909"),
        ("cve:cve-2021-44228", "CVE-2021-44228"),
        ("  CVE-2024-12345 ", "CVE-2024-12345"),
    ],
)
def test_normalize_cve_valid(raw: str, expected: str) -> None:
    kind, value = normalize_ioc(raw)
    assert kind == IOCType.CVE
    assert value == expected
    assert normalize_cve(expected.removeprefix("CVE-")) == expected


@pytest.mark.parametrize("raw", ["CVE-26-123", "CVE-2026-123", "cve:", "CVE-2026-12345678"])
def test_normalize_cve_invalid(raw: str) -> None:
    with pytest.raises(InvalidIOCError):
        normalize_ioc(raw)


def test_suricata_eve_extracts_cve_from_metadata_and_signature(tmp_path: Path) -> None:
    rows = [
        {
            "timestamp": "2026-12-12T10:00:00Z",
            "event_type": "alert",
            "src_ip": "10.0.0.5",
            "dest_ip": "203.0.113.10",
            "alert": {
                "signature_id": 1,
                "signature": "ET EXPLOIT Chrome Skia",
                "severity": 2,
                "metadata": {"cve": ["2026-3909", "CVE-2021-44228"]},
            },
        },
        {
            "timestamp": "2026-12-12T10:01:00Z",
            "event_type": "alert",
            "src_ip": "10.0.0.6",
            "dest_ip": "203.0.113.11",
            "alert": {
                "signature_id": 2,
                "signature": "Exploit for CVE-2026-3909 observed",
                "severity": 1,
                "metadata": ["cve 2026-3909", "attack_target Client_Endpoint"],
            },
        },
    ]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    out = SuricataEveCollector().read(eve, max_bytes=1_000_000, max_events=100)
    assert out.events[0].fields["cves"] == ["CVE-2026-3909", "CVE-2021-44228"]
    assert out.events[1].fields["cves"] == ["CVE-2026-3909"]

    res = detect(out.events)
    cve_candidate = next(c for c in res.candidates if c.ioc.id == "cve:CVE-2026-3909")
    assert len(cve_candidate.event_ids) == 2
    assert cve_candidate.internal_ip == "10.0.0.5"


def test_vulners_lucene_nvd_ok(mock_transport: MockTransport) -> None:
    mock_transport.push(
        200,
        {
            "result": "OK",
            "data": {
                "total": 1,
                "search": [
                    {
                        "_id": "CVE-2026-3909",
                        "_source": {
                            "id": "CVE-2026-3909",
                            "type": "cve",
                            "title": "CVE-2026-3909",
                            "description": "Out of bounds write in Skia",
                            "published": "2026-03-12T21:30:51",
                            "modified": "2026-03-24T21:17:08",
                            "cvss": {
                                "score": 8.8,
                                "severity": "HIGH",
                                "version": "3.1",
                                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
                                "source": "nvd",
                            },
                            "epss": [{"cve": "CVE-2026-3909", "epss": 0.02521, "percentile": 0.85}],
                            "enchantments": {
                                "score": {"value": 7.6},
                                "exploitation": {"wildExploitedSources": []},
                            },
                            "cwe": ["CWE-787"],
                            "href": "https://www.cve.org/CVERecord?id=CVE-2026-3909",
                        },
                    }
                ],
            },
        },
    )
    provider = VulnersProvider(api_key="k", transport=mock_transport)
    res = provider.lookup(cve_ioc())
    assert res.status == ProviderStatus.OK
    assert res.verdict == Verdict.MALICIOUS
    assert res.directness == Directness.DIRECT
    assert res.details["record_kind"] == "nvd"
    assert res.details["cvss_score"] == 8.8
    assert res.details["epss_score"] == 0.02521
    assert res.details["vulners_ai_score"] == 7.6
    assert res.details["cwe"] == ["CWE-787"]
    assert mock_transport.calls[0]["headers"]["X-Api-Key"] == "k"
    assert mock_transport.calls[0]["json"]["query"] == "id:CVE-2026-3909 AND type:cve"
    assert len(mock_transport.calls) == 1


def test_vulners_fallback_to_search_id_cvelist(mock_transport: MockTransport) -> None:
    mock_transport.push(200, {"result": "OK", "data": {"total": 0, "search": []}})
    mock_transport.push(
        200,
        {
            "result": "OK",
            "data": {
                "documents": {
                    "CVELIST:CVE-2026-3909": {
                        "id": "CVELIST:CVE-2026-3909",
                        "title": "CVE-2026-3909",
                        "type": "cvelist",
                        "cvss": {"score": 0.0},
                        "cvss3": {
                            "cvssV31": {
                                "baseScore": 8.8,
                                "baseSeverity": "HIGH",
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
                                "source": "cna",
                            }
                        },
                        "epss": [{"cve": "CVE-2026-3909", "epss": 0.02}],
                    }
                }
            },
        },
    )
    provider = VulnersProvider(api_key="k", transport=mock_transport)
    res = provider.lookup(cve_ioc())
    assert res.status == ProviderStatus.OK
    assert res.details["record_kind"] == "cvelist"
    assert res.details["cvss_score"] == 8.8
    assert res.details["cvss_source"] == "cna"
    assert mock_transport.calls[1]["url"].endswith("/api/v3/search/id")
    assert mock_transport.calls[1]["json"] == {"id": "CVE-2026-3909", "fields": ["*"]}


def test_vulners_not_found_when_both_empty(mock_transport: MockTransport) -> None:
    mock_transport.push(200, {"result": "OK", "data": {"total": 0, "search": []}})
    mock_transport.push(200, {"result": "OK", "data": {"documents": {}}})
    provider = VulnersProvider(api_key="k", transport=mock_transport)
    res = provider.lookup(cve_ioc("CVE-1999-99999"))
    assert res.status == ProviderStatus.NOT_FOUND
    assert len(mock_transport.calls) == 2


def test_vulners_auth_error_and_unsupported_type(mock_transport: MockTransport) -> None:
    mock_transport.push(401, {"result": "error", "data": {"error": "Unknown api key"}})
    provider = VulnersProvider(api_key="bad", transport=mock_transport)
    res = provider.lookup(cve_ioc())
    assert res.status == ProviderStatus.AUTH_ERROR
    assert len(mock_transport.calls) == 1

    ip = IOC("ip:8.8.8.8", IOCType.IP, "8.8.8.8", IOCOrigin.MANUAL)
    unsupported = provider.lookup(ip)
    assert unsupported.status == ProviderStatus.UNSUPPORTED
    assert len(mock_transport.calls) == 1


def test_vulners_cisa_kev_forces_malicious(mock_transport: MockTransport) -> None:
    mock_transport.push(
        200,
        {
            "result": "OK",
            "data": {
                "search": [
                    {
                        "_id": "CVE-2026-3909",
                        "_source": {
                            "id": "CVE-2026-3909",
                            "type": "cve",
                            "cvss": {"score": 3.1, "severity": "LOW", "version": "3.1"},
                            "enchantments": {
                                "exploitation": {
                                    "wildExploitedSources": [
                                        {"type": "cisa_kev", "idList": ["KEV-1"]}
                                    ]
                                }
                            },
                        },
                    }
                ]
            },
        },
    )
    provider = VulnersProvider(api_key="k", transport=mock_transport)
    res = provider.lookup(cve_ioc())
    assert res.verdict == Verdict.MALICIOUS
    assert res.details["cisa_kev"] is True


def test_risk_scoring_cve_with_suricata_alerts() -> None:
    finding = Finding(
        ioc=cve_ioc(origin=IOCOrigin.OBSERVED),
        event_ids=[f"eve:eve:{i}" for i in range(5)],
        alert_count=5,
        max_severity=2,
        provider_results=[
            *[
                ProviderResult(
                    provider=name,
                    ioc_id="cve:CVE-2026-3909",
                    status=ProviderStatus.UNSUPPORTED,
                )
                for name in ("virustotal", "opentip", "urlscan", "hybrid_analysis")
            ],
            vulners_result(8.8),
        ],
    )
    base = assess_finding(finding, model="baseline_v1", mode=Mode.DEMO)
    assert base.score == 74
    assert base.level.value == "high"
    assert base.assessment_state.value == "complete"
    assert base.coverage.scoring_applicable == 1

    multi = assess_finding(finding, model="multi_v1", mode=Mode.DEMO)
    assert multi.score == 50
    assert multi.level.value == "high"
    assert multi.assessment_state.value == "complete"


def test_risk_scoring_manual_cve_is_preliminary_and_ip_ignores_vulners() -> None:
    manual_cve = Finding(
        ioc=cve_ioc(),
        provider_results=[vulners_result(9.8, severity="CRITICAL")],
    )
    base = assess_finding(manual_cve, model="baseline_v1", thresholds=RiskThresholds())
    assert base.score == 49
    assert base.assessment_state.value == "preliminary"
    multi = assess_finding(manual_cve, model="multi_v1")
    assert multi.score == 39

    ip_finding = Finding(
        ioc=IOC("ip:203.0.113.10", IOCType.IP, "203.0.113.10", IOCOrigin.OBSERVED),
        event_ids=["eve:eve:1"],
        alert_count=1,
        max_severity=1,
        provider_results=[
            ProviderResult(
                provider="virustotal",
                ioc_id="ip:203.0.113.10",
                status=ProviderStatus.OK,
                verdict=Verdict.MALICIOUS,
                directness=Directness.DIRECT,
                details={"last_analysis_stats": {"malicious": 8, "suspicious": 0}},
            ),
            ProviderResult(
                provider="vulners",
                ioc_id="ip:203.0.113.10",
                status=ProviderStatus.UNSUPPORTED,
            ),
        ],
    )
    ip_risk = assess_finding(
        ip_finding,
        model="baseline_v1",
        enabled_scoring_providers=("virustotal", "vulners"),
    )
    assert ip_risk.score == 64
    assert ip_risk.coverage.scoring_applicable == 1


def test_csv_export_and_demo_cli_include_vulners(tmp_path: Path) -> None:
    from tmh import cli

    out = tmp_path / "demo_vulners"
    rc = cli.main(
        ["--demo", "--full", "--format", "both", "--output", str(out), "--workdir", str(tmp_path)]
    )
    assert rc == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    by_id = {f["ioc"]["id"]: f for f in report["findings"]}
    cve = by_id["cve:CVE-2026-3909"]
    assert cve["risk"]["score"] == 74
    assert cve["risk"]["level"] == "high"

    integrations = report["integrations"]
    assert len(integrations["ti_providers"]) == 7
    by_prov = {p["name"]: p for p in integrations["ti_providers"]}
    assert by_prov["vulners"]["status"] == "ok"
    assert by_prov["virustotal"]["status"] == "ok"
    assert by_prov["opentip"]["status"] == "ok"
    assert integrations["telegram"]["status"] == "simulated"
    assert any(s["name"] == "suricata_eve" for s in integrations["local_sources"])

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "Все интеграции в этом запуске" in html
    assert "Kaspersky OpenTIP" in html
    assert "ThreatFox" in html
    md = (out / "analyst_report.md").read_text(encoding="utf-8")
    assert "## Интеграции" in md
    assert "Vulners" in md

    finding_obj = Finding(
        ioc=cve_ioc(),
        provider_results=[vulners_result(8.8)],
    )
    rep = build_report_dict(
        case_id="c1",
        run_id="r1",
        mode=Mode.DEMO,
        findings=[finding_obj],
        time_range={},
        settings_digest="x",
        risk_model="baseline_v1",
    )
    rows = build_csv_rows(rep, [finding_obj])
    assert rows[0]["vulners_cvss"] == 8.8
    assert rows[0]["vulners_severity"] == "HIGH"
    assert rows[0]["vulners_status"] == "ok"

    csv_text = (out / "report.csv").read_text(encoding="utf-8-sig")
    assert "vulners_cvss" in csv_text
    assert "CVE-2026-3909" in csv_text


def test_eve_collector_ignores_non_cve_metadata(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    eve.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-12T10:00:00Z",
                "event_type": "alert",
                "src_ip": "10.0.0.5",
                "dest_ip": "8.8.8.8",
                "alert": {
                    "signature_id": 1,
                    "signature": "Benign update",
                    "severity": 3,
                    "metadata": {"attack_target": ["Server"]},
                },
            }
        ),
        encoding="utf-8",
    )
    out = SuricataEveCollector().read(eve, max_bytes=1_000_000, max_events=10)
    assert "cves" not in out.events[0].fields
    assert out.events[0].type == EventType.ALERT
