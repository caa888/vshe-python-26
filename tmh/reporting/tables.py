from __future__ import annotations

import io
import json
from collections import Counter
from typing import Any

import pandas as pd

from tmh.domain.models import SCHEMA_VERSION, ActionType, Finding, Mode, ProviderStatus, RiskLevel
from tmh.domain.risk import ALL_PROVIDERS, PROVIDER_CATALOG
from tmh.domain.validation import defang, escape_csv_formula
from tmh.network.timeline import Timeline
from tmh.network.topology import NetworkGraph

CSV_COLUMNS = [
    "case_id",
    "mode",
    "ioc_type",
    "ioc_value",
    "origin",
    "first_local_seen",
    "last_local_seen",
    "alert_count",
    "anomaly_count",
    "severity",
    "vt_malicious",
    "vt_suspicious",
    "vulners_cvss",
    "vulners_severity",
    "vulners_epss",
    "vulners_cisa_kev",
    *[f"{p}_status" for p in ALL_PROVIDERS],
    *[f"{p}_verdict" for p in ALL_PROVIDERS],
    "risk_score",
    "risk_level",
    "assessment_state",
    "model_version",
    "coverage",
    "internal_host_count",
    "action",
    "notification_status",
    "evidence_ids",
]


LOCAL_SOURCE_TITLES = {
    "suricata_eve": "Suricata EVE",
    "pcap_tshark": "PCAP / PCAPNG (TShark)",
    "zeek": "Zeek",
}


def build_integrations_summary(
    findings: list[Finding],
    mode: Mode,
    source_stats: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    local_sources: list[dict[str, Any]] = []
    for stat in source_stats or []:
        name = str(stat.get("source", "unknown"))
        local_sources.append(
            {
                "name": name,
                "title": LOCAL_SOURCE_TITLES.get(name, name),
                "events": int(stat.get("events_emitted") or 0),
                "errors": int(stat.get("errors") or 0),
                "status": "error"
                if stat.get("error_message") and not stat.get("events_emitted")
                else "ok",
                "detail": stat.get("error_message") or stat.get("path") or "",
            }
        )

    ti_providers: list[dict[str, Any]] = []
    error_statuses = {
        ProviderStatus.TIMEOUT,
        ProviderStatus.NETWORK_ERROR,
        ProviderStatus.RATE_LIMITED,
        ProviderStatus.AUTH_ERROR,
        ProviderStatus.INVALID_RESPONSE,
        ProviderStatus.PROVIDER_ERROR,
    }
    for meta in PROVIDER_CATALOG:
        name = meta["name"]
        results = [r for f in findings for r in f.provider_results if r.provider == name]
        counts = Counter(r.status.value for r in results)
        malicious = sum(1 for r in results if r.verdict.value == "malicious")
        suspicious = sum(1 for r in results if r.verdict.value == "suspicious")
        if mode == Mode.OFFLINE or (
            results
            and counts.get("disabled", 0) > 0
            and all(
                r.status in {ProviderStatus.DISABLED, ProviderStatus.UNSUPPORTED} for r in results
            )
        ):
            status = "disabled"
        elif not results:
            status = "not_enabled"
        elif any(r.status in error_statuses for r in results):
            status = "partial" if counts.get("ok") else "error"
        elif counts.get("missing_key") and not counts.get("ok"):
            status = "missing_key"
        elif counts.get("ok"):
            status = "ok"
        else:
            status = "no_data"
        ti_providers.append(
            {
                "name": name,
                "title": meta["title"],
                "role": meta["role"],
                "description": meta["description"],
                "status": status,
                "counts": dict(counts),
                "malicious": malicious,
                "suspicious": suspicious,
            }
        )

    notify_actions = [a for f in findings for a in f.actions if a.type == ActionType.NOTIFY]
    tg_counts = Counter(a.notification_status or a.status.value for a in notify_actions)
    if mode == Mode.DEMO and tg_counts.get("simulated_demo_offline"):
        tg_status = "simulated"
    elif any(a.status.value in {"planned", "executed"} for a in notify_actions):
        tg_status = "enabled"
    elif tg_counts.get("simulated"):
        tg_status = "simulated"
    else:
        tg_status = "disabled"

    return {
        "local_sources": local_sources,
        "ti_providers": ti_providers,
        "telegram": {"status": tg_status, "counts": dict(tg_counts)},
    }


def build_report_dict(
    *,
    case_id: str,
    run_id: str,
    mode: Mode,
    findings: list[Finding],
    time_range: dict[str, Any],
    settings_digest: str,
    risk_model: str,
    source_stats: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    levels = {level.value: 0 for level in RiskLevel}
    states: dict[str, int] = {"complete": 0, "preliminary": 0, "insufficient": 0}
    for f in findings:
        if f.risk is not None:
            levels[f.risk.level.value] += 1
            states[f.risk.assessment_state.value] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "run_id": run_id,
        "mode": mode.value,
        "risk_model": risk_model,
        "settings_digest": settings_digest,
        "time_range": time_range,
        "summary": {
            "total_iocs": len(findings),
            "risk_levels": levels,
            "assessment_states": states,
            "total_alerts": sum(f.alert_count for f in findings),
            "total_anomalies": sum(f.anomaly_count for f in findings),
        },
        "findings": [f.to_dict() for f in findings],
        "integrations": build_integrations_summary(findings, mode, source_stats),
        "limitations": [
            "Risk Score — учебный приоритет расследования, не CVSS и не вероятность компрометации",
            "Отсутствие вердикта (unknown/not_found) не означает безопасность",
            "Реагирование выполняется в режиме имитации; сетевое состояние не изменяется",
        ],
    }


def build_csv_rows(report: dict[str, Any], findings: list[Finding]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for finding in findings:
        risk = finding.risk
        by_provider = {p.provider: p for p in finding.provider_results}
        vt = by_provider.get("virustotal")
        vt_stats = (vt.details.get("last_analysis_stats") or {}) if vt else {}
        vulners = by_provider.get("vulners")
        vulners_details = vulners.details if vulners else {}
        action = "; ".join(a.type.value for a in finding.actions)
        notification = "not_requested"
        for a in finding.actions:
            if a.type.value == "notify":
                notification = a.notification_status
        row: dict[str, Any] = {
            "case_id": report["case_id"],
            "mode": report["mode"],
            "ioc_type": finding.ioc.type.value,
            "ioc_value": escape_csv_formula(finding.ioc.value),
            "origin": finding.ioc.origin.value,
            "first_local_seen": finding.ioc.first_local_seen.isoformat()
            if finding.ioc.first_local_seen
            else None,
            "last_local_seen": finding.ioc.last_local_seen.isoformat()
            if finding.ioc.last_local_seen
            else None,
            "alert_count": finding.alert_count,
            "anomaly_count": finding.anomaly_count,
            "severity": finding.max_severity,
            "vt_malicious": vt_stats.get("malicious") if isinstance(vt_stats, dict) else None,
            "vt_suspicious": vt_stats.get("suspicious") if isinstance(vt_stats, dict) else None,
            "vulners_cvss": vulners_details.get("cvss_score"),
            "vulners_severity": vulners_details.get("cvss_severity"),
            "vulners_epss": vulners_details.get("epss_score"),
            "vulners_cisa_kev": vulners_details.get("cisa_kev"),
            "risk_score": risk.score if risk else None,
            "risk_level": risk.level.value if risk else None,
            "assessment_state": risk.assessment_state.value if risk else None,
            "model_version": risk.model_version if risk else None,
            "coverage": (
                f"{risk.coverage.scoring_informative}/{risk.coverage.scoring_applicable} scoring informative; "
                f"{risk.coverage.informative}/{risk.coverage.applicable} total"
                if risk
                else None
            ),
            "internal_host_count": len(finding.host_ids),
            "action": action,
            "notification_status": notification,
            "evidence_ids": ";".join(
                dict.fromkeys(eid for p in finding.provider_results for eid in p.evidence_ids)
            ),
        }
        for provider in ALL_PROVIDERS:
            res = by_provider.get(provider)
            row[f"{provider}_status"] = res.status.value if res else "not_attempted"
            row[f"{provider}_verdict"] = res.verdict.value if res else "unknown"
        rows.append(row)
    return rows


def render_csv(findings: list[Finding], report: dict[str, Any]) -> str:
    rows = build_csv_rows(report, findings)
    df = pd.DataFrame(rows, columns=CSV_COLUMNS)
    buffer = io.StringIO()
    df.to_csv(buffer, index=False, lineterminator="\n")
    return "\ufeff" + buffer.getvalue()


def render_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False, default=str)


def render_analyst_markdown(report: dict[str, Any], findings: list[Finding]) -> str:
    lines = [
        f"# Отчёт Threat Monitor & Hunter — кейс `{report['case_id']}`",
        "",
        f"- **Режим:** `{report['mode']}`",
        f"- **Модель риска:** `{report['risk_model']}` (учебный приоритет расследования, не CVSS)",
        f"- **Настройки (SHA256):** `{report['settings_digest']}`",
        f"- **Окно анализа:** `{report['time_range'].get('risk_window_start')}` — `{report['time_range'].get('risk_window_end')}`",
        "",
        "## Сводка",
        "",
        "| Уровень | Количество IOC |",
        "|---|---:|",
    ]
    for level, count in report["summary"]["risk_levels"].items():
        lines.append(f"| {level} | {count} |")
    lines += [
        "",
        "## Приоритеты расследования",
        "",
        "| IOC | Origin | Alerts | Аномалии | Score | Уровень | Состояние | Покрытие |",
        "|---|---|---:|---:|---:|---|---|---|",
    ]
    for f in findings:
        risk = f.risk
        cov = (
            f"{risk.coverage.scoring_informative}/{risk.coverage.scoring_applicable} scoring"
            if risk
            else "n/a"
        )
        lines.append(
            f"| `{defang(f.ioc.id)}` | {f.ioc.origin.value} | {f.alert_count} | {f.anomaly_count} | "
            f"{risk.score if risk else 0} | {risk.level.value if risk else 'n/a'} | "
            f"{risk.assessment_state.value if risk else 'n/a'} | {cov} |"
        )
    integrations = report.get("integrations")
    if integrations:
        lines += [
            "",
            "## Интеграции",
            "",
            "| Интеграция | Роль | Статус | ok | not_found | policy_skipped | Ошибки | malicious / suspicious |",
            "|---|---|---|---:|---:|---:|---:|---:|",
        ]
        for src in integrations.get("local_sources", []):
            lines.append(
                f"| {src['title']} | локальный источник | {src['status']} | {src['events']} | 0 | 0 | {src['errors']} | — |"
            )
        for prov in integrations.get("ti_providers", []):
            c = prov["counts"]
            errs = sum(
                c.get(k, 0)
                for k in (
                    "timeout",
                    "network_error",
                    "rate_limited",
                    "auth_error",
                    "invalid_response",
                    "provider_error",
                )
            )
            lines.append(
                f"| {prov['title']} | {prov['role']} | {prov['status']} | {c.get('ok', 0)} | "
                f"{c.get('not_found', 0)} | {c.get('policy_skipped', 0)} | {errs} | "
                f"{prov['malicious']} / {prov['suspicious']} |"
            )
        tg = integrations.get("telegram", {})
        tg_c = tg.get("counts", {})
        lines.append(
            f"| Telegram | уведомления | {tg.get('status', 'disabled')} | {tg_c.get('sent', 0)} | 0 | "
            f"{sum(v for k, v in tg_c.items() if k.startswith('skipped'))} | {tg_c.get('failed', 0)} | — |"
        )
    lines += ["", "## Ограничения", ""]
    lines += [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines) + "\n"


def render_hunting_markdown(findings: list[Finding]) -> str:
    lines = ["# Рекомендации Threat Hunting", ""]
    for f in findings:
        lines.append(
            f"## `{defang(f.ioc.id)}` (уровень: {f.risk.level.value if f.risk else 'n/a'})"
        )
        lines.append("")
        for rec in f.recommendations:
            lines += [
                f"### {rec.target_system} — `{rec.id}`",
                f"- **Цель:** {rec.purpose}",
                f"- **Период поиска:** `{rec.period_start}` — `{rec.period_end}`",
                f"- **Требуемый аудит/права:** {rec.required_audit}",
                f"- **Ожидаемые поля:** {rec.expected_fields}",
                f"- **Интерпретация:** {rec.interpretation}",
                f"- **Ограничения:** {rec.limitations}",
                "",
                "```text",
                rec.query_example,
                "```",
                "",
            ]
    return "\n".join(lines)


def render_references_markdown(findings: list[Finding]) -> str:
    lines = ["# Внешние источники и ссылки", ""]
    for f in findings:
        lines.append(f"## `{defang(f.ioc.id)}`")
        lines.append("")
        for res in f.provider_results:
            permalink = res.details.get("permalink")
            lines.append(
                f"- **{res.provider}**: статус `{res.status.value}`, вердикт `{res.verdict.value}`"
            )
            if isinstance(permalink, str) and permalink.startswith("https://"):
                lines.append(f"  - Отчёт провайдера: <{permalink}>")
            for ref in res.details.get("references", []) or []:
                if isinstance(ref, str) and ref.startswith(("https://", "http://")):
                    lines.append(f"  - Первоисточник: <{ref}>")
        lines.append("")
    lines.append("> Ссылки на исследуемые IOC намеренно не являются активными гиперссылками.")
    return "\n".join(lines) + "\n"


def render_hosts_csv(graph: NetworkGraph) -> str:
    rows = []
    for host in sorted(graph.hosts.values(), key=lambda h: h.id):
        rows.append(
            {
                "host_id": host.id,
                "ip": host.addresses[0] if host.addresses else "",
                "hostname": escape_csv_formula(host.hostname or ""),
                "zone": escape_csv_formula(host.zone),
                "roles": escape_csv_formula(";".join(host.roles)),
                "role_source": host.role_source,
                "status": host.status.value,
                "status_reason": escape_csv_formula(host.status_reason),
                "first_seen": host.first_seen.isoformat() if host.first_seen else "",
                "last_seen": host.last_seen.isoformat() if host.last_seen else "",
            }
        )
    buffer = io.StringIO()
    pd.DataFrame(
        rows,
        columns=[
            "host_id",
            "ip",
            "hostname",
            "zone",
            "roles",
            "role_source",
            "status",
            "status_reason",
            "first_seen",
            "last_seen",
        ],
    ).to_csv(buffer, index=False)
    return "\ufeff" + buffer.getvalue()


def render_connections_csv(graph: NetworkGraph) -> str:
    buffer = io.StringIO()
    pd.DataFrame([c.to_dict() for c in graph.connections]).to_csv(buffer, index=False)
    return "\ufeff" + buffer.getvalue()


def render_timeline_csv(timeline: Timeline) -> str:
    rows = []
    for item in timeline.items:
        row = item.to_dict()
        row["description"] = escape_csv_formula(row["description"])
        rows.append(row)
    buffer = io.StringIO()
    pd.DataFrame(rows).to_csv(buffer, index=False)
    return "\ufeff" + buffer.getvalue()
