from __future__ import annotations

import json
import logging
from dataclasses import dataclass

import requests

from tmh.adapters.http import EgressBlockedError, RequestsHttpTransport, ResponseTooLargeError
from tmh.domain.models import Finding, Mode
from tmh.domain.validation import defang


@dataclass(frozen=True)
class NotificationResult:
    status: str
    simulated: bool
    error_code: str | None = None
    message_id: int | None = None


class TelegramNotifier:
    def __init__(
        self,
        *,
        bot_token: str = "",
        chat_id: str = "",
        transport: RequestsHttpTransport | None = None,
        allow_sensitive: bool = False,
    ) -> None:
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.transport = transport
        self.allow_sensitive = allow_sensitive
        self.sent_keys: set[tuple[str, str]] = set()
        self.logger = logging.getLogger(__name__)

    def send_finding(
        self,
        finding: Finding,
        *,
        case_id: str,
        mode: Mode,
        notify_enabled: bool,
        telegram_enabled: bool,
    ) -> NotificationResult:
        key = (case_id, finding.ioc.id)
        if key in self.sent_keys:
            return NotificationResult(status="deduplicated", simulated=True)
        if mode != Mode.LIVE:
            self.sent_keys.add(key)
            return NotificationResult(status="simulated_demo_offline", simulated=True)
        if not notify_enabled or not telegram_enabled:
            return NotificationResult(status="skipped_not_enabled", simulated=True)
        if not self.bot_token or not self.chat_id or self.transport is None:
            return NotificationResult(
                status="failed", simulated=False, error_code="missing_telegram_config"
            )
        risk = finding.risk
        level = risk.level.value if risk else "unknown"
        state = risk.assessment_state.value if risk else "unknown"
        score = risk.score if risk else 0
        shown_ioc = finding.ioc.value if self.allow_sensitive else defang(finding.ioc.value)
        has_local = bool(finding.alert_count or finding.anomaly_count)
        title = (
            "TMH: предупреждение по наблюдаемому IOC"
            if has_local
            else "TMH: результат проверки репутации IOC (не инцидент)"
        )
        lines = [
            title,
            f"Case: {case_id}",
            f"IOC: {finding.ioc.type.value} {shown_ioc} (origin={finding.ioc.origin.value})",
            f"Risk: {level} ({score}/100), state={state}",
        ]
        if risk:
            lines.append(
                f"Локально: {finding.alert_count} alert, {finding.anomaly_count} аномалий; "
                f"scoring {risk.coverage.scoring_informative}/{risk.coverage.scoring_applicable}"
            )
        verdicts = [
            f"{p.provider}={p.verdict.value}"
            for p in finding.provider_results
            if p.status.value in {"ok", "not_found"}
        ]
        if verdicts:
            lines.append("TI: " + ", ".join(verdicts[:6]))
        if state != "complete":
            lines.append(
                "ВНИМАНИЕ: оценка предварительная/недостаточная — требуется проверка аналитиком."
            )
        text = "\n".join(lines)[:4000]
        try:
            response = self.transport.request(
                "POST",
                f"https://api.telegram.org/bot{self.bot_token}/sendMessage",
                json_body={
                    "chat_id": self.chat_id,
                    "text": text,
                    "disable_web_page_preview": True,
                },
            )
        except (
            requests.exceptions.RequestException,
            EgressBlockedError,
            ResponseTooLargeError,
        ) as exc:
            self.logger.warning("telegram_send_failed error=%s", type(exc).__name__)
            return NotificationResult(
                status="failed", simulated=False, error_code=type(exc).__name__
            )
        if response.status_code == 429:
            return NotificationResult(status="failed", simulated=False, error_code="rate_limited")
        if response.status_code != 200:
            description = _telegram_error_description(response.body, self.bot_token)
            self.logger.warning(
                "telegram_api_error status=%s detail=%s", response.status_code, description
            )
            return NotificationResult(
                status="failed",
                simulated=False,
                error_code=f"http_{response.status_code}: {description}"[:200],
            )
        try:
            payload = response.json()
        except ValueError:
            return NotificationResult(status="failed", simulated=False, error_code="invalid_json")
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            return NotificationResult(status="failed", simulated=False, error_code="api_not_ok")
        self.sent_keys.add(key)
        result = payload.get("result", {})
        message_id = result.get("message_id") if isinstance(result, dict) else None
        self.logger.info("telegram_sent case=%s message_id=%s", case_id, message_id)
        return NotificationResult(
            status="sent",
            simulated=False,
            message_id=message_id if isinstance(message_id, int) else None,
        )


def _telegram_error_description(body: bytes, token: str) -> str:
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
        raw = (
            str(data.get("description") or "unknown_error")
            if isinstance(data, dict)
            else "unknown_error"
        )
    except ValueError:
        raw = "non_json_error_response"
    return raw.replace(token, "***") if token else raw
