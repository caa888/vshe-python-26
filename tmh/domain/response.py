from __future__ import annotations

from datetime import datetime

from tmh.domain.models import (
    ActionResult,
    ActionStatus,
    ActionType,
    AssessmentState,
    Finding,
    IOCOrigin,
    IOCType,
    RiskAssessment,
    RiskLevel,
)


def plan_actions(
    finding: Finding,
    risk: RiskAssessment,
    *,
    planned_at: datetime,
    simulate_blocking: bool = True,
    notify_allowed: bool = False,
) -> list[ActionResult]:
    actions: list[ActionResult] = []
    is_internal_subject = finding.ioc.origin == IOCOrigin.OBSERVED and bool(finding.event_ids)

    actions.append(
        ActionResult(
            type=ActionType.LOG,
            planned_at=planned_at,
            completed_at=planned_at,
            status=ActionStatus.EXECUTED,
            simulated=False,
            reason=f"Запись в отчёт и журнал: уровень {risk.level.value}, score {risk.score}",
        )
    )

    if risk.assessment_state == AssessmentState.INSUFFICIENT:
        actions.append(
            ActionResult(
                type=ActionType.MANUAL_REVIEW,
                planned_at=planned_at,
                completed_at=planned_at,
                status=ActionStatus.PLANNED,
                simulated=False,
                reason="Недостаточно данных для достоверной оценки — требуется проверка аналитиком",
                notification_status="insufficient_data_warning",
            )
        )
        return actions

    if risk.level in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}:
        actions.append(
            ActionResult(
                type=ActionType.CONSOLE_WARNING,
                planned_at=planned_at,
                completed_at=planned_at,
                status=ActionStatus.EXECUTED,
                simulated=False,
                reason=f"Предупреждение в консоли: {finding.ioc.id} -> {risk.level.value}",
            )
        )

    if risk.level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        actions.append(
            ActionResult(
                type=ActionType.NOTIFY,
                planned_at=planned_at,
                completed_at=None,
                status=ActionStatus.PLANNED if notify_allowed else ActionStatus.SKIPPED,
                simulated=not notify_allowed,
                reason=(
                    "Уведомление разрешено (--notify и настройка Telegram)"
                    if notify_allowed
                    else "Уведомление пропущено: требуется --notify и telegram_enabled=true"
                ),
                notification_status="pending" if notify_allowed else "disabled",
            )
        )

    if risk.level == RiskLevel.CRITICAL and is_internal_subject:
        if not simulate_blocking:
            actions.append(
                ActionResult(
                    type=_blocking_action_type(finding.ioc.type),
                    planned_at=planned_at,
                    completed_at=planned_at,
                    status=ActionStatus.SKIPPED,
                    simulated=True,
                    reason="Имитация блокировки отключена в конфигурации response.simulate_blocking",
                )
            )
        else:
            actions.append(
                ActionResult(
                    type=_blocking_action_type(finding.ioc.type),
                    planned_at=planned_at,
                    completed_at=planned_at,
                    status=ActionStatus.SIMULATED,
                    simulated=True,
                    reason=(
                        f"ИМИТАЦИЯ: {_blocking_verb(finding.ioc.type)} {finding.ioc.id} "
                        "в локальной политике (сетевое состояние не изменяется)"
                    ),
                )
            )
    elif risk.level == RiskLevel.CRITICAL:
        actions.append(
            ActionResult(
                type=ActionType.MANUAL_REVIEW,
                planned_at=planned_at,
                completed_at=planned_at,
                status=ActionStatus.PLANNED,
                simulated=False,
                reason=(
                    "Репутационная рекомендация для manual/related IOC: проверка аналитиком, "
                    "без автоматического заявления об инциденте"
                ),
            )
        )
    return actions


def _blocking_action_type(ioc_type: IOCType) -> ActionType:
    return ActionType.SIMULATE_QUARANTINE if ioc_type.is_hash else ActionType.SIMULATE_BLOCK


def _blocking_verb(ioc_type: IOCType) -> str:
    if ioc_type.is_hash:
        return "карантин хеша"
    if ioc_type == IOCType.IP:
        return "блокировка IP"
    if ioc_type == IOCType.DOMAIN:
        return "блокировка домена"
    return "блокировка URL"
