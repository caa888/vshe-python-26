from __future__ import annotations

import sys
from collections.abc import Callable

from tmh.hunting.profile import InfrastructureProfile

OS_OPTIONS = ["Windows 10/11", "Windows Server", "Linux"]
IDENTITY_OPTIONS = ["AD (2008/2019)", "FreeIPA", "Samba DC"]
SERVICE_OPTIONS = ["DNS", "Firewall", "VPN", "Proxy", "Suricata", "Zeek"]
TELEMETRY_OPTIONS = ["Sysmon", "auditd", "journald", "EDR", "Почтовый шлюз"]
SIEM_OPTIONS = ["Wazuh", "Splunk", "Elastic/OpenSearch", "MaxPatrol SIEM"]
RETENTION_SOURCES = [
    "sysmon",
    "auditd",
    "journald",
    "edr",
    "siem",
    "mail",
    "suricata",
    "zeek",
]


def run_questionnaire(
    *,
    input_fn: Callable[[str], str] = input,
    is_tty: bool | None = None,
) -> tuple[InfrastructureProfile | None, str]:
    tty = sys.stdin.isatty() if is_tty is None else is_tty
    if not tty:
        return None, (
            "Интерактивный опросник требует TTY. Создайте профиль вручную в "
            "workspace/profiles/infrastructure.json или запустите --setup в терминале."
        )
    print("=== Настройка профиля инфраструктуры TMH (ответ «неизвестно» допускается) ===")
    profile = InfrastructureProfile()
    profile.operating_systems = _ask_multi("Операционные системы", OS_OPTIONS, input_fn)
    profile.identity = _ask_multi("Службы каталогов / идентификация", IDENTITY_OPTIONS, input_fn)
    profile.network_services = _ask_multi("Сетевые сервисы", SERVICE_OPTIONS, input_fn)
    profile.telemetry = _ask_multi("Телеметрия и журналы", TELEMETRY_OPTIONS, input_fn)
    profile.siem = _ask_multi("SIEM", SIEM_OPTIONS, input_fn)
    profile.mail_gateway = "Почтовый шлюз" in profile.telemetry

    cidrs_raw = input_fn(
        "Внутренние CIDR через запятую (например 192.168.8.0/24), Enter — пропустить: "
    )
    profile.internal_cidrs = [c.strip() for c in cidrs_raw.split(",") if c.strip()]

    city = input_fn("Город локальной точки на карте (или Enter — не задан): ").strip()
    if city:
        lat_raw = input_fn("Широта локальной точки (например 55.75): ").strip()
        lon_raw = input_fn("Долгота локальной точки (например 37.61): ").strip()
        try:
            profile.local_location = {
                "city": city,
                "latitude": float(lat_raw) if lat_raw else None,
                "longitude": float(lon_raw) if lon_raw else None,
            }
        except ValueError:
            profile.local_location = {"city": city, "latitude": None, "longitude": None}
    tz = input_fn("Часовой пояс отображения [UTC]: ").strip()
    if tz:
        profile.timezone = tz
    print("Период хранения по типам источников, дней (Enter — 1, «неизвестно» — 1):")
    retention: dict[str, int] = {}
    for source in RETENTION_SOURCES:
        raw = input_fn(f"  {source} [1]: ").strip()
        if raw.lower() in {"", "неизвестно", "unknown"}:
            retention[source] = 1
            continue
        try:
            retention[source] = max(1, int(raw))
        except ValueError:
            retention[source] = 1
    profile.retention_days = retention
    return profile, "Профиль сформирован"


def _ask_multi(title: str, options: list[str], input_fn: Callable[[str], str]) -> list[str]:
    print(f"\n{title}:")
    for idx, option in enumerate(options, start=1):
        print(f"  {idx}. {option}")
    raw = input_fn("Выберите номера через запятую (Enter — неизвестно): ")
    selected: list[str] = []
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit() and 1 <= int(part) <= len(options):
            selected.append(options[int(part) - 1])
        elif part.lower() in {"неизвестно", "unknown", "0"}:
            continue
    return selected
