from __future__ import annotations

from datetime import datetime, timedelta

from tmh.domain.models import Finding, IOCType, Recommendation, RiskLevel
from tmh.hunting.profile import InfrastructureProfile

RETROSPECTIVE_DAYS = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 1,
    RiskLevel.CRITICAL: 1,
}


def escape_kql_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def escape_spl_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def escape_lucene_literal(value: str) -> str:
    for ch in (
        "\\",
        '"',
        ":",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "+",
        "-",
        "!",
        "*",
        "?",
        "|",
        "&",
        "/",
        "^",
        "~",
    ):
        value = value.replace(ch, f"\\{ch}")
    return value


def escape_powershell_literal(value: str) -> str:
    return value.replace("'", "''").replace("\r", " ").replace("\n", " ")


def escape_shell_literal(value: str) -> str:
    return value.replace("'", "'\\''").replace("\r", "").replace("\n", "")


class HuntingEngine:
    def __init__(self, retrospective_days: dict[str, int] | None = None) -> None:
        self.retrospective_days = retrospective_days or {
            k.value: v for k, v in RETROSPECTIVE_DAYS.items()
        }

    def recommend(
        self, finding: Finding, profile: InfrastructureProfile | None
    ) -> list[Recommendation]:
        prof = profile or InfrastructureProfile.universal()
        risk_level = finding.risk.level if finding.risk else RiskLevel.LOW

        def window(source: str) -> tuple[datetime | None, datetime | None]:
            days = _retention_days(prof, source, risk_level.value, self.retrospective_days)
            if anchor is None:
                return None, None
            return anchor - timedelta(days=days), anchor + timedelta(hours=1)

        anchor = finding.ioc.last_local_seen or finding.ioc.first_local_seen
        value = finding.ioc.value
        ps_value = escape_powershell_literal(value)
        sh_value = escape_shell_literal(value)
        recs: list[Recommendation] = []
        os_list = prof.operating_systems or ["Windows 10/11", "Linux"]
        telemetry = set(prof.telemetry)
        identity = prof.identity

        if any("Windows" in os for os in os_list) and (
            not profile or "Sysmon" in telemetry or not telemetry
        ):
            event_ids = "3, 22" if finding.ioc.type != IOCType.SHA256 else "1, 3"
            start, end = window("sysmon")
            recs.append(
                Recommendation(
                    id=f"hunt-sysmon-{finding.ioc.id}",
                    ioc_id=finding.ioc.id,
                    target_system="Windows / Sysmon",
                    purpose="Проверка сетевых соединений, DNS-запросов и создания процессов с IOC",
                    period_start=start,
                    period_end=end,
                    required_audit="Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)",
                    query_example=(
                        f"Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Sysmon/Operational'; Id={event_ids}}} | "
                        f"Where-Object {{ $_.Message -like '*{ps_value}*' }} | "
                        "Select-Object TimeCreated, Id, Message"
                    ),
                    expected_fields="UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes",
                    interpretation=(
                        "Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос "
                        "не доказывает компрометацию"
                    ),
                    limitations="Требуется установленный Sysmon и достаточный срок хранения журнала",
                    references=("https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",),
                )
            )

        if identity and any(x in " ".join(identity) for x in ("AD", "FreeIPA", "Samba")):
            if any("AD" in x for x in identity):
                start, end = window("journald")
                recs.append(
                    Recommendation(
                        id=f"hunt-ad-{finding.ioc.id}",
                        ioc_id=finding.ioc.id,
                        target_system="Active Directory / Windows Security Log",
                        purpose="Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника",
                        period_start=start,
                        period_end=end,
                        required_audit="Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)",
                        query_example=(
                            f'Get-WinEvent -FilterHashtable @{{LogName="Security"; Id=4624,4625,4768,4769}} | '
                            f'Where-Object {{ $_.Message -like "*{escape_kql_literal(value)}*" }}'
                        ),
                        expected_fields="EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated",
                        interpretation="Множественные 4625 после IOC — повод проверить перебор/использование учётных данных",
                        limitations="XML-поля различаются между версиями Windows Server; проверить схему события",
                        references=(
                            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624",
                        ),
                    )
                )
            if any("FreeIPA" in x for x in identity):
                start, end = window("journald")
                recs.append(
                    Recommendation(
                        id=f"hunt-freeipa-{finding.ioc.id}",
                        ioc_id=finding.ioc.id,
                        target_system="FreeIPA (KDC / LDAP / SSSD)",
                        purpose="Проверка обращений к KDC/LDAP и журналов SSSD",
                        period_start=start,
                        period_end=end,
                        required_audit="journald для krb5kdc, dirsrv, sssd",
                        query_example=f"journalctl --since '{_fmt(start)}' --until '{_fmt(end)}' | grep -F -- '{sh_value}'",
                        expected_fields="timestamp, unit, client IP, principal, LDAP bind DN",
                        interpretation="Проверить сервисные principals и аномальные обращения",
                        limitations="Требуется включённое журналирование KDC/LDAP",
                        references=("https://www.freeipa.org/page/Documentation",),
                    )
                )
            if any("Samba" in x for x in identity):
                start, end = window("journald")
                recs.append(
                    Recommendation(
                        id=f"hunt-samba-{finding.ioc.id}",
                        ioc_id=finding.ioc.id,
                        target_system="Samba DC",
                        purpose="Проверка auth_audit / auth_json_audit",
                        period_start=start,
                        period_end=end,
                        required_audit="log level = 3 auth_audit:3g auth_json_audit:3g",
                        query_example=f"journalctl -u samba-ad-dc --since '{_fmt(start)}' --until '{_fmt(end)}' | grep -F -- '{sh_value}'",
                        expected_fields="timestamp, remoteAddress, user, service, status",
                        interpretation="Сопоставление Kerberos/LDAP операций с событием",
                        limitations="Формат зависит от версии Samba",
                        references=(
                            "https://wiki.samba.org/index.php/Setting_up_Samba_as_an_Active_Directory_Domain_Controller",
                        ),
                    )
                )

        if any("Linux" in os for os in os_list):
            start, end = window("journald")
            recs.append(
                Recommendation(
                    id=f"hunt-linux-{finding.ioc.id}",
                    ioc_id=finding.ioc.id,
                    target_system="Linux (journald / auditd)",
                    purpose="Проверка системных журналов и текущих сетевых соединений",
                    period_start=start,
                    period_end=end,
                    required_audit="journald, auditd (при наличии правил сетевого аудита)",
                    query_example=(
                        f"journalctl --since '{_fmt(start)}' --until '{_fmt(end)}' --no-pager | grep -F -- '{sh_value}'; "
                        "ss -tunap"
                    ),
                    expected_fields="_SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp",
                    interpretation="Команды не выполняются TMH; ss показывает только текущее состояние",
                    limitations="Ретроспектива ограничена глубиной journald/auditd",
                    references=(
                        "https://www.freedesktop.org/software/systemd/man/latest/journalctl.html",
                    ),
                )
            )

        start, end = window("suricata")
        recs.append(
            Recommendation(
                id=f"hunt-netsec-{finding.ioc.id}",
                ioc_id=finding.ioc.id,
                target_system="Firewall / Proxy / DNS / Suricata / Zeek",
                purpose="Сопоставление адресов, NAT-сессий, URL и DNS-запросов",
                period_start=start,
                period_end=end,
                required_audit="Экспорт журналов perimeter DNS/Proxy/Firewall/IDS",
                query_example=(
                    f'index=network "{escape_spl_literal(value)}" '
                    f"earliest={_spl_ts(start)} latest={_spl_ts(end)}"
                ),
                expected_fields="src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time",
                interpretation="Учитывать NAT и время сенсора; проверить направление соединения",
                limitations="Период ограничен retention периметровых журналов",
                references=("https://docs.splunk.com/Documentation/Splunk/latest/SearchReference",),
            )
        )

        siem_list = prof.siem or ["Elastic/OpenSearch"]
        for siem in siem_list:
            if "Splunk" in siem:
                continue
            start, end = window("siem")
            recs.append(
                Recommendation(
                    id=f"hunt-siem-{finding.ioc.id}",
                    ioc_id=finding.ioc.id,
                    target_system=f"{siem} / EDR",
                    purpose="Поиск IOC в нормализованных событиях SIEM/EDR",
                    period_start=start,
                    period_end=end,
                    required_audit="Доступ на чтение индексов SIEM/EDR",
                    query_example=(
                        f'"{escape_lucene_literal(value)}" AND @timestamp:[{_fmt(start)} TO {_fmt(end)}]'
                    ),
                    expected_fields="@timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action",
                    interpretation="Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему",
                    limitations="Названия полей зависят от схемы парсинга",
                    references=("https://www.elastic.co/guide/en/ecs/current/index.html",),
                )
            )

        if prof.mail_gateway and finding.ioc.type in {
            IOCType.URL,
            IOCType.DOMAIN,
            IOCType.SHA256,
            IOCType.MD5,
        }:
            start, end = window("mail")
            recs.append(
                Recommendation(
                    id=f"hunt-mail-{finding.ioc.id}",
                    ioc_id=finding.ioc.id,
                    target_system="Почтовый шлюз",
                    purpose="Поиск писем со ссылками, доменами или хешами вложений",
                    period_start=start,
                    period_end=end,
                    required_audit="Доступ к журналам MTA/Secure Email Gateway",
                    query_example=f"Поиск по журналу доставки: содержимое/вложение содержит «{value.replace(chr(10), ' ')}»",
                    expected_fields="timestamp, sender, recipients, subject, attachment_sha256, url, action",
                    interpretation="Проверить получателей и факт перехода/открытия вложения",
                    limitations="Не открывать вложения и ссылки на рабочей станции аналитика",
                    references=(),
                )
            )
        return recs


def _retention_days(
    profile: InfrastructureProfile, source: str, risk_level: str, fallback: dict[str, int]
) -> int:
    raw = profile.retention_days.get(source, profile.retention_days.get("default"))
    days = raw if isinstance(raw, int) else fallback.get(risk_level, 1)
    return days if days >= 1 else 1


def _fmt(dt: datetime | None) -> str:
    return dt.isoformat() if dt else "unknown"


def _spl_ts(dt: datetime | None) -> str:
    return str(int(dt.timestamp())) if dt else "0"
