# Рекомендации Threat Hunting

## `ip:203[.]0[.]113[.]10` (уровень: critical)

### Windows / Sysmon — `hunt-sysmon-ip:203.0.113.10`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-09-13 10:02:20+00:00` — `2026-12-12 11:02:20+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*203.0.113.10*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-ip:203.0.113.10`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-09-13 10:02:20+00:00` — `2026-12-12 11:02:20+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*203.0.113.10*" }
```

### Linux (journald / auditd) — `hunt-linux-ip:203.0.113.10`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-09-13 10:02:20+00:00` — `2026-12-12 11:02:20+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-09-13T10:02:20+00:00' --until '2026-12-12T11:02:20+00:00' --no-pager | grep -F -- '203.0.113.10'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-ip:203.0.113.10`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-09-13 10:02:20+00:00` — `2026-12-12 11:02:20+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "203.0.113.10" earliest=1789293740 latest=1797073340
```

### Elastic/OpenSearch / EDR — `hunt-siem-ip:203.0.113.10`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-09-13 10:02:20+00:00` — `2026-12-12 11:02:20+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"203.0.113.10" AND @timestamp:[2026-09-13T10:02:20+00:00 TO 2026-12-12T11:02:20+00:00]
```

## `ip:198[.]51[.]100[.]20` (уровень: high)

### Windows / Sysmon — `hunt-sysmon-ip:198.51.100.20`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-11-12 10:04:45+00:00` — `2026-12-12 11:04:45+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*198.51.100.20*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-ip:198.51.100.20`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-11-12 10:04:45+00:00` — `2026-12-12 11:04:45+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*198.51.100.20*" }
```

### Linux (journald / auditd) — `hunt-linux-ip:198.51.100.20`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-11-12 10:04:45+00:00` — `2026-12-12 11:04:45+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-11-12T10:04:45+00:00' --until '2026-12-12T11:04:45+00:00' --no-pager | grep -F -- '198.51.100.20'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-ip:198.51.100.20`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-11-12 10:04:45+00:00` — `2026-12-12 11:04:45+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "198.51.100.20" earliest=1794477885 latest=1797073485
```

### Elastic/OpenSearch / EDR — `hunt-siem-ip:198.51.100.20`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-11-12 10:04:45+00:00` — `2026-12-12 11:04:45+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"198.51.100.20" AND @timestamp:[2026-11-12T10:04:45+00:00 TO 2026-12-12T11:04:45+00:00]
```

## `ip:198[.]51[.]100[.]44` (уровень: medium)

### Windows / Sysmon — `hunt-sysmon-ip:198.51.100.44`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-12-05 10:05:48+00:00` — `2026-12-12 11:05:48+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*198.51.100.44*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-ip:198.51.100.44`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-12-05 10:05:48+00:00` — `2026-12-12 11:05:48+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*198.51.100.44*" }
```

### Linux (journald / auditd) — `hunt-linux-ip:198.51.100.44`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-12-05 10:05:48+00:00` — `2026-12-12 11:05:48+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-12-05T10:05:48+00:00' --until '2026-12-12T11:05:48+00:00' --no-pager | grep -F -- '198.51.100.44'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-ip:198.51.100.44`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-12-05 10:05:48+00:00` — `2026-12-12 11:05:48+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "198.51.100.44" earliest=1796465148 latest=1797073548
```

### Elastic/OpenSearch / EDR — `hunt-siem-ip:198.51.100.44`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-12-05 10:05:48+00:00` — `2026-12-12 11:05:48+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"198.51.100.44" AND @timestamp:[2026-12-05T10:05:48+00:00 TO 2026-12-12T11:05:48+00:00]
```

## `domain:update-sync[.]example[.]com` (уровень: low)

### Windows / Sysmon — `hunt-sysmon-domain:update-sync.example.com`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*update-sync.example.com*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-domain:update-sync.example.com`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*update-sync.example.com*" }
```

### Linux (journald / auditd) — `hunt-linux-domain:update-sync.example.com`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-12-11T10:06:57+00:00' --until '2026-12-12T11:06:57+00:00' --no-pager | grep -F -- 'update-sync.example.com'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-domain:update-sync.example.com`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "update-sync.example.com" earliest=1796983617 latest=1797073617
```

### Elastic/OpenSearch / EDR — `hunt-siem-domain:update-sync.example.com`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"update\-sync.example.com" AND @timestamp:[2026-12-11T10:06:57+00:00 TO 2026-12-12T11:06:57+00:00]
```

### Почтовый шлюз — `hunt-mail-domain:update-sync.example.com`
- **Цель:** Поиск писем со ссылками, доменами или хешами вложений
- **Период поиска:** `2026-12-11 10:06:57+00:00` — `2026-12-12 11:06:57+00:00`
- **Требуемый аудит/права:** Доступ к журналам MTA/Secure Email Gateway
- **Ожидаемые поля:** timestamp, sender, recipients, subject, attachment_sha256, url, action
- **Интерпретация:** Проверить получателей и факт перехода/открытия вложения
- **Ограничения:** Не открывать вложения и ссылки на рабочей станции аналитика

```text
Поиск по журналу доставки: содержимое/вложение содержит «update-sync.example.com»
```

## `md5:d41d8cd98f00b204e9800998ecf8427e` (уровень: low)

### Windows / Sysmon — `hunt-sysmon-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*d41d8cd98f00b204e9800998ecf8427e*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*d41d8cd98f00b204e9800998ecf8427e*" }
```

### Linux (journald / auditd) — `hunt-linux-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-12-11T10:02:40+00:00' --until '2026-12-12T11:02:40+00:00' --no-pager | grep -F -- 'd41d8cd98f00b204e9800998ecf8427e'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "d41d8cd98f00b204e9800998ecf8427e" earliest=1796983360 latest=1797073360
```

### Elastic/OpenSearch / EDR — `hunt-siem-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"d41d8cd98f00b204e9800998ecf8427e" AND @timestamp:[2026-12-11T10:02:40+00:00 TO 2026-12-12T11:02:40+00:00]
```

### Почтовый шлюз — `hunt-mail-md5:d41d8cd98f00b204e9800998ecf8427e`
- **Цель:** Поиск писем со ссылками, доменами или хешами вложений
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Доступ к журналам MTA/Secure Email Gateway
- **Ожидаемые поля:** timestamp, sender, recipients, subject, attachment_sha256, url, action
- **Интерпретация:** Проверить получателей и факт перехода/открытия вложения
- **Ограничения:** Не открывать вложения и ссылки на рабочей станции аналитика

```text
Поиск по журналу доставки: содержимое/вложение содержит «d41d8cd98f00b204e9800998ecf8427e»
```

## `sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709` (уровень: low)

### Windows / Sysmon — `hunt-sysmon-sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*da39a3ee5e6b4b0d3255bfef95601890afd80709*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*da39a3ee5e6b4b0d3255bfef95601890afd80709*" }
```

### Linux (journald / auditd) — `hunt-linux-sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-12-11T10:02:40+00:00' --until '2026-12-12T11:02:40+00:00' --no-pager | grep -F -- 'da39a3ee5e6b4b0d3255bfef95601890afd80709'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "da39a3ee5e6b4b0d3255bfef95601890afd80709" earliest=1796983360 latest=1797073360
```

### Elastic/OpenSearch / EDR — `hunt-siem-sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-12-11 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"da39a3ee5e6b4b0d3255bfef95601890afd80709" AND @timestamp:[2026-12-11T10:02:40+00:00 TO 2026-12-12T11:02:40+00:00]
```

## `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (уровень: medium)

### Windows / Sysmon — `hunt-sysmon-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1, 3} | Where-Object { $_.Message -like '*e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855*" }
```

### Linux (journald / auditd) — `hunt-linux-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since '2026-12-05T10:02:40+00:00' --until '2026-12-12T11:02:40+00:00' --no-pager | grep -F -- 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" earliest=1796464960 latest=1797073360
```

### Elastic/OpenSearch / EDR — `hunt-siem-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" AND @timestamp:[2026-12-05T10:02:40+00:00 TO 2026-12-12T11:02:40+00:00]
```

### Почтовый шлюз — `hunt-mail-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Цель:** Поиск писем со ссылками, доменами или хешами вложений
- **Период поиска:** `2026-12-05 10:02:40+00:00` — `2026-12-12 11:02:40+00:00`
- **Требуемый аудит/права:** Доступ к журналам MTA/Secure Email Gateway
- **Ожидаемые поля:** timestamp, sender, recipients, subject, attachment_sha256, url, action
- **Интерпретация:** Проверить получателей и факт перехода/открытия вложения
- **Ограничения:** Не открывать вложения и ссылки на рабочей станции аналитика

```text
Поиск по журналу доставки: содержимое/вложение содержит «e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855»
```

## `ip:192[.]0[.]2[.]50` (уровень: low)

### Windows / Sysmon — `hunt-sysmon-ip:192.0.2.50`
- **Цель:** Проверка сетевых соединений, DNS-запросов и создания процессов с IOC
- **Период поиска:** `None` — `None`
- **Требуемый аудит/права:** Sysmon Event ID 1, 3, 22 (при включённом сетевом аудите)
- **Ожидаемые поля:** UtcTime, EventID, SourceIp, DestinationIp, DestinationHostname, QueryName, Image, Hashes
- **Интерпретация:** Сопоставить родительский процесс и учётную запись; одиночный DNS-запрос не доказывает компрометацию
- **Ограничения:** Требуется установленный Sysmon и достаточный срок хранения журнала

```text
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3, 22} | Where-Object { $_.Message -like '*192.0.2.50*' } | Select-Object TimeCreated, Id, Message
```

### Active Directory / Windows Security Log — `hunt-ad-ip:192.0.2.50`
- **Цель:** Проверка интерактивных и сетевых входов, Kerberos TGT/TGS с узла-источника
- **Период поиска:** `None` — `None`
- **Требуемый аудит/права:** Audit Logon Events (4624/4625), Audit Kerberos Service Ticket Operations (4768/4769)
- **Ожидаемые поля:** EventID, IpAddress, TargetUserName, ServiceName, LogonType, TimeCreated
- **Интерпретация:** Множественные 4625 после IOC — повод проверить перебор/использование учётных данных
- **Ограничения:** XML-поля различаются между версиями Windows Server; проверить схему события

```text
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624,4625,4768,4769} | Where-Object { $_.Message -like "*192.0.2.50*" }
```

### Linux (journald / auditd) — `hunt-linux-ip:192.0.2.50`
- **Цель:** Проверка системных журналов и текущих сетевых соединений
- **Период поиска:** `None` — `None`
- **Требуемый аудит/права:** journald, auditd (при наличии правил сетевого аудита)
- **Ожидаемые поля:** _SYSTEMD_UNIT, _PID, _COMM, MESSAGE, timestamp
- **Интерпретация:** Команды не выполняются TMH; ss показывает только текущее состояние
- **Ограничения:** Ретроспектива ограничена глубиной journald/auditd

```text
journalctl --since 'unknown' --until 'unknown' --no-pager | grep -F -- '192.0.2.50'; ss -tunap
```

### Firewall / Proxy / DNS / Suricata / Zeek — `hunt-netsec-ip:192.0.2.50`
- **Цель:** Сопоставление адресов, NAT-сессий, URL и DNS-запросов
- **Период поиска:** `None` — `None`
- **Требуемый аудит/права:** Экспорт журналов perimeter DNS/Proxy/Firewall/IDS
- **Ожидаемые поля:** src_ip, dst_ip, nat_ip, user, url, dns_query, action, _time
- **Интерпретация:** Учитывать NAT и время сенсора; проверить направление соединения
- **Ограничения:** Период ограничен retention периметровых журналов

```text
index=network "192.0.2.50" earliest=0 latest=0
```

### Elastic/OpenSearch / EDR — `hunt-siem-ip:192.0.2.50`
- **Цель:** Поиск IOC в нормализованных событиях SIEM/EDR
- **Период поиска:** `None` — `None`
- **Требуемый аудит/права:** Доступ на чтение индексов SIEM/EDR
- **Ожидаемые поля:** @timestamp, source.ip, destination.ip, dns.question.name, url.full, event.action
- **Интерпретация:** Сопоставление полей ECS; для MaxPatrol/Wazuh адаптировать синтаксис под схему
- **Ограничения:** Названия полей зависят от схемы парсинга

```text
"192.0.2.50" AND @timestamp:[unknown TO unknown]
```
