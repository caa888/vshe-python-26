# Техническое задание

# Threat Monitor & Hunter (TMH)

**Версия:** 1.1 · **Дата:** 12.12.2026 · **Статус:** проект спецификации для разработки и приёмки

**Назначение документа:** единый источник требований для разработчика, проверяющего домашнее задание и дальнейшего развития проекта. Требования с идентификаторами FR, NFR, SEC и AT подлежат проверке. Приведённые интерфейсы и значения настроек являются спецификацией, а не подтверждением существования готового приложения.

**1.1 относительно 1.0:** закрыты противоречия CLI/политики egress и кодов выхода; зафиксированы нормализация IP, Community ID, поля TShark, идентификатор URL VirusTotal, методы Hybrid Analysis и ThreatFox `exact_match`; уточнены зоны OpenTIP, pacing VT, влияние privacy на U/H и границы таймингов DEMO. Функциональный объём P0–P3 не расширялся.

## 0. Оглавление

1. Цель, границы и приоритеты
2. Соответствие домашнему заданию
3. Архитектура и чистота кода
4. Структура репозитория и стек
5. Сценарии использования и CLI
6. Конфигурация, профиль инфраструктуры
7. Локальные источники и нормализация
8. Модель данных и доказательства
9. Внешние источники Threat Intelligence
10. Корреляция, оценка риска и полнота данных
11. История IOC и контекст угроз
12. Реагирование и Threat Hunting
13. Пассивное построение топологии
14. Географическая карта IOC
15. Хронология и TimeLapse
16. Отчётность и UX
17. Безопасность и конфиденциальность
18. Надёжность и производительность
19. Docker, CI/CD и эксплуатация
20. Тестирование и приёмка
21. Этапы реализации и Definition of Done
22. Документация и источники

---

## 1. Цель, границы и приоритеты

### 1.1. Цель

Разработать автономный инструмент для пассивного анализа журналов и сетевых дампов, выявления потенциальных угроз, обогащения IOC сведениями из внешних источников, корреляции, оценки приоритета расследования, имитационного реагирования, построения сетевых и географических карт, формирования истории наблюдений и рекомендаций специалисту ИБ.

Целевой пользователь — специалист Blue Team/SOC, аналитик Threat Intelligence или обучающийся по информационной безопасности. Основной пользовательский интерфейс — CLI, основной аналитический результат — локальный интерактивный HTML-отчёт. Обязательные результаты домашней работы — отдельные CSV/JSON и PNG.

### 1.2. Границы

В проект входят: чтение Suricata EVE JSON, PCAP/PCAPNG, опциональных логов Zeek, ручной ввод IOC и импорт инвентаризации; шесть TI-адаптеров; корреляция, оценка риска, история и связанные IOC; профиль инфраструктуры; рекомендации и экспорт; карты и временная реконструкция; Docker и тесты.

Не входят: активное сканирование сети, установка или запуск Scanopy, захват живого трафика, удалённое выполнение команд, изменение ACL/Firewall/EDR, загрузка файлов в песочницы, инициирование новых веб-сканирований, скачивание вредоносных образцов, посещение исследуемых URL, расшифровка TLS, автоматическое утверждение о компрометации, эксплуатация уязвимостей, обязательная СУБД, постоянный веб-сервис, LLM. Vulners не является обязательным: задание допускает выбор Suricata и VirusTotal, а анализ подозрительных сетевых событий является выбранным сценарием. CVSS не имитируется и не подменяется Risk Score.

Scanopy, Radware Live Threat Map и Kaspersky Cybermap — визуальные ориентиры. Не использовать их исходный код, брендинг, телеметрию или графические материалы без соответствующих прав. Реализовать собственный дизайн.

### 1.3. Приоритеты

| Приоритет | Назначение | Обязательства |
|---|---|---|
| P0 | Домашняя работа до 10 баллов | Suricata + реальный адаптер VT; корреляция; риск; реакция; CSV/JSON и 2 PNG; конфигурация, CLI, logging, тесты, README, Docker, Telegram при настройке |
| P1 | Основная расширенная функциональность | Остальные пять TI API, история и связи IOC, ручной ввод, профиль, рекомендации, PCAP и импорт инвентаризации |
| P2 | Интерактивная аналитика | HTML-отчёт, 2D-карта мира, внутренняя топология, граф IOC, временной проигрыватель, базовый экспорт SVG/PNG |
| P3 | Расширенная визуализация | 3D-глобус, GIF локальной и географической хронологии, draw.io, дополнительные графики, импорт Zeek |

Все уровни входят в целевой объём. P0 является самостоятельным вертикальным срезом и не должен зависеть от готовности P1–P3. Публикация промежуточного релиза P0 допустима; полная версия считается завершённой только после приёмки всего согласованного объёма.

## 2. Матрица соответствия домашнему заданию

| Критерий | Реализация | Доказательство | Баллы |
|---|---|---|---:|
| Два источника | EVE JSON + VirusTotal v3 (LIVE) | журнал обращения к API и результат в отчёте | 1 |
| Анализ | агрегация alert, детекция подозрительной DNS-активности, нормализация | CLI, отчёт, тесты | 2 |
| Реагирование | консоль, имитация блокировки, опциональное реальное уведомление Telegram | журнал действий, статус уведомления | 2 |
| Отчёт | CSV или JSON (по умолчанию оба) | reports/demo/report.csv, report.json | 1 |
| График | топ-5 подозрительных IOC по числу событий | top_indicators.png | 1 |
| Описание | README с назначением, запуском, ограничениями | README.md | 1 |
| Блок А | корреляция по IOC, многофакторная формула, 4 уровня, разные реакции, риск в отчёте, второй PNG | risk_levels.png, тесты, README | 1 |
| Блок Б | внешние настройки, CLI argparse, graceful degradation, logging, >=3 тестов | config.json, .env.example, CI, тесты отказов | 1 |
| **Всего** | **при выполнении всех критериев** | **доступный GitHub** | **10** |

DEMO использует синтетические данные и не доказывает реального взаимодействия с API. До сдачи необходимо выполнить разрешённый LIVE-запрос VirusTotal с собственным ключом, подтвердить использование обоих источников и отдельно проверить реальную отправку уведомления Telegram. Публикуемые доказательства обезличить; реальные журналы, ключи и чужие данные не выкладывать. Оценку выставляет преподаватель.

## 3. Архитектура и чистота кода

### 3.1. Принципы

- KISS, DRY, YAGNI, SOLID, Separation of Concerns. Не вводить абстракции без реального потребителя.
- Бизнес-логика не импортирует requests, pandas, matplotlib, UI или argparse. Внешние библиотеки применяются в адаптерах, прикладном слое агрегации/отчётности.
- Модели предметной области: dataclass, Enum, type hints. Порты — небольшие Protocol там, где реально требуется подмена реализации (например TI-адаптеры, HTTP transport, clock).
- Чистые функции для нормализации, вычисления score, определения уровня, корреляции и выбора действия. Не использовать глобальное изменяемое состояние.
- Dependency Injection через явную передачу аргументов/конструкторы; composition root в CLI. Без DI-контейнера, сервис-локатора и сложного наследования.
- Понятные английские имена в коде; русский README, сообщения пользователя и аналитические отчёты. Комментарии объясняют причины решений, а не пересказывают код.
- PEP 8, Ruff (lint + format), типизация публичных контрактов, mypy для domain/application. Ориентир: функция выполняет одну задачу; размер файла определяется связностью, а не формальным числом строк.
- Исключения обрабатываются на границах IO. Не использовать bare except, пустые обработчики, скрытое подавление ошибок или бессистемные retry. Не логировать секреты.
- Тесты не зависят от внешнего Интернета, реального времени или наличия API-ключей. Часы, транспорт, фикстуры подменяемы. Случайная раскладка графов использует фиксированный seed для статических экспортов.

### 3.2. Архитектурные слои

```mermaid
flowchart TD
  CLI[CLI / argparse / questionnaire] --> APP[Application / use cases]
  APP --> DOM[Domain / IOC / event / risk / evidence]
  APP --> PORTS[Ports / contracts]
  AD[Adapters / Suricata / PCAP / Zeek / TI / Telegram / cache] --> PORTS
  PORTS --> DOM
  APP --> REP[Reporting / pandas / charts / HTML]
  REP --> DOM
  CLI --> AD
  CLI --> REP
```

Поток выполнения: загрузка настроек → чтение входов → нормализация → локальная агрегация и кандидаты → проверка политики передачи → обогащение через API → корреляция → риск и полнота → рекомендации → реагирование → отчёты и манифест. Отказы опциональных этапов не прерывают независимые этапы.

### 3.3. Контракты модулей

| Компонент | Контракт (схематично) | Ответственность |
|---|---|---|
| Collector | `read(path) -> Iterator[RawEvent]` | потоковое чтение, счётчики ошибок |
| Normalizer | `normalize(raw) -> Event` | приведение форматов, валидация |
| Detector | `detect(events, settings) -> list[Candidate]` | локальные правила |
| Provider | `supports(kind) -> bool`; `lookup(ioc, options) -> ProviderResult` | запрос и преобразование ответа |
| Correlator | `correlate(events, results) -> list[Finding]` | связывание по каноническому IOC |
| RiskEngine | `assess(finding, policy) -> RiskAssessment` | детерминированная оценка |
| HuntingEngine | `recommend(finding, profile) -> list[Recommendation]` | шаблоны проверки |
| ResponseEngine | `plan(assessment) -> Action`; `execute(action) -> ActionResult` | безопасная реакция и её статус |
| NetworkBuilder | `build(events, inventory) -> NetworkGraph` | наблюдавшиеся узлы и связи |
| TimelineBuilder | `build(events, findings) -> Timeline` | временная последовательность |
| Reporter | `write(case, output_dir) -> ArtifactManifest` | форматы и визуализация |

Никакой адаптер API не определяет риск самостоятельно. Никакой шаблон отчёта не пересчитывает Risk Score. Доменная модель — единственный источник семантики статусов.

## 4. Структура репозитория и стек

```text
threat-monitor-hunter/
├── main.py                     # тонкая точка входа, вызов cli.main()
├── pyproject.toml               # метаданные, lint, test, coverage
├── requirements.in              # прямые зависимости
├── requirements.txt             # зафиксированные версии
├── requirements-dev.txt
├── config.json                  # только несекретные настройки
├── .env.example
├── .gitignore
├── .dockerignore
├── Dockerfile
├── compose.yaml
├── README.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── docs/
│   ├── TZ.md
│   ├── architecture.md
│   ├── risk-model.md
│   ├── api-capabilities.md
│   └── acceptance.md
├── tmh/
│   ├── cli.py
│   ├── settings.py
│   ├── domain/                  # models, validation, risk, correlation
│   ├── application/             # pipeline, use cases, ports
│   ├── adapters/
│   │   ├── sources/             # eve, pcap, zeek, inventory
│   │   ├── providers/           # vt, urlscan, opentip, hybrid, otx, threatfox
│   │   ├── http.py
│   │   ├── cache.py
│   │   ├── geoip.py
│   │   └── telegram.py
│   ├── hunting/                 # profile, questionnaire, templates
│   ├── network/                 # topology, timeline, relationships
│   └── reporting/               # json/csv/md, charts, HTML, SVG, draw.io, GIF
│       ├── templates/
│       └── static/               # локальные JS/CSS/карты/иконки
├── examples/                    # синтетические логи, PCAP, профиль
├── tests/                       # unit, integration, fixtures
├── reports/demo/                # безопасные образцы для проверки
├── workspace/                   # локальные входы, кэш, профили, отчёты (gitignored)
└── .github/workflows/ci.yml
```

Модули — обычные Python-пакеты с `__init__.py` по необходимости. Имена каталогов ориентировочные; не создавать пустые слои или дублирующие wrappers.

Стек: Python 3.12 (выше минимального 3.8 задания), requests, pandas (агрегация и CSV), matplotlib (Agg), json из stdlib; argparse, logging, ipaddress, pathlib, dataclasses, hashlib, unittest или pytest (выбрать pytest), python-dotenv для локального запуска, Jinja2, NetworkX, Pillow, geoip2. Для визуализации P2/P3 — Cytoscape.js, ECharts, Globe.GL, локальные картографические данные. TShark — CLI-парсер PCAP, Suricata — офлайн анализатор при необходимости; Zeek — опциональный импорт готовых журналов. Не требовать установки Zeek для базового контейнера. Зависимости зафиксировать после проверки; не использовать `latest` для выпуска. MIT предлагается как лицензия собственного кода при соблюдении лицензий зависимостей и данных; решение подтвердить владельцем репозитория.

## 5. Сценарии использования и CLI

**FR-01.** При запуске без аргументов и при `--help` вывести справку argparse и завершиться кодом 0. Не запускать анализ, DEMO или сеть. Никогда не выполнять внешние запросы без явного `--live`.

**FR-02.** Поддержать команды и параметры argparse:

```bash
python main.py
python main.py --help
python main.py --demo
python main.py --demo --full
python main.py --live --logs workspace/input/eve.json --allowlist workspace/profiles/approved_iocs.txt --format csv
python main.py --live --pcap workspace/input/capture.pcapng --allowlist workspace/profiles/approved_iocs.txt --topology --timeline
python main.py --live --ioc example.com --deep
python main.py --live --ioc-file workspace/input/ioc.txt --allow-manual-file
python main.py --offline --logs workspace/input/eve.json
python main.py --setup
python main.py --demo --interactive
python main.py --demo --no-profile --high-risk 50 --critical-risk 75
python main.py --live --logs workspace/input/eve.json --allowlist workspace/profiles/approved_iocs.txt --notify
```

`--live` без источника разрешения IOC — ошибка конфигурации, код 2, сеть не открывать. Источник разрешения: непустой `--allowlist`, один или несколько `--ioc`, либо `--ioc-file` вместе с `--allow-manual-file`. `--ioc VALUE` явно разрешает lookup только этого канонического IOC (после валидации и политики типа). `--ioc-file` без `--allow-manual-file` не разрешает передачу, даже если файл прочитан для локального анализа. Пересечение с `--allowlist` сужает, а не расширяет набор.

Дополнительные аргументы: `--config`, `--output`, `--profile`, `--no-profile`, `--inventory`, `--zeek-dir`, `--window-minutes`, `--medium-risk`, `--high-risk`, `--critical-risk`, `--max-indicators`, `--providers`, `--deep`, `--topology`, `--timeline`, `--timelapse`, `--geo`, `--full`, `--notify`, `--allowlist`, `--allow-manual-file`, `--allow-full-urls`, `--allow-file-hashes`, `--log-level`, `--version`. `--format {json,csv,both}` (default both). `--full` включает все *реализованные* визуализации и не является критерием времени P0. Взаимоисключающие режимы `--demo/--live/--offline`; `--profile/--no-profile`. Несколько локальных источников допускаются совместно. Нельзя передавать секреты через CLI.

**FR-03.** DEMO: фиксированные синтетические входы и ответы всех шести API, никакой сети, Telegram только имитация. LIVE: реальный HTTP только к разрешённым сервисам и только по IOC, прошедшим политику SEC-02. OFFLINE: локальные данные без внешних запросов, допустим локальный кэш с явным обозначением его происхождения. Все режимы указываются в отчёте. Не подменять LIVE ошибку фикстурой.

**FR-04.** `--setup` создаёт профиль, `--interactive` показывает меню и опциональный опросник. Если stdin не TTY, не ожидать ввода; дать инструкцию или использовать существующий профиль. Обычный запуск не блокируется на вопросах. Поддержать `--help` без сети.

Коды выхода:

| Код | Когда |
|---|---|
| 0 | Сформированы обязательные для выбранного режима артефакты. Частичная полнота API/опциональных визуализаций **не** меняет код: она обязана быть в `manifest.status` (`complete` или `partial`) и в отчёте. |
| 2 | Ошибка аргументов или конфигурации (в том числе `--live` без разрешения IOC). Сеть и запись кейса не начинать, кроме короткого диагностического сообщения. |
| 3 | Нет пригодных входных данных или невозможно сформировать обязательный отчёт выбранного режима. По возможности записать диагностический манифест и пустые отчёты с причиной. |
| 1 | Непредвиденный внутренний сбой. |

Код 0 не маскирует сбой: `manifest.status=failed` с кодом 0 недопустим. `partial` + код 0 — штатный исход при деградации опциональных источников.

## 6. Конфигурация и профиль инфраструктуры

**FR-05.** Настройки в config.json, секреты только переменные окружения / локальный `.env` или Docker secrets. Приоритет: встроенные безопасные значения < config.json < допустимые переменные окружения < CLI. Конфигурация валидируется до обработки. Пример:

```json
{
  "schema_version": 1,
  "analysis": {"window_minutes": 60, "dns_window_seconds": 60, "dns_query_threshold": 30, "max_indicators": 20},
  "risk": {"model": "baseline_v1", "medium": 20, "high": 50, "critical": 75},
  "providers": {"virustotal": true, "urlscan": true, "opentip": true, "hybrid_analysis": true, "otx": true, "threatfox": true},
  "http": {"connect_timeout_seconds": 5, "read_timeout_seconds": 15, "max_retries": 1, "max_requests_per_run": 100},
  "enrichment": {"cache_ttl_hours": 24, "max_depth": 1, "max_related_per_ioc": 20},
  "privacy": {"outbound_policy": "allowlist", "allow_full_urls": false, "allow_file_hashes": false},
  "response": {"simulate_blocking": true, "telegram_enabled": false},
  "output": {"format": "both", "theme": "dark"}
}
```

`.env.example` содержит пустые VT_API_KEY, URLSCAN_API_KEY, OPENTIP_API_KEY, HYBRID_API_KEY, OTX_API_KEY, THREATFOX_AUTH_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID. GeoLite2 MMDB предоставляется пользователем локально; анализатору ключ MaxMind не нужен. Скачивание базы — отдельная операция пользователя (аккаунт MaxMind), не runtime и не содержимое образа/репозитория. CLI не печатает значения секретов даже при debug. Для P0 `risk.model` по умолчанию `baseline_v1`; `multi_v1` включается явной настройкой после реализации оцениваемых адаптеров K/U/H.

**FR-06.** Опросник выбирает: Windows 10/11, Windows Server, Linux; AD (при необходимости поколения 2008/2019), FreeIPA, Samba DC; DNS, Firewall, VPN, Proxy, Suricata, Zeek; Sysmon, auditd, journald, EDR, SIEM (Wazuh, Splunk, Elastic/OpenSearch, MaxPatrol SIEM), почтовый шлюз. Дополнительно — наличие телеметрии и период хранения по типам источников. Разрешён ответ «неизвестно». Не требовать реальные имена устройств и учётные данные.

Опционально пользователь задаёт внутренние CIDR, зону/роль узлов, локальную точку географической карты (город или приблизительные координаты), временную зону отображения. Профиль сохраняется только по согласию в `workspace/profiles/infrastructure.json`, не передаётся наружу. При отсутствии профиля рекомендации универсальные, карта помечает неизвестные роли/границы. Частные сети без профиля определяются эвристически, корпоративные публичные диапазоны требуют явной настройки.

## 7. Локальные источники, детекция и нормализация

**FR-07 (P0).** Suricata EVE JSON/NDJSON: читать построчно UTF-8, поддерживать alert, dns, http, tls, flow, fileinfo. Извлекать timestamp, flow_id, community_id (при наличии), src/dst IP и порт, протокол, сигнатуру/severity, DNS query, HTTP host/path, TLS SNI, хеши при наличии. Поддержать версионные различия DNS, отсутствующие поля. Неверные строки пропускаются с указанием номера строки; исходник не изменяется.

**FR-08 (P0).** Детекция: все alert являются кандидатами; severity 1 — наиболее серьёзный. По DNS считать запросы от одного внутреннего узла к одному каноническому домену в неперекрывающихся окнах (default 60 с), порог 30. Дедуплицировать повторное представление одной транзакции (ответы не считать запросами). При невозможности идентификации транзакции отмечать метод счёта и ограничения. Превышение порога — аномалия для проверки, а не доказанная атака; исключения для разрешённых доменов задаются локально. Подозрительные IP получают из alert и сетевых событий, связанных с кандидатами. Нормальные IP не отправляются массово на API.

**FR-09 (P1).** PCAP/PCAPNG: обрабатывать локально через TShark `-n -r`, без live capture, разрешения имён (`-n`), распаковки приложений или выгрузки payload. Использовать список аргументов `subprocess`, `shell=False`, timeout. Канонический минимальный набор полей (AT-19 проверяет их наличие или явное отсутствие):

```text
tshark -n -r <file> -T fields -E header=y -E separator=\t -E quote=d -E occurrence=f
  -e frame.number -e frame.time_epoch -e frame.len
  -e eth.src -e eth.dst -e vlan.id
  -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4
  -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst
  -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.stream
  -e udp.srcport -e udp.dstport
  -e dns.qry.name -e dns.flags.response
  -e http.host -e http.request.uri
  -e tls.handshake.extensions_server_name
```

Не добавлять `-V`, `-x`, follow-stream, export objects, raw data. DHCP и прочие идентификаторы — только если поле доступно в установленной версии TShark; отсутствие поля не ошибка. Не гарантировать извлечение URL из HTTPS или хешей из дампа. Опционально локально прогонять Suricata в режиме `-r` с установленным набором правил, фиксируя версию и хеш/дату правил; при отсутствии правил не заявлять полноту IDS-анализа. PCAP сам по себе даёт наблюдения и сетевые аномалии, не обязательно сигнатурные alert.

**FR-10 (P3).** Импорт готовых JSON-логов Zeek `conn`, `dns`, `http`, `ssl` (TLS), `files` при наличии. Не запускать Zeek как live-сенсор. Корреляция с Suricata по Community ID версии 1, seed 0 (спецификация Corelight/community-id): если поле уже есть во входе — использовать его, не пересчитывать иным seed. Иначе считать по направленному 5-tuple (src, dst, proto, sport, dport) и пересечению времени. Не считать пакет, flow и alert одним и тем же видом наблюдения.

**FR-11.** Ручной ввод IP/домена/URL/MD5/SHA1/SHA256 и файла IOC (один на строку). Валидация типа, удаления пробелов и дублей; IP через `ipaddress`, домен IDNA + lower + удаление конечной точки, хеш lower + точная длина/hex, URL HTTP(S) без userinfo, с сохранением значимых path/query для локального сопоставления. Не декодировать/пересобирать URL так, чтобы изменить семантику; внешняя передача отдельной политикой. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) канонизировать в IPv4 `a.b.c.d`: IOC `type=ip`, `value` — десятичная IPv4-запись; не создавать второй IOC для mapped-формы. Некорректный IOC не отправлять наружу.

Аналитическое окно определяется явно переданными датами или концом набора событий; по умолчанию последними 60 минутами относительно последней корректной временной метки входа, а не текущих часов. Топология и хронология могут охватывать весь дамп; риск относится к указанному окну, которое показывается в отчёте.

## 8. Модель данных и доказательства

**FR-12.** Единая схема с `schema_version`. Все даты — UTC ISO 8601 с offset; исходная временная метка сохраняется при необходимости. Отсутствующие поля — null, а не 0. Идентификаторы стабильны в пределах кейса; IOC key = type + canonical value. Случайные UUID case/run допускаются, но не используются как доказательство. Для дедупликации использовать fingerprint, учитывающий источник, сенсор/файл, исходный ID и тип события. Межисточниковое совпадение связывает записи, не уничтожает первичные доказательства.

| Сущность | Обязательные поля |
|---|---|
| IOC | id, type, value, origin (observed/manual/related), first_local_seen, last_local_seen, evidence_ids |
| Event | id, timestamp, source, sensor_id, type, src/dst IP/port, protocol, flow_id, community_id, evidence_ref |
| Evidence | id, source, input_sha256, line/frame number или provider record ID, observed_at/retrieved_at, link при наличии |
| ProviderResult | provider, ioc_id, status, verdict, directness, checked_at, data_as_of, evidence_ids, details, error_code, cache_state |
| Sighting | ioc_id, source, kind, timestamp или null, time_kind, reference, description |
| Relationship | from_id, to_id, relation_type, source, directness, observed_at, evidence_ids |
| Host | id, addresses, mac observations, zone, roles, role_source, confidence, first/last seen |
| Connection | src_host_id, dst_host_id, protocol, ports, first/last seen, packet/flow counts отдельно, evidence_ids |
| Finding | ioc_id, event_ids, host_ids, provider_results, sightings, relationships, risk, recommendations, actions |
| RiskAssessment | score, level, contributions, assessment_state, coverage, basis, model_version |
| ActionResult | type, planned_at, completed_at, status, error_code, simulated |
| CaseManifest | case_id, run_id, mode, status, input checksums, settings_digest (без секретов), time_range, tool_versions, counters, artifacts |

`status`: ok, not_found, unsupported, disabled, missing_key, policy_skipped, rate_limited, auth_error, timeout, network_error, invalid_response, provider_error. `verdict`: malicious, suspicious, benign, related, unknown. `directness`: direct, indirect, none. Статус транспорта не смешивается с вердиктом. HTTP 200 с пустым поиском = not_found/unknown, не benign. Премиум-ограничения фиксируются отдельно в capabilities/error_code. Успешный кэш — ok с `cache_state=hit`, устаревший — stale и возраст; stale данные исключаются из основного балла по умолчанию.

Минимальный образец JSON (синтетический):

```json
{
  "schema_version": 1,
  "mode": "demo",
  "ioc": {"id": "ip:203.0.113.10", "type": "ip", "value": "203.0.113.10", "origin": "observed"},
  "local": {"alert_count": 12, "severity": 1, "host_ids": ["host-1"]},
  "providers": [{"provider": "virustotal", "status": "ok", "verdict": "malicious", "directness": "direct", "malicious": 8, "suspicious": 0, "fixture": true}],
  "risk": {"score": 55, "level": "high", "assessment_state": "preliminary", "model_version": "baseline_v1", "contributions": {"suricata": 30, "virustotal": 25}, "coverage": {"attempted": 1, "successful": 1, "informative": 1}},
  "evidence_ids": ["eve:line:1", "demo:vt:1"]
}
```

Пример предполагает доступность только двух оцениваемых источников. Полный отчёт сохраняет состояния всех провайдеров, включая пропущенные.

## 9. Внешние Threat Intelligence API

**FR-13.** Реализовать шесть независимых адаптеров. Каждый имеет таблицу поддерживаемых IOC, собственные ограничения, тесты преобразования ответов и единый контракт. Использовать только запросы существующих сведений. HTTP POST допустим для поисковых методов, но не для отправки образцов/сканирования. Пагинация и дополнительные связи ограничиваются бюджетом.

| Провайдер | Базовый lookup | Контекст в deep | Ограничения |
|---|---|---|---|
| VirusTotal v3 (P0) | GET `/api/v3/ip_addresses/{ip}`, `/domains/{domain}`, `/urls/{id}`, `/files/{hash}`; заголовок `x-apikey` | доступные public relationships, timestamps, ссылки, `last_analysis_stats` | `{id}` URL — SHA-256 канонического URL **или** unpadded urlsafe base64 (RFC 4648 §3.2, без `=`). Часть relationships — premium → `unsupported` / `plan restricted`, без имитации. Public API: учебное/некоммерческое применение, 4 req/min и 500/day, пока действуют для ключа |
| urlscan.io | GET `/api/v1/search/?q=...`, затем GET `/api/v1/result/{uuid}/` по необходимости | page/task domain, IP, URL, redirect, вердикт и дата скана | архивные сканы; совпадение по ресурсу ≠ вердикт страницы; **не** вызывать POST `/scan/`; уважать `X-Rate-Limit-*` |
| Kaspersky OpenTIP | GET `https://opentip.kaspersky.com/api/v1/search/{hash,ip,domain,url}?request=`; `x-api-key` | `Zone`, категории, WHOIS/ASN при наличии | не вызывать submit/scan/file. URL >2000 символов → не запрашивать (API 414). Зоны зависят от типа (см. FR-17). Токен с Kaspersky Account; квоты непубличны, 403 = quota/`auth_error` по телу |
| Hybrid Analysis | GET `/api/v2/search/hash?hash=` для MD5/SHA1/SHA256/SHA512; POST `/api/v2/search/terms` для host/domain/url при разрешённом типе; заголовок `api-key` | verdict (1–5), threat score, семейство, сетевые связи из существующих отчётов | POST `/search/hash` не использовать (deprecated, заменён GET). Не submit file/url, не скачивать сэмплы. Зафиксировать обязательность `User-Agent` по фактическому ответу ключа. Free key часто `restricted` |
| AlienVault OTX | GET `/api/v1/indicators/{type}/{value}/general`; `X-OTX-API-KEY` | доступные sections, Pulses, авторы, ссылки, кампании | публикация в Pulse ≠ компрометация; неподдерживаемый type → `unsupported` без запроса |
| ThreatFox | POST `https://threatfox-api.abuse.ch/api/v1/` с заголовком `Auth-Key`; `{"query":"search_ioc","search_term":"...","exact_match":true}` либо `search_hash` | тип угрозы, malware, confidence, first/last_seen, reference | **всегда** `exact_match: true` для IOC lookup. IP может быть `ip:port` — сравнивать IP отдельно, не считать wildcard-совпадение прямым. Не вызывать `submit_ioc`. Учитывать ограниченную историю (в т.ч. истечение старых IOC по политике abuse.ch) |

Документация и ссылки — раздел 22. До завершения каждого адаптера записать в `docs/api-capabilities.md`: типы IOC, HTTP методы и параметры, поле вердикта, прямота связи, ошибки/квоты, применимость тарифа, дата проверки. Не заявлять, что каждый сервис полноценно проверяет все типы IOC. Для unsupported возвращать явный статус, без запроса. В частности, urlscan — не универсальный анализатор файлов, а Hybrid Analysis — прежде всего отчёты о поведении образцов.

**FR-14.** Сетевой клиент на requests.Session: HTTPS с проверкой TLS, таймаут соединения/чтения, контролируемые хосты, ограниченный размер ответа, проверка JSON-схемы на используемые поля. Не переходить по произвольным URL из ответа. API-ключи только в предназначенных заголовках или штатном механизме провайдера. Telegram token в URL запроса не журналируется. Не использовать verify=False.

**FR-15.** Квоты отдельно по сервису: лимит на минуту/сутки и запуск, учёт пагинации, кэш по provider + kind + canonical IOC + query scope. Начальные лимиты консервативны, настраиваемы по тарифу. Для VT public по умолчанию 4/min и 500/day: не отправлять пачку запросов быстрее лимита; `--deep` и общий бюджет 100 HTTP **не** отменяют per-provider pacing (100 запросов VT public ≈ 25+ мин). При 429 учитывать Retry-After и заголовки провайдера (для urlscan — `X-Rate-Limit-*`); если ожидание до сброса окна превышает настраиваемый порог (default 30 с) — прекратить запросы к этому провайдеру до следующего запуска, статус `rate_limited`. Один ограниченный retry при timeout/5xx, без повторов 401/403. Не тратить бюджет на неподдерживаемые объекты и на IOC, отклонённые политикой. Кэш не содержит ключи, не публикуется, хранится локально с TTL. DEMO и LIVE кэши раздельны. Предел deep: глубина 1, 20 связанных объектов на IOC, общий бюджет 100 HTTP запросов по умолчанию; все усечения отмечать. Внешние связанные IOC не отправлять автоматически повторно без той же политики разрешения.

## 10. Корреляция, оценка риска и полнота данных

**FR-16 (P0).** Группировка по каноническим IOC и временному окну. Для alert извлекать внешнюю сторону относительно профиля; сохранять направление и внутренний узел, а не всегда считать src_ip атакующим. При неизвестных границах не назначать стороны без доказательств. Для DNS — точное совпадение домена после нормализации; поддомены не приравнивать к родительскому домену без отдельно обозначенной связи. Для URL — полное совпадение или явно обозначенное совпадение host. Для хешей — совпадение алгоритма и значения. Не переносить вредоносный вердикт по одному файлу на все его IP/домены.

**FR-17 (P0).** Risk Score — учебная модель приоритета расследования, не CVSS и не вероятность компрометации. Использовать версионированную аддитивную формулу:

`R = L + V + K + U + H`, 0..100.

| Компонент | Формула | Максимум |
|---|---|---:|
| L, локальная телеметрия | min(2N,20) + S | 30 |
| V, VirusTotal | min(5M + 2P,25) по прямому результату | 25 |
| K, OpenTIP | Red=20; Orange=10; Yellow=5; остальные=0 | 20 |
| U, urlscan | direct malicious=10; suspicious=5; indirect malicious-context=3; иначе 0 | 10 |
| H, Hybrid Analysis | direct malicious=15; suspicious=7; indirect malicious-context=5; иначе 0 | 15 |

N — число уникальных локальных подозрительных наблюдений (alert и дедуплицированные правила аномалий; не все пакеты и не все штатные соединения), S = 10/5/2 для наиболее серьёзного alert severity 1/2/3, 0 при отсутствии. M/P — число malicious/suspicious в валидном VT `last_analysis_stats`, неотрицательные целые.

Для K брать поле `Zone` ответа OpenTIP **того же типа объекта**. Зафиксированная семантика (публичная справка портала, проверка 12.12.2026):

| Zone | IP / domain / URL | Hash |
|---|---|---|
| Red | Dangerous → 20 | Malware → 20 |
| Orange | Not trusted → 10 | не используется; если придёт — unknown, вклад 0 |
| Yellow | Adware and other → 5 | Adware and other → 5 |
| Green / Grey / иное | 0; Grey/нет данных = unknown, не benign | 0; Grey = unknown, не benign |

Незнакомое значение = unknown, вклад 0. U считается только если lookup URL/страницы был разрешён политикой (`allow_full_urls` или эквивалент) и получен прямой/косвенный отчёт urlscan; иначе U=0 и источник **не applicable** для scoring. H — только при разрешённом lookup хеша (`allow_file_hashes`) и существующем отчёте Hybrid Analysis; поиск IP/host через `/search/terms` даёт контекст, но не балл H, пока нет прямого отчёта по образцу. U/H используют максимум по доказанным релевантным отчётам, а не сумму по каждому отчёту. Косвенное совпадение учитывается только при подтверждённой связи с вредоносным контекстом, простое упоминание даёт 0. OTX и ThreatFox добавляют историю, confidence и контекст, но не увеличивают score v1 (избегаем повторного учёта пересекающихся источников). Их сведения могут изменить план расследования и показать предупреждение об угрозе независимо от численного уровня.

Уровни default: 0–19 low, 20–49 medium, 50–74 high, 75–100 critical. Настраиваемые целочисленные границы: `1 <= medium < high < critical <= 100`. Балл не перенормируется при недоступности API. Unknown/ошибка дают 0 вклада, но отображаются как отсутствующие данные, не как benign. `assessment_state=preliminary`, если нет всех **applicable** оцениваемых источников, не получено достаточно содержательных сведений или имеются stale данные; `insufficient` при отсутствии содержательных наблюдений/вердиктов. `complete` означает полноту в рамках applicable источников, не доказанную истинность. Источник, запрещённый privacy (URL/hash), отключённый или `unsupported` для данного типа, не входит в знаменатель `complete`. При insufficient присвоить числовой score 0/low для совместимости отчёта, явно пометить «не оценено достоверно» в CLI, JSON/CSV, PNG и уведомлении; не делать вывод о безопасности.

**FR-18.** Coverage показывается числами: configured, applicable (поддерживаемый тип **и** разрешённый политикой), attempted, successful (ok/not_found), informative (валидный содержательный вердикт/контекст), freshness; отдельно для scoring sources. Отчёт содержит список статусов, например `2/4 applicable scoring sources informative`, а не только проценты. Отключённый, запрещённый политикой или недоступный источник снижает полноту в соответствующей группе, но не балл других источников. Для ручного IOC без локального наблюдения L=0 с пометкой no_local_evidence; не выдумывать локальные узлы.

Контрольные примеры (все данные условные). Строка R=100 предполагает DEMO или явно разрешённые URL и hash; при default privacy (`allow_full_urls=false`, `allow_file_hashes=false`) U и H не applicable, максимум `multi_v1` = L+V+K = 75. LIVE с дефолтной политикой не сравнивать с этой строкой.

| N, severity | VT M/P | K | U | H | R | Level |
|---|---|---|---|---|---:|---|
| 1,3 | 0/0 | unknown | unknown | unknown | 4 | low |
| 5,2 | 1/0 | Yellow | unknown | unknown | 25 | medium |
| 8,1 | 2/0 | Red | unknown | unknown | 56 | high |
| 12,1 | 8/0 | Red | direct malicious | direct malicious | 100 | critical |
| 12,1 | 8/0 | unavailable | unavailable | unavailable | 55 | high, preliminary |
| 12,1 | 8/0 | policy_skipped | policy_skipped | policy_skipped | 55 | high, preliminary |

P0 использует L и V в модели `baseline_v1` (максимум 100) либо, если явно выбран `multi_v1` без K/U/H, максимум L+V=55 (high при порогах по умолчанию). Чтобы P0 автономно продемонстрировал все четыре уровня до реализации остальных API: `baseline_v1`: R = min(4N,40) + S0 + min(8M+4P,40), S0 = 20/10/5 для severity 1/2/3. Max 100. Уровни те же. P0 отчёт указывает `model_version=baseline_v1`, полная формула выше — `multi_v1`. Не переключать модель автоматически из-за временного отказа API или из-за privacy skip; выбор определяется версией/явной настройкой `risk.model`. README описывает обе модели и запрещает сравнение их баллов как единой шкалы. В полной версии baseline допустим как воспроизводимый режим задания.

## 11. IOC Sightings, отношения и контекст

**FR-19.** Для каждого IOC сохранять: первое/последнее внутреннее наблюдение; внешние даты наблюдения (если явно сообщены); дату публикации исследования; дату выполнения анализа/скана; дату получения сведений. Отдельные `time_kind`: observed, first_seen, last_seen, published, analyzed, retrieved, unknown. Не заменять неизвестную дату текущей. Не объединять дату публикации и дату атаки.

**FR-20.** В `--deep` получать доступные связи: historical DNS, resolutions, домены, IP, URL, hash, связанные образцы, идентификаторы отчётов, ASN, организация, кампании, malware family, MITRE ATT&CK при наличии прямой ссылки в источнике. Сохранять provenance для каждой связи: кто сообщил, когда, тип связи (resolved_to, contacted, hosted, mentioned_in, associated_with), direct/indirect, URL первоисточника. Публичные исследования и комментарии отображать с названием/краткой фактологической выдержкой без выдуманных цитат. Не атрибутировать кампанию без подтверждения источником.

**FR-21.** Разделять observed_ioc (встречен в локальных данных), manual_ioc (задан пользователем), related_ioc (внешняя связь), confirmed_compromise (подтверждение аналитиком/импортированным доказательством). Последнее — статус расследования узла/инцидента, не автоматический вердикт IOC. Не показывать связанные внешние IOC как обнаруженные внутри сети. Дедупликация по типу, значению, идентификатору отчёта и типу связи; сохранять разные источники. Прямые и косвенные связи различаются визуально.

**FR-22.** Экспорт `sightings.json`, `relationships.json`, `references.md`, карточек IOC и `ioc_graph.html/png`. Ссылки на внешние отчёты — проверенные URL официальных провайдеров или безопасные HTTP(S) references, не гиперссылки на сам подозрительный IOC. Не выполнять автоматический поиск в открытом вебе без отдельного согласованного адаптера. Контекст ограничен доступными результатами шести API.

## 12. Реагирование и Threat Hunting

**FR-23 (P0).** Выбор действия:

| Уровень | Действие |
|---|---|
| low | logging + запись в отчёт; при insufficient — предупреждение о нехватке данных |
| medium | logging + предупреждение в консоли |
| high | предупреждение + уведомление, если разрешено |
| critical | имитация блокировки IP/домена/URL или карантина хеша + уведомление, если разрешено |

Не изменять сетевое состояние. Все действия имеют `planned/executed/simulated/skipped/failed` с временем, причиной, статусом отправки; «имитация» не называется реально выполненной блокировкой. Для manual/related IOC реакция — рекомендация и уведомление о репутации, не заявление об инциденте. При `insufficient`/`preliminary` предупреждение обязательно в CLI, `risk_levels.png` (подпись/аннотация), JSON/CSV (`assessment_state`) и в Telegram при отправке; уровень low при insufficient не интерпретировать как «безопасно».

**FR-24.** Telegram через Bot API sendMessage, только по явному `--notify` и настройке; DEMO/OFFLINE не отправляют. Сообщение включает case ID, обезличенный IOC или локальный идентификатор, уровень, основание, статус предварительности. Не отправлять внутренние IP, имена хостов, сырые URL/логи и чувствительные хеши без отдельного разрешения. При отсутствии токена, ошибке отправки или 429 продолжить отчёт; зафиксировать фактический статус. Повторные одинаковые уведомления одного кейса дедуплицировать. Реальный LIVE-тест бота на безопасном сообщении в собственный чат.

**FR-25.** HuntingEngine — детерминированные шаблоны, не LLM. Для каждого IOC в зависимости от типа, локальных наблюдений, уровня и профиля выбрать источники/поля/команды. Рекомендация содержит ID, IOC, целевую систему, цель, период поиска, необходимые права/аудит, пример запроса, ожидаемые поля, интерпретацию, ограничения и ссылки на документацию. Не запускать команды. В HTML отображать только экранированный текст; все литералы проверять и экранировать для соответствующего языка запросов. Копирование только по действию пользователя.

| Среда | Пример содержания шаблона |
|---|---|
| Windows/Sysmon | Event 3 (сетевые соединения), 22 (DNS), 1 (процессы/хеши), при включённом аудите |
| AD | 4624/4625, 4768/4769; проверка точных XML-полей IpAddress, TargetUserName, ServiceName по событию/версии |
| Linux | journald/auditd, системные логи, ss для текущих соединений, ограниченная проверка хешей файлов |
| FreeIPA/Samba DC | KDC, LDAP, SSSD, журналы Samba auth_audit/auth_json_audit при наличии; версия и настройка важны |
| Firewall/VPN/Proxy/DNS | адреса, NAT mappings, пользователь/сеанс, URL, DNS request/response, время |
| EDR и SIEM | KQL для Defender XDR, SPL, ECS Lucene/KQL при наличии соответствующих полей; нейтральный алгоритм для других продуктов |
| Почтовый шлюз | ссылки, домены, хеши вложений, получатели и время доставки |
| Suricata/Zeek | точное сравнение полей src/dst IP, DNS, TLS, URL, flow/community_id |

**FR-26.** Рекомендуемая ретроспектива: low 1 день, medium 7, high 30, critical 90; настраиваемо. Отсчитывать от релевантного внутреннего события/интервала расследования, учитывать внешние даты и фактическое покрытие журналов. Для исторического PCAP показывать абсолютные даты в запросах, не использовать «сегодня минус 7 дней» как единственный способ. Если данных меньше, сообщать ограничение. Связанные IOC экспортировать отдельно для проверки, не добавлять автоматически в блок-листы.

## 13. Пассивное построение топологии

**FR-27 (P1/P2).** Построить граф наблюдавшихся сетевых взаимодействий на основании PCAP, EVE и опционально Zeek. NetworkX — расчёт графа; Cytoscape.js — визуализация. Приоритет — читаемость схемы в стиле Scanopy: зоны/подсети, карточки устройств, понятные пиктограммы, аккуратная маршрутизация линий, минимальное количество пересечений, экспорт. Не подключать Scanopy и не выполнять его активное обнаружение.

- L3: узлы по IP в пределах зоны/сенсора/интервала; направленные логические взаимодействия с портом, протоколом, first/last_seen, отдельными счётчиками пакетов, flows и alert. TCP initiation определяется по доступному handshake, иначе направление только наблюдавшегося пакета/потока.
- L2: MAC, ARP, VLAN при наличии доказательств; один MAC за маршрутизатором не означает, что удалённые IP принадлежат одному устройству. Не сливать узлы только по MAC или hostname, учитывая DHCP/NAT и смену адресов.
- Подсети: из профиля/инвентаризации или явной эвристики (например группировка IPv4 /24 с подписью «предполагаемая группа»). Не выводить CIDR, VLAN, шлюзы или физические кабели из отсутствующих данных. IPv6 поддерживать без потери адресов.
- Роли/ОС/сервисы: только из достоверной инвентаризации/телеметрии; порт означает наблюдавшийся порт, не доказанную ОС или доступный сервис. В режиме без инвентаризации показывать generic host.
- Импорт инвентаризации JSON/CSV: host_id, IP, MAC при наличии, hostname, role, OS, network/CIDR, VLAN, zone, evidence/source. Поля опциональны. Физические связи из инвентаризации помечаются `inventory`; никогда не считать их наблюдавшимися сетевыми событиями.

**FR-28.** Представления:

| Представление | Содержание |
|---|---|
| Network Topology | все наблюдавшиеся узлы, подсети и соединения |
| Threat Map | IOC, напрямую взаимодействовавшие узлы, область дальнейшего расследования |
| Service Map | наблюдавшиеся сервисы/порты/протоколы, группы по сегментам |
| IOC Graph | внешние и внутренние связи индикатора с указанием типа и источника |

Функции: zoom/pan, поиск по IP/hostname/IOC, переключение зон, фильтры протоколов/времени/риска/типов связей, сброс, выбор узла и ребра, карточка со связанными событиями и evidence IDs, переход в IOC Explorer и Timeline. Связь между представлениями реализуется по стабильным ID. Положение узлов фиксируется при изменении временного окна, чтобы воспроизведение не приводило к случайным скачкам схемы. Цвет не единственный индикатор: подписи и тип линии различают состояния.

**FR-29.** Статусы узлов:

| Статус | Основание | Оформление |
|---|---|---|
| IOC observed | прямое локальное совпадение с исследуемым IOC | красная рамка, подпись «IOC» |
| Potentially affected | конкретное подозрительное последующее взаимодействие | оранжевая рамка, причина |
| Related host | наблюдавшаяся связь с узлом расследования, без достаточных признаков угрозы | жёлтая/нейтральная рамка |
| Confirmed compromise | явно импортированное доказательство или решение аналитика | фиолетовая рамка, ссылка на подтверждение |
| No matches | нет совпадений в имеющихся данных | нейтральная/зелёная рамка, пояснение |
| Unknown | недостаточно телеметрии | серая рамка |

Риск IOC не равен статусу хоста. Связь по обычному SMB/SSH после IOC — повод проверить, а не доказательство lateral movement. Не маркировать все соседние устройства как заражённые. Область расследования по умолчанию ограничена одним последующим hop в настраиваемом временном интервале; связанные контакты сохраняют самостоятельный статус и evidence.

**FR-30.** Экспорт topology.json, hosts.csv, connections.csv, network.html, network.svg, threat_map.png; P3 — network.drawio с отдельными редактируемыми узлами, группами, рёбрами, легендой и цветами. Статический экспорт использует ту же модель и выбранные фильтры; draw.io не является картинкой, вставленной одним объектом. Для больших графов агрегировать по подсетям и показывать число скрытых узлов, сохраняя доступ к полной таблице.

## 14. Географическая карта IOC

**FR-31 (P2).** Global IOC Map в стиле Radware/Kaspersky: собственная локальная 2D-карта мира; P3 — переключаемый 3D-глобус WebGL. GeoIP через локальные GeoLite2 Country/City/ASN либо разрешённые поля уже полученных TI-ответов. Не отправлять дополнительный запрос за геолокацией к неизвестным сервисам. Базы MaxMind предоставляются отдельно, не включаются в публичный репозиторий или образ без проверки лицензии. Записать версию/дату геобазы, provider, accuracy_radius (если есть), country, city, ASN, organization, coordinates, уровень детализации. При отсутствии данных — unknown, без координат; при известной стране без города допускается отдельный агрегированный маркер страны с пометкой «условный центр страны», а не точка IP.

**FR-32.** Режимы карты: observed traffic, malicious/suspicious/related IOC, country statistics, threat replay. Точки — только имеющие координаты IOC/заданные зоны, размер по числу наблюдений, цвет по риску, отдельная форма/обозначение для внешних связей; карта не заявляет глобальную статистику атак. Список IOC без геолокации доступен отдельно. Зарезервированные адреса из DEMO могут иметь синтетическую геолокацию только с постоянной маркировкой DEMO. В LIVE/OFFLINE запрещено назначать случайные координаты.

**FR-33.** Линии/дуги отображают фактически наблюдавшиеся направленные сетевые взаимодействия. Для частных адресов географическая точка берётся только из явно заданной пользователем локальной зоны. Если она неизвестна, показывать внешние маркеры без дуг к вымышленному городу. Связанные IOC без локального наблюдения — отдельные маркеры, не анимированные атаки на организацию. Не интерпретировать GeoIP как национальность, местонахождение или личность нарушителя. Дуга — визуализация пары endpoints, не реальный маршрут пакетов. Никаких live-стримов фиктивных атак. На карте видны время, точность координат и источник.

Фильтры: временной диапазон, страна, ASN, тип IOC, риск, источник, observed/related. При выборе точки открыть карточку IOC, список внутренних узлов и доступные события. Статистика по странам указывает единицу подсчёта (уникальные IOC или наблюдения), не смешивает их. Экспорт global_map.html, global_map.png; P3 globe.html и global_timelapse.gif. Для HTML без WebGL, при `file://` или отказе модуля 3D обеспечить fallback 2D и таблицу. 3D не входит в приёмку P0/P2 и не блокирует AT-22.

## 15. Хронология и TimeLapse

**FR-34 (P2).** Сформировать сортированный timeline локальных наблюдений, отдельно от внешних упоминаний. UTC как основа, отображение UTC/выбранной TZ. При одинаковом timestamp — стабильный порядок по source/event ID без вывода причинной связи. Отмечать неточные/отсутствующие часы и интервалы, NAT, ограничение сенсора и неполноту данных. Показать окно захвата и окно risk assessment.

**FR-35.** Временные события: первое/повторное наблюдение IOC; alert и аномалия; новое соединение с внутренним узлом; добавление узла в область расследования; импортированное подтверждение (если есть). Дата последующего TI enrichment отображается как время анализа, не как момент атаки. Сценарий replay использует исходное время событий, а риск — снимок оценки на момент анализа, если исторической оценки нет; не приписывать современную репутацию прошлому моменту как известный тогда факт.

**FR-36.** Интерактивный проигрыватель: play/pause, начало/конец, шаг назад/вперёд, ползунок, выбор скорости 0.5x/1x/2x/5x, выбор абсолютной даты, режим накопления или текущего окна. Единый selected time синхронизирует Network Map, Global IOC Map, список событий, карточки и графики. Фильтры применяются к данным, а не скрывают доказательства без отметки. Пропуск больших временных интервалов допустим в режиме ускоренного replay с подписью; реальные интервалы сохраняются в timestamps. У каждого события есть переход к источнику/кадру/строке.

**FR-37 (P3).** Экспорт GIF локальной схемы и глобальной карты, без веб-запросов в процессе генерации. Matplotlib/Pillow, стабильные координаты, максимум 120 кадров и настраиваемый шаг/длительность (с агрегацией длинного дампа); в каждом кадре timestamp, легенда, DEMO при необходимости. Не применять анимацию «заражения» без доказательства. Название по умолчанию `incident_replay.gif` или `timelapse.gif`, подпись «реконструкция наблюдений, не доказанное распространение ВПО». Экспорт timeline.html, events.csv/json, activity_heatmap.png и activity_timeline.png. Для пустых событий — объясняющий экран, без искусственной анимации.

## 16. Отчётность и UX

**FR-38 (P0).** CSV/JSON и два обязательных PNG формируются независимо от HTML, наличия PCAP, GeoIP и дополнительных провайдеров. Использовать pandas для табличной агрегации/CSV и matplotlib (Agg) для графиков. CSV — UTF-8 (допустим BOM для Excel), безопасное экранирование формул (см. SEC-07). JSON — Unicode, indent, schema_version, null вместо NaN/Infinity. Единый источник данных: все форматы выводятся из одной модели, без повторного расчёта риска. Пустой результат — заголовки/метаданные, график «нет данных», диагностический статус.

CSV минимально: case_id, mode, ioc_type, ioc_value, origin, first_local_seen, last_local_seen, alert_count, anomaly_count, severity, vt_malicious, vt_suspicious, provider status/verdict для каждого адаптера, risk_score, risk_level, assessment_state, model_version, coverage, internal_host_count, action, notification_status, evidence_ids. JSON хранит вложенные структуры, связи и контекст. Разделять число alert и уникальных подозрительных наблюдений. Поля скрываются/обезличиваются только в режиме публикации, с маркировкой.

**FR-39.** Визуализации: top_indicators.png — топ-5 по числу подозрительных наблюдений (при равенстве стабильная сортировка); risk_levels.png — все четыре уровня с нулевыми столбцами при отсутствии данных и числом preliminary/insufficient; sources.png — статусы провайдеров; correlation.png — матрица direct/indirect/unknown/error, легенда; activity_heatmap.png — узлы × время, единицы и интервалы; IOC graph. Цветовая семантика согласована с HTML, высокая контрастность, читаемые подписи, никаких обрезанных легенд. На графиках видны режим, окно анализа и единица подсчёта. DPI ориентир 150–200, формат PNG.

**FR-40 (P2).** Единый автономный `report.html`: локальная статика (JS/CSS/иконки/карты), отсутствие CDN, аналитических трекеров, фоновых запросов, сторонних шрифтов. Для file:// не полагаться на fetch соседних JSON: безопасно внедрить минимальные данные в HTML либо локальный JS-модуль с данными, поддерживаемый при открытии файла. Дополнительные форматы остаются рядом. Для больших кейсов — локальные HTML-разделы с ограничением видимой выборки, без зависимости от постоянного сервера. Предусмотреть тёмную и светлую темы, адаптивность для desktop и mobile, клавиатурную навигацию, читаемые метки, фильтры и подсказки. Внешние ссылки открываются только по нажатию пользователя с предупреждением при необходимости. Не копировать фирменный интерфейс референсов.

Главные разделы: Overview, IOC Explorer, Threat Intelligence (sightings/references), Relationships, Network Topology, Threat Map, Global IOC Map, Timeline & Replay, Threat Hunting, Response, Data Sources & Coverage, Evidence & Limitations, Export. Overview показывает количество узлов/IOC/alert, распределение уровней риска, полноту API, интервал и режим, краткие приоритеты расследования. В карточке IOC: значение (без активной ссылки), тип, origin, локальные узлы, вердикты и статусы, объяснение балла, внешние сведения, источники, связанные IOC, история и рекомендации. Перекрёстная навигация по ID, сортировка и поиск. Пустые и ошибочные состояния оформлены явно. Рендеринг HTML не выполняет сетевой запрос по введённому IOC.

**FR-41.** Комплект отчёта:

```text
workspace/reports/<case_id>/<run_id>/
├── manifest.json
├── report.json / report.csv
├── report.html / analyst_report.md
├── hunting_recommendations.md
├── monitoring.log
├── charts/{top_indicators,risk_levels,sources,correlation}.png
├── intelligence/{ioc_details,sightings,relationships}.json
├── intelligence/references.md
├── intelligence/ioc_graph.html / ioc_graph.png
├── network/{hosts,connections}.csv
├── network/topology.json
├── network/network.html / network.svg / network.drawio
├── network/threat_map.png
├── geo/global_map.html / global_map.png / globe.html
├── timeline/events.csv / events.json / timeline.html
├── timeline/timelapse.gif / global_timelapse.gif
├── timeline/activity_heatmap.png / activity_timeline.png
├── ioc/{ip,domains,urls,hashes}.txt / indicators.json
└── assets/                    # локальные JS/CSS/карты/иконки
```

При P0 обязательны manifest, выбранный CSV/JSON, оба PNG, log; P1–P3 добавляют соответствующие артефакты. `--format both` default. В manifest перечислить каждый сформированный/пропущенный/неудачный артефакт, причину, размер, SHA256 для сформированных. Запись manifest последней, собственный хеш не включать в него. Экспорт IOC: раздельно наблюдавшиеся и связанные или обязательная маркировка origin в JSON и отдельные текстовые наборы; без автоматического импорта в блок-листы. Опционально обезличенный `--publish-demo`/отдельная процедура подготовки демонстрационного комплекта; никогда не публиковать реальные кейсы автоматически.

## 17. Безопасность и конфиденциальность

**SEC-01.** Все входные данные недоверенные: ограничить размер и число строк/пакетов, длины полей, вложенность JSON, время работы subprocess; валидация IP, домена, хеша, URL, timestamp; не использовать eval, shell=True, pickle для входов. Разбор дампа и сторонних ответов выполнять непривилегированно, с обновляемыми зависимостями. Не извлекать исполняемые файлы и payload.

**SEC-02.** Политика внешней передачи — deny by default. `--live` включает возможность сети, но **не** список IOC: разрешены только значения из источника разрешения FR-02 (`--allowlist`, `--ioc`, либо `--ioc-file` + `--allow-manual-file`). Проверка выполняется до любого внешнего вызова, в том числе deep, независимо от того, откуда пришёл IOC. Интерактивное подтверждение одного IOC допустимо только на TTY и только для уже валидированного значения; в non-TTY и CI подтверждения нет. Исключить loopback, link-local, multicast, unspecified, reserved, RFC1918, CGNAT, IPv6 ULA, внутренние CIDR/доменные суффиксы и иные non-global адреса — даже если они попали в allowlist (отклонение с `policy_skipped` и причиной). Для доменов исключить single-label, локальные/служебные зоны, внутренние имена; не выполнять DNS для классификации. Публичный корпоративный IP также конфиденциален, если не разрешён. Для IP:port проверять IP и канонизировать порт. Секреты в URL (userinfo, query, fragment, токены/идентификаторы в пути) не передавать; по умолчанию внешний lookup только разрешённого host/domain, явно отмечать более грубое сопоставление. Полный URL — только при `privacy.allow_full_urls` или `--allow-full-urls`. Хеш файла — только при `privacy.allow_file_hashes` или `--allow-file-hashes`. Нельзя передавать реальные PCAP, логи, имена пользователей, MAC, private hostnames, профили или полные внутренние события в TI API. Локальные данные не покидают среду без отдельного согласия.

**SEC-03.** Egress только к заданным HTTPS API-хостам и Telegram при разрешении. Не использовать URL IOC как адрес запроса. Не следовать redirect к произвольным хостам; не загружать внешние картинки, скрипты, отчёты с произвольных ссылок. Проверять TLS, ограничивать размеры и таймауты. В DEMO/OFFLINE не обращаться к сети даже при ошибке, не выполнять DNS resolve; тестировать с `network_mode: none`. Прокси и CA — только доверенная локальная настройка, не секреты в логах.

**SEC-04.** `.env`, приватные профили, реальные входы, отчёты, кэш, GeoIP базы и секреты исключены из Git и build context. Не копировать секреты Dockerfile, не передавать как build ARG. `.env.example` содержит только имена. Логи фильтруют секреты, URL с токенами, чувствительные поля и тела запросов/ответов. Хранение case workspace с ограниченными правами; retention настраивается, удаление только явно по команде пользователя. SHA256 входа используется для контроля целостности, не как доказательство подлинности источника.

**SEC-05.** Read-only входы и конфигурация в Docker, non-root, cap_drop ALL, no-new-privileges, read_only root filesystem, tmpfs для временных данных, отсутствие docker.sock, host network, privileged и публикации портов. Запись только в output/cache/profile; подготовить владельца и права каталогов под UID контейнера. Не давать доступ ко всему домашнему каталогу. Образ фиксирует версии зависимостей и базовый digest для релиза; pip install без лишних пакетов; сканирование зависимостей в CI (pip-audit или аналог). Реагирование не требует elevated capabilities.

**SEC-06.** HTML/XSS: autoescape Jinja2, безопасная сериализация JSON для script/data (экранировать `<`, закрывающий script, и другие опасные последовательности); DOM textContent вместо innerHTML для недоверенных данных; ссылки только разрешённых схем, без javascript/data; raw HTML из API не вставлять. CSP без внешних сетевых источников, по возможности с локальными script/hash; внешние ссылки `rel=noopener noreferrer`, исследуемые URL defang (например hxxps и [.] в display). Пользователь может скопировать исходный IOC только осознанно. Защищать отчёт от неконтролируемого использования файловых путей/ID.

**SEC-07.** CSV formula injection: для недоверенных текстовых значений, начинающихся с `=`, `+`, `-`, `@`, табуляции/перевода строки (включая ведущие пробелы), безопасное экранирование для табличного просмотра; числовые колонки сохраняют тип. Markdown и draw.io XML — соответствующее контекстное экранирование. Команды hunting — текстовые примеры с проверенными/экранированными литералами; не выполнять их. Не вставлять сырые shell-фрагменты или KQL из ответа API.

**SEC-08.** Перед выпуском проверить условия API и лицензии: VT public API не использовать в коммерческих продуктах/сервисах без соответствующей лицензии; доступность других API определяется тарифом и правилами поставщика. Публичный GitHub содержит синтетические фикстуры или разрешённые обезличенные результаты; не перепубликовывать сырые платные отчёты/данные, для которых нет права распространения. THIRD_PARTY_NOTICES фиксирует версии, лицензии и происхождение карт/иконок/JS. Scanopy/Radware/Kaspersky — только визуальные референсы.

## 18. Надёжность, журналирование, производительность

**NFR-01.** Graceful degradation: отсутствующий ключ → missing_key; 401/403 → auth_error (не retry); 429 → rate_limited с уважением лимита; timeout/DNS/TLS/5xx → ограниченная обработка; 404 для lookup (если семантика API подтверждена) → not_found; неверный JSON/схема → invalid_response; повреждённая строка EVE → пропуск, счётчик. Некорректный PCAP/отсутствующий TShark → диагностировать, продолжить EVE/IOC. Отказ GeoIP/HTML/GIF → обязательные отчёты остаются. Отсутствие всех входов → диагностический результат, ненулевой штатный код. Не скрывать ошибки за пустым «успешным» отчётом.

**NFR-02.** logging: INFO/WARNING/ERROR, timestamp UTC, case/run ID, module/provider, event code, безопасное сообщение. Консоль и `monitoring.log`; debug без секретов и сырых payload. Журналирует начало/конец этапов, число входов/ошибок/пропусков, cache hit, число API calls/статусы, усечения, решения реакции, пути результатов. Разделять «API не настроен» и «угроз нет». Manifest содержит итоговый статус complete/partial/failed с причинами.

**NFR-03.** Потоковый парсинг EVE и PCAP; не загружать весь PCAP в память. Pandas применяется к нормализованным/агрегированным данным, не всему бинарному дампу. Предлагаемые значения по умолчанию: максимум 100 MiB входного файла, 200 000 событий/пакетов на источник, 20 IOC на enrichment, 100 HTTP запросов, 500 узлов в интерактивном графе до агрегации, 120 кадров GIF; настраиваемые лимиты и явная маркировка усечения. Полные доступные таблицы сохраняются в пределах обработанных данных. HTTP последовательно на P0; concurrency только по необходимости, ограниченная по сервису. Не вводить asyncio, очередь задач или СУБД без измеренной потребности.

**NFR-04.** Целевые показатели приёмки (не результаты измерений), стенд Linux x86_64, 4 vCPU/8 GiB RAM, без сборки образа:

| Сценарий | Время | Память |
|---|---|---|
| DEMO P0 (`--demo`, без `--full`/`--timelapse`/`--geo`) | ≤30 с | — |
| DEMO P0+P2 без GIF и 3D | ≤120 с | — |
| EVE 100 000 строк, базовый режим, без API | ≤60 с | peak RSS ≤1 GiB |
| PCAP 50 MiB, без GIF и API | ≤120 с | peak RSS ≤2 GiB |

`--full`, GIF (FR-37) и Globe.GL **не** входят в эти лимиты; при превышении зафиксировать измерение в `docs/acceptance.md` и сузить кадры/агрегацию, не ломая P0. Если цель базового режима не выполняется — то же: замерить, скорректировать лимиты/алгоритм, не подменять результат. В LIVE время зависит от сети и квот; обязательны конечные бюджеты запросов/таймаутов, per-provider pacing (FR-15) и отсутствие бесконечных повторов.

**NFR-05.** Воспроизводимость: фиксированные DEMO timestamps, детерминированный набор событий/fixture ID, зафиксированные зависимости, версии парсеров и risk model. Повтор DEMO при одинаковых параметрах даёт одинаковые IOC, связи, score, counts и timeline (case ID/время выполнения и метаданные PNG могут отличаться). Atomic write для обязательных результатов (временный файл в том же каталоге и os.replace), манифест в конце, отдельные каталоги запусков без перезаписи исходных данных. Прерывание сообщает о незавершённости.

## 19. Docker, CI/CD, эксплуатация

**NFR-06.** Один основной контейнер Python (с TShark; при необходимости офлайн Suricata в расширенном build target), Docker Compose one-shot job. Не запускать постоянный web-сервис или сканер. Базовая сборка не зависит от ключей и внешних TI API. Предусмотреть service `threat-monitor` (LIVE доступ только по политике) и `threat-monitor-offline` с network_mode none, либо эквивалентный offline override. Логи/PCAP/инвентаризация/GeoIP read-only, profiles/cache/reports — writable отдельные mount. Образ содержит только код, зависимости, безопасные fixtures и статические ресурсы. Непривилегированный UID 10001 или явно заданный UID/GID, инструкции по подготовке каталогов для Linux и Windows Docker Desktop. Не использовать `container_name` без необходимости.

Пример команд (контракт, точные сервисы реализовать согласно compose):

```bash
cp .env.example .env
mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports
docker compose build
docker compose run --rm threat-monitor-offline --demo --full
docker compose run --rm threat-monitor-offline --setup
docker compose run --rm threat-monitor --live --logs /workspace/input/eve.json --allowlist /workspace/profiles/approved_iocs.txt
docker compose run --rm threat-monitor-offline --offline --pcap /workspace/input/capture.pcapng --topology --timeline --timelapse
```

Путь `workspace/...` при обычном запуске и `/workspace/...` в контейнере документировать. Для авто-тестов отдельный build target с dev-зависимостями или команда CI; не требовать API ключей. Поддерживать прямой запуск `python main.py --demo` после установки зависимостей. На Windows PCAP-анализ проще выполнять в Docker; README указывает требование TShark для нативного запуска.

**NFR-07.** GitHub Actions на push/pull_request: установка lock-зависимостей, Ruff check/format check, mypy domain/application, pytest + coverage, pip-audit/аналог, сборка образа, offline DEMO smoke-test с проверкой файлов. По возможности browser smoke test HTML (Playwright в dev/CI, не runtime). Права workflow минимальные (`contents: read`), внешние actions фиксировать на проверенных версиях/commit SHA; не передавать API keys в PR workflow, не использовать небезопасный pull_request_target. Публикация контейнера в registry необязательна. Отчёты CI — только синтетические. Проверка секретов (например gitleaks) перед публикацией и в CI; отсутствие утечки не гарантируется одной .gitignore.

## 20. Тестирование и приёмка

### 20.1. Стратегия

Pytest, unit + integration + smoke. Все автоматические тесты DEMO/OFFLINE без сети. HTTP transport мокируется, fixtures отражают документированные структуры и имеют метку synthetic/sanitized. LIVE smoke tests отдельно, только по opt-in, без CI-секретов. Целевой coverage ≥80% domain/application и ≥70% проекта без сгенерированной статики; метрика не заменяет проверку поведения. Минимум задания ≥3 успешных тестов; целевой состав ниже существенно шире.

### 20.2. Матрица приёмочных тестов

| ID | Проверка | Ожидаемый результат | P |
|---|---|---|---|
| AT-01 | DEMO EVE + VT fixture | детерминированный анализ, CLI вывод, JSON/CSV и 2 валидных PNG | 0 |
| AT-02 | LIVE разрешённый публичный IOC, EVE + VT | реальный запрос, provider status/evidence, корреляция с тем же IOC; без утечки | 0 |
| AT-03 | Формула baseline и multi, границы 19/20/49/50/74/75, максимум | точные score/level, верная версия модели, 0..100 | 0/1 |
| AT-04 | Реакции на 4 уровня | различающиеся записи/actions, только simulation блокировки | 0 |
| AT-05 | Telegram mock + реальный тест в своём чате | sent только при подтверждённом API success, DEMO simulated | 0 |
| AT-06 | HTTP 429, timeout, 401/403, 5xx, invalid JSON, пустой ответ | корректный статус, ограниченные повторы, отчёт по доступным данным | 0 |
| AT-07 | Повреждённая строка EVE, отсутствующий файл, пустой EVE | пропуск/диагностика, другие входы продолжаются, пустой отчёт не маскирует ошибку | 0 |
| AT-08 | CLI без аргументов, --help, --logs, --format, пороги, `--live` без источника разрешения, несовместимые аргументы | без аргументов — справка и код 0; `--live` без allowlist/ioc — код 2 и ноль HTTP; понятная ошибка конфигурации | 0 |
| AT-09 | Нормализация IPv4, IPv6, `::ffff:a.b.c.d` → IPv4, домена IDNA, хеша, URL, дубли | один канонический IOC на mapped-адрес; некорректный вход не отправлен | 0/1 |
| AT-10 | DNS: нормальные запросы, превышение порога, ответы/дубли | только корректная аномалия, не считать весь DNS угрозой | 0 |
| AT-11 | Отсутствие API-ключей, недоступность всех API | локальная оценка, preliminary/insufficient, coverage, без фиктивных вердиктов | 0 |
| AT-12 | Docker offline network none, DEMO и pytest | работа без сети, non-root, результаты сохранены вне контейнера | 0 |
| AT-13 | Шесть адаптеров, успешные/пустые/ошибочные/неподдерживаемые ответы | единая схема, корректная прямота связи, test fixtures и матрица возможностей | 1 |
| AT-14 | Policy block private IP/domain, URL с token, hash без `--allow-file-hashes`, `--live` без allowlist, redirect | ноль нежелательных HTTP вызовов, `policy_skipped` или код 2 | 1 |
| AT-15 | Кэш TTL, stale, quota, deep depth и cycles, VT pacing | нет повторных запросов без нужды; нет пачки быстрее 4/min в тестах часов; ограниченный обход | 1 |
| AT-16 | OTX/ThreatFox внешние даты и ссылки | даты не смешиваются, упоминание не превращается в локальное наблюдение | 1 |
| AT-17 | Профиль setup, выбор FreeIPA без AD, no-profile, non-TTY | релевантные рекомендации, сохранение по согласию, без зависания | 1 |
| AT-18 | Ручной IOC без локального трафика | нет вымышленных узлов и дуг, корректный контекст | 1 |
| AT-19 | Синтетические PCAP и PCAPNG, IPv6, DNS, ARP, VLAN, malformed | извлечение известных полей, корректное отсутствие неизвестных | 1 |
| AT-20 | Дедупликация EVE/PCAP/Zeek, Community ID v1 seed 0, разные счётчики | пакеты не увеличивают alert count, provenance сохранён, одинаковый seed | 1/3 |
| AT-21 | Пассивная сеть + inventory + сценарий без inventory | только доказанные связи и явно подписанные гипотезы | 2 |
| AT-22 | HTML offline, поиск, выбор IOC, фильтр, переход к timeline | интерфейс работает из файла без внешних ресурсов, стабильные ID | 2 |
| AT-23 | GeoIP known/unknown, local location отсутствует | корректные точки, без случайной геолокации/ложных дуг | 2 |
| AT-24 | Replay time slider, шаг, pause, фильтры | порядок по timestamp, синхронные карты, неизвестные интервалы отмечены | 2 |
| AT-25 | Связанный хост после IOC без признаков компрометации | нет automatic confirmed compromise и ложного заражения | 2 |
| AT-26 | Ввод XSS/CSV formula/shell/XML/path injection в безопасных fixtures | инертное отображение, неисполнение, безопасные пути и команды | 0–3 |
| AT-27 | Экспорт draw.io/SVG/PNG/GIF и 3D fallback | редактируемые узлы в draw.io, валидные форматы, GIF последовательный, 2D при отсутствии WebGL | 3 |
| AT-28 | Повтор запуска, отказ опционального рендера | базовый отчёт сохранён, score стабильный, manifest partial | 0–3 |
| AT-29 | Лимиты размера и производительности | ресурсные пределы соблюдены или явная диагностическая остановка; результаты замеров | 0–3 |
| AT-30 | Проверка репозитория и CI | README, исходники, отчёты, графики, тесты, доступность ссылки; секретов/реальных логов нет | 0 |
| AT-31 | ThreatFox fixture: wildcard vs `exact_match`, ip:port | прямым считается только точное совпадение; wildcard не повышает вердикт | 1 |
| AT-32 | Default privacy: URL/hash запрещены, `multi_v1` | U и H не applicable, score без них, coverage не требует их для `complete` | 1 |

LIVE проверки остальных пяти сервисов проводить отдельно после получения ключей: не требовать платной функциональности для P0, фиксировать реально доступные методы и результаты. Невозможность доступа к API не закрывает приёмку LIVE конкретного адаптера; mocked integration доказывает только обработку контрактов. Ограниченные тарифом функции маркируются unsupported/plan restricted и документируются, не имитируются в LIVE.

### 20.3. Демонстрационный сценарий

Синтетическая инфраструктура: 192.168.8.0/24 (WS-01 Windows, Linux), 192.168.10.0/24 (identity), 192.168.20.0/24 (server); условные адреса 203.0.113.10, 198.51.100.20 и домены example/test, только documentation ranges. Сценарий: нормальная активность → DNS/HTTPS к учебному IOC → повторные наблюдения → последующий SSH к Linux → SMB к контроллеру домена/файловому серверу. Без реальных атак, вредоносных payload и live-захвата. Генератор PCAP фиксирует timestamps и исходные пакеты; синтетические EVE события отдельно размечены и по возможности ссылаются на frame/flow. Сгенерированные фикстуры не называются результатом реальной IDS. Предусмотреть benign/unknown/related и четыре уровня риска. Geo fixture явно синтетическая, не выдаётся за реальную геолокацию. В README — таблица ожидаемых баллов и событий по конкретным IOC, чтобы преподаватель мог проверить результат.

## 21. Этапы реализации и Definition of Done

| Этап | Результат | Выходной контроль |
|---|---|---|
| 0. Подготовка | репозиторий, ADR/архитектура, схемы данных, fixture plan, API capabilities | согласованные контракты и границы |
| 1. P0 Vertical slice | EVE, VT, baseline risk, CLI, response, CSV/JSON/PNG, тесты, Docker | AT-01–12, AT-30 (LIVE отдельно) |
| 2. P1 Intelligence | остальные TI, multi risk, context, sightings, hunting/profile, ручной ввод | AT-13–18, AT-31–32, тесты multi и privacy |
| 3. P1/P2 Network | PCAP, inventory, граф сети, evidence links | AT-19–21, AT-25 |
| 4. P2 Dashboard | offline HTML, карты 2D, timeline/replay, графы, PNG/SVG | AT-22–24, AT-26, AT-28 |
| 5. P3 Full visualization | globe, GIF, draw.io, Zeek, оптимизация | AT-20/27–29, полный демонстрационный комплект |
| 6. Release | security review, CI, README, отчёты, лицензии, проверка ссылки | все обязательные AT, задокументированные ограничения |

Definition of Done для каждого требования: код работает; тест проверяет ожидаемое поведение и минимум один существенный failure case; документация и пример актуальны; нет дублированного расчёта/необоснованной зависимости; ошибки прозрачны; нет ключей или реальных данных в репозитории; CI зелёный; изменения не ломают P0. Для каждого этапа фиксировать status implemented/tested/blocked, commit и ссылки на тесты/артефакты в acceptance.md. Не считать этап завершённым только по наличию файла или макета UI.

Критерии выпуска: обычный Python DEMO и Docker offline DEMO работают; базовые обязательные PNG/отчёт формируются; все unit/integration тесты проходят; реальный VT lookup + EVE и Telegram проверены с разрешёнными данными; все шесть адаптеров имеют контрактные тесты и документированный статус LIVE; карты/реплеи формируются на синтетическом PCAP; security checks пройдены; открытие HTML проверено без сети; опубликованный GitHub доступен проверяющему. При недоступности отдельных расширенных LIVE API или невыполнении P2/P3 указать точный блокер, не объявлять полное ТЗ реализованным. P0 можно сдать независимо при выполнении критериев домашней работы.

## 22. Документация и источники

README на русском языке: цель, архитектура, быстрый запуск (Python и Docker), требования, настройки .env, безопасный LIVE и allowlist, DEMO/OFFLINE, примеры CLI/отчётов, риск и coverage, тесты/CI, ограничения, правила публикации. Обязательный раздел «Задание повышенной сложности»: блок А (сопоставление, формула baseline_v1/multi_v1, уровни, реакция, risk_levels.png) и блок Б (конфигурация, argparse, ошибки, logging, тесты и команды). Команды запуска тестов: `python -m pytest -v`; `python -m pytest --cov=tmh --cov-report=term-missing`. Включить краткую карту критериев задания с ссылками на конкретные файлы. Для преподавателя — порядок запуска без ключей и отдельно как подтвердить реальный запрос без раскрытия ключей.

Документация API и инструментов (публичные материалы сверены 12.12.2026; фактические ответы и тариф ключей не проверены LIVE):

- VirusTotal: [API v3](https://docs.virustotal.com/reference/overview), [public vs premium](https://docs.virustotal.com/reference/public-vs-premium-api), [URL identifiers](https://docs.virustotal.com/reference/url), [relationships](https://docs.virustotal.com/reference/relationships).
- urlscan.io: [Search API](https://urlscan.io/docs/search/), [Result API](https://docs.urlscan.io/pages/result-api-reference), [rate limits](https://docs.urlscan.io/pages/api-rate-limits).
- Kaspersky OpenTIP: [Working with the API](https://opentip.kaspersky.com/Help/Doc_data/en-US/WorkingWithAPI.htm), [hash](https://opentip.kaspersky.com/Help/Doc_data/en-US/HashLookupAPI.htm), [IP](https://opentip.kaspersky.com/Help/Doc_data/en-US/IPLookupAPI.htm), [domain](https://opentip.kaspersky.com/Help/Doc_data/en-US/DomainLookupAPI.htm), [URL](https://opentip.kaspersky.com/Help/Doc_data/en-US/URLLookupAPI.htm). Не путать lookup с submit/scan.
- Hybrid Analysis: [API v2](https://hybrid-analysis.com/docs/api/v2) — hash lookup: GET `/search/hash`. User-Agent и права ключа подтвердить LIVE.
- OTX: [официальный Python SDK](https://github.com/AlienVault-OTX/OTX-Python-SDK), документация API на otx.alienvault.com/api.
- ThreatFox: [Community API](https://threatfox.abuse.ch/api/) — `search_ioc` с `exact_match`.
- Community ID: спецификация Corelight community-id, версия 1, seed 0.
- Suricata: [EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html); применять документацию установленной версии.
- TShark: [man page](https://www.wireshark.org/docs/man-pages/tshark.html).
- Zeek: [документация](https://docs.zeek.org/).
- GeoIP: [GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/).
- Docker: [compose run](https://docs.docker.com/reference/cli/docker/compose/run/).
- Telegram: [Bot API](https://core.telegram.org/bots/api#sendmessage).
- Visualization: [Cytoscape.js](https://js.cytoscape.org/), [ECharts](https://echarts.apache.org/), [Globe.GL](https://globe.gl/), [NetworkX](https://networkx.org/documentation/stable/), [Matplotlib](https://matplotlib.org/stable/), [Jinja](https://jinja.palletsprojects.com/).
- Визуальные ориентиры: [Scanopy](https://github.com/scanopy/scanopy), [Radware](https://livethreatmap.radware.com/), [Kaspersky Cybermap](https://cybermap.kaspersky.com/ru).
- Hunting: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Defender XDR schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables), [MITRE ATT&CK](https://attack.mitre.org/).

### Решения, предложенные в ТЗ и подлежащие проверке разработчиком

Python 3.12, pytest/Ruff/mypy, layout модулей, численные пороги и коэффициенты, лимиты, P0–P3, offline сервис Compose, локальная GeoLite база, SVG/draw.io и предложенная MIT лицензия — проектные решения, а не требования исходного задания. Их можно изменить через ADR при сохранении функциональных критериев. Численные оценки риска — эвристика, не промышленно валидированная модель. Реальные возможности API, лицензии и версии зависимостей подтверждаются при реализации; данный документ не является готовым кодом, фактом сборки Docker или успешно пройденными тестами. Исходные PCAP, API-ключи, подтверждённые данные инфраструктуры и репозиторий пока не предоставлены; это не мешает разработке безопасного DEMO, но ограничивает LIVE-приёмку.
