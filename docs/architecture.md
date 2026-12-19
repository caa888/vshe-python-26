# Архитектура Threat Monitor & Hunter (TMH)

## 1. Слои и направление зависимостей

```mermaid
flowchart TD
  CLI[CLI / argparse / questionnaire] --> APP[Application / pipeline]
  APP --> DOM[Domain / models / validation / detection / risk / privacy]
  APP --> PORTS[Ports / Protocols]
  AD[Adapters / EVE / PCAP / Zeek / TI / Cache / GeoIP / Telegram] --> PORTS
  PORTS --> DOM
  APP --> REP[Reporting / pandas / matplotlib / Jinja2]
  REP --> DOM
  CLI --> AD
  CLI --> REP
  CLI --> HUNT[Hunting / Network]
  HUNT --> DOM
```

- **`tmh/domain/`** — чистая предметная логика без импортов `requests`, `pandas`, `matplotlib`, `Jinja2`, `argparse`. Все сущности — `dataclass` и `StrEnum` с явными типами. Нормализация, детекция DNS-аномалий, корреляция, формулы риска, политика передачи и выбор реагирования — детерминированные функции без глобального изменяемого состояния.
- **`tmh/application/`** — контракты (`ports.py`: `Collector`, `Provider`, `HttpTransport`, `Clock`) и оркестратор (`pipeline.py`), соединяющий этапы через явную передачу зависимостей (Dependency Injection).
- **`tmh/adapters/`** — изоляция внешних систем и IO: потоковый разбор Suricata EVE, вызов TShark через `subprocess.Popen` (`shell=False`), импорт Zeek, шесть TI-провайдеров, HTTP-транспорт с проверкой хостов и TLS, файловый кэш, GeoIP, Telegram.
- **`tmh/hunting/` и `tmh/network/`** — профиль инфраструктуры, детерминированные шаблоны расследования, пассивная топология на NetworkX, граф связей IOC, хронология.
- **`tmh/reporting/`** — единый рендеринг всех форматов из одной модели `CaseResult` без повторного пересчёта Risk Score.
- **`tmh/cli.py`** — composition root: разбор аргументов, загрузка настроек и секретов, создание адаптеров, запуск пайплайна и экспортёра, коды возврата.

## 2. Поток выполнения

1. Загрузка `config.json`, переменных окружения (`TMH_*`) и CLI-переопределений; валидация до чтения входов.
2. Потоковое чтение EVE / PCAP / Zeek с лимитами размера (100 MiB) и числа событий (200 000), подсчёт SHA256 и пропущенных строк.
3. Дедупликация событий между источниками (Community ID / стабильный ID) без смешения пакетов, flows и alert.
4. Определение аналитического окна (последние 60 минут от максимальной корректной метки входа, а не системных часов).
5. Локальная детекция: все Suricata alert + неперекрывающиеся 60-секундные окна DNS-запросов с дедупликацией транзакций.
6. Проверка `OutboundPolicy` (deny by default, блокировка private/reserved/внутренних зон) перед каждым внешним вызовом.
7. Обогащение через шесть независимых адаптеров в рамках бюджета запросов, квот и TTL-кэша.
8. Корреляция по каноническому IOC, оценка риска (`baseline_v1` или `multi_v1`), расчёт полноты (`coverage`) и состояния (`complete` / `preliminary` / `insufficient`).
9. Рекомендации Threat Hunting (абсолютный период ретроспективы от последнего локального события) и план реагирования (только имитация блокировки; Telegram — только LIVE + `--notify`).
10. Построение топологии, графа IOC, хронологии и геомаркеров.
11. Атомарная запись артефактов (временный файл + `os.replace`), `manifest.json` записывается последним с SHA256 всех сформированных файлов.

```mermaid
flowchart LR
  Browser[Web UI / onboarding] -->|POST /api/run| Job[JobManager]
  Job -->|thread| CLI[cli.run_analysis]
  CLI --> Pipeline[Pipeline]
  Pipeline --> Suricata[Suricata: binary or Docker]
  Pipeline --> Providers[TI providers]
  Pipeline --> Report[Reporter / report.json + HTML]
  Report --> Job
  Job -->|/api/jobs| Browser
  Browser -->|progress overlay closes on completed/failed| Result[report.html]
```

## 3. Принятые проектные решения (ADR)

- **Python 3.12+ и pytest/Ruff/mypy:** соответствует рекомендациям ТЗ; `mypy` проходит на всём пакете `tmh`.
- **Собственная локальная визуализация вместо тяжёлых CDN-бандлов:** для offline HTML (`file://`) используются локальные CSS и vanilla JS с инлайн-SVG/Canvas, CSP `connect-src 'none'`. Это исключает сетевые обращения при открытии отчёта и не требует передачи сторонних трекеров. 3D-глобус реализован на Canvas с автоматическим fallback на 2D SVG.
- **Natural Earth 110m (public domain):** локальная упрощённая карта стран (`tmh/reporting/static/data/world_110m.json`, ~158 КБ) для 2D/3D карт и PNG.
- **Раздельные DEMO/LIVE кэши:** `workspace/cache/demo` и `workspace/cache/live` не пересекаются; DEMO не выполняет сокетов и DNS-запросов.
- **Community ID v1 (seed 0) (v1.1):** чистая реализация `tmh/domain/community_id.py` по спецификации Corelight (сверена со всеми 23 официальными векторами `baseline_deflt.json`). Входной `community_id` сохраняется без пересчёта; повторные записи между EVE/PCAP/Zeek связываются через `correlated_with` без потери первичных доказательств и без увеличения счётчиков.
- **Per-provider pacing и бюджет (v1.1):** `RequestBudget` и `_request_json` в `tmh/adapters/providers/base.py` применяют интервал между запросами (для VT public — 15 с) к каждому HTTP-вызову, включая deep-связи и retry, независимо от общего бюджета 100 запросов. Часы (`monotonic`) и `sleeper` инжектируются для детерминированных тестов.
- **Профили визуализаций (NFR-04, v1.1):** базовый `--demo` без `--full`/`--timelapse`/`--geo` формирует обязательные отчёты и 4 основных графика (~14 с), пропуская тяжёлые GIF/3D/карты с явной отметкой `skipped` в `manifest.json`.
- **Опциональный Web и Python-лаунчер (расширение 14.12.2026):** `tmh/web/server.py` использует только stdlib (`ThreadingHTTPServer`) и вызывает тот же `cli.run_analysis` через фоновую задачу, не дублируя бизнес-логику. Рабочий каталог задаётся `--workdir` (по умолчанию `$PWD`). Сборка однофайлового бинарника и PyInstaller не используются: `run.py` запускает Python-код или активное `.venv`, а `tmh/paths.py` сохранён для совместимости с упакованными сценариями. Веб-режим отключён по умолчанию и не меняет one-shot контракт CLI/Docker.
- **Web-онбординг и валидация (расширение 17.12.2026):** `tmh/web/page.py` показывает оверлей с названием **Threat Monitor & Hunter** и описанием на первом входе (флаг `tmh_onboarding_seen` в `localStorage`), а форма проверяет поля клиентски и через `POST /api/validate`; `tmh/web/payload.py` содержит общий билдер argv и правила валидации для веба и консольного клиента. `/api/validate` отклоняет некорректные IOC/пути, отсутствующие входные данные и LIVE без allowlist до создания задачи.
- **Повторный цикл по связанным IOC (расширение 16.12.2026):** `tmh/application/pipeline.py` после первого обогащения берёт `related` из ответов, ограничивает их `related_pass_limit`, повторно применяет политику/allowlist/бюджет и добавляет findings с origin `related`; `report.json` содержит `enrichment.related_pass` со счётчиками (`enabled`, `candidates`, `queried`, `findings_added`, `policy_denied`, `budget_limited`, `truncated_by_limit`, `merged_existing`, `unsupported`, `skipped_reason`). URL без полного пути разрешается по host без передачи path/token; результаты, которые совпали с существующими IOC, сливаются, а не дублируются; отказ по политике остаётся видимым как `policy_skipped`, но не считается обогащением. Второй уровень не раскрывается; `DEMO`/`OFFLINE` и отсутствие `related` не дают запросов.
- **Гайд отчёта (расширение 16.12.2026):** `docs/report-guide.md` описывает каждый раздел, источник данных и смысл полей, включая общие нормализованные поля TI и повторный цикл; `docs/web-and-launcher.md` ссылается на него и на скриншоты.
- **Providers & Suricata (расширение 15.12.2026):** `report.html.j2` добавляет раздел Providers & Suricata; `report.json` уже получал `malware_demo` из CLI, `manifest.json` дополнительно включает его через `CaseResult.report_dict`. Suricata считается локальным детектором, а не TI-провайдером: его результат не участвует в формуле риска и не смешивается с вердиктами внешних API.
- **Suricata в образе Docker (расширение 15.12.2026):** `Dockerfile` ставит `suricata` из `bookworm-backports` (7.0.10), Compose-сервис `threat-monitor-malware` выполняет `--demo --demo-malware --full` в `network_mode: none`; Suricata работает локально внутри контейнера. `scapy` добавлен как runtime-зависимость для генерации PCAP.
- **Ограничение GIF до 30/25 кадров по умолчанию:** базовый кадр строится один раз в matplotlib, наложение маркеров выполняется через Pillow — полный DEMO укладывается в ~50 с.
