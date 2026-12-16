# Threat Monitor & Hunter (TMH)

**Версия:** 1.1.0 · **Лицензия:** MIT · **Python:** 3.12+ · **ТЗ:** `TMH_TZ_v1.1.md`

TMH — локальный инструмент для Blue Team/SOC. Он разбирает пассивные журналы Suricata EVE,
сетевые дампы PCAP/PCAPNG (через TShark) и логи Zeek, ищет подозрительные IOC, уточняет их
внешними Threat Intelligence API, показывает приоритет расследования и формирует отчёт.
Сеть не сканируется, живой трафик не захватывается, блокировка — имитация.

Основной интерфейс — CLI и автономный HTML-отчёт (открывается из файла, без сервера).
Дополнительно есть локальный веб-интерфейс и консольный клиент.

> **Границы:** TMH не делает активное сканирование, не изменяет Firewall/ACL/EDR, не выполняет
> удалённые команды, не скачивает вредоносные образцы и не посещает исследуемые URL.
> Risk Score — учебный приоритет, **не CVSS** и не доказательство компрометации.

## Языки и инструменты

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Shell](https://img.shields.io/badge/Shell-4EAA25?style=flat&logo=gnu-bash&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat&logo=docker&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat&logo=javascript&logoColor=black)

- **Python 3.12+** — основной код: анализ, риск, отчёты, CLI и веб-сервер (80 файлов `.py` в репозитории).
- **Shell** — запуск (`run.sh`) и сборка бинарника (`scripts/build_binary.sh`).
- **Docker/Compose** — изолированный офлайн-режим и CI-прогон.
- **YAML/JSON/TOML** — конфигурация, профиль, метаданные пакета.
- **HTML/CSS/JavaScript + Jinja2** — локальный отчёт и веб-интерфейс (шаблоны и статика в
  `tmh/reporting/`).

## Структура репозитория

```text
.
├── main.py                 # точка входа CLI
├── TMH_TZ_v1.1.md / TMH_TZ_v1.0.md  # ТЗ (v1.1 — актуальное)
├── tmh/                    # основной пакет
│   ├── cli.py              # argparse, режимы, коды выхода
│   ├── console_client.py   # --client status/demo/reports, интерактивное меню
│   ├── console_tui.py      # псевдографика и sampler случайных выборов
│   ├── demo_malware.py     # синтетический Python-образец и проверка Suricata
│   ├── settings.py         # конфигурация и приоритет источников
│   ├── logging_config.py   # логи UTC, фильтр секретов
│   ├── domain/             # правила и модели (без I/O)
│   │   ├── detection.py    # агрегация событий, аномалии DNS
│   │   ├── correlation.py  # группировка по IOC
│   │   ├── risk.py         # baseline_v1 / multi_v1, уровни, состояния
│   │   ├── response.py     # имитация реагирования
│   │   ├── privacy.py      # что можно передавать наружу
│   │   └── models.py       # данные и сериализация
│   ├── adapters/           # источники и внешние API
│   │   ├── sources/        # eve, pcap (TShark), zeek, manual, inventory
│   │   └── providers/      # virustotal, urlscan, otx, opentip, hybrid, threatfox
│   ├── application/        # оркестрация пайплайна и порты
│   ├── reporting/          # отчёты, графики, экспорт, шаблоны/статика
│   ├── network/            # топология, связи, таймлайн
│   ├── hunting/            # профиль, анкета, рекомендации
│   └── web/                # локальный веб-сервер и страница
├── examples/               # синтетические фикстуры (EVE, PCAP, Zeek, IOC, инвентарь)
├── tests/                  # unit и интеграционные тесты (без интернета)
├── docs/                   # ТЗ, архитектура, модель риска, API, приёмка, гайд отчёта, скриншоты
├── scripts/                # сборка бинарника
├── config.json             # несекретные настройки
├── .env.example            # имена переменных, без значений
├── Dockerfile / compose.yaml
├── CONTRIBUTING.md / SECURITY.md / CHANGELOG.md / THIRD_PARTY_NOTICES.md
└── .github/                # CI и шаблоны issue/PR
```

`tmh/domain` не обращается к сети, `tmh/adapters` — наружу; это позволяет тестировать логику
с моками и не зависеть от API-квот.

## Быстрый старт

### Python

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python main.py --demo                 # синтетика, ~14 с, без GIF/3D
python main.py --demo --full --ioc-file examples/ioc.txt
```

Отчёт: `workspace/reports/<case>/<run>/report.html`. Откройте его в браузере.

Для PCAP на хосте нужен `tshark`. В Docker он уже внутри образа.

### Docker

```bash
cp .env.example .env                # при необходимости
mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports
docker compose build
docker compose run --rm threat-monitor-offline
```

Запуск без сети и с read-only root, пользователь не root. Отчёт — `workspace/reports/demo/report.html`.

Для проверки встроенного Suricata в том же контейнере:

```bash
docker compose run --rm threat-monitor-malware
```

Образ `runtime` устанавливает Suricata 7.0.10 из Debian bookworm-backports и запускает его
внутри контейнера (без внешнего Docker-демона и `docker.sock`). Отчёт —
`workspace/reports/demo-malware/report.html`.

### Порядок запуска: веб, консоль, Docker

1. **Веб (опционально, локально):** `./run.sh` (или `tmh --web`), открыть выведенную ссылку
   с токеном, нажать «Далее» в онбординге, выбрать задачу; во время выполнения работает
   матричная анимация и останавливается по завершении/ошибке, затем открывается `report.html`.
2. **Консольный агент:** `./run.sh --console` для интерактивного меню или
   `./run.sh --client status|reports|demo`; для удалённого веб-сервера —
   `--server http://127.0.0.1:8080` и токен. Консоль не открывает порт и не запускает
   веб-сервер, если не указан `--web`.
3. **Docker (one-shot):** `docker compose build`, затем
   `docker compose run --rm threat-monitor-offline` (DEMO, Suricata не нужен) или
   `docker compose run --rm threat-monitor-malware` (Suricata внутри образа). Постоянный
   веб-сервер в Docker не запускается; веб-режим — опциональный флаг `--web` на хосте.

### Бинарник и веб-интерфейс (опционально, вне базового ТЗ)

```bash
./scripts/build_binary.sh           # dist/tmh; требует binutils и libpython3.12 (версия .venv)
./run.sh                            # веб на http://127.0.0.1:8080/?token=...
./run.sh --console                  # интерактивное меню
./run.sh --client status
./run.sh --demo --demo-malware       # DEMO с Python-образцом и Suricata
```

Подробности — `docs/web-and-binary.md`.

### Консольный режим и sampler

Интерактивное меню рисует рамки и индикаторы в терминале; пункт 6 запускает sampler —
случайный выбор пунктов по весам (статус 5, отчёты 3, быстрый DEMO 2 при
`--console-sampler-demo`) с выводом каждого шага в консоль. Seed делает прогон
воспроизводимым.

![Интерактивное меню TMH](docs/screenshots/console-tui.png)

### Скриншоты веб-интерфейса

- [Онбординг «Что это за утилита»](docs/screenshots/web-onboarding.png)
- [Основная форма](docs/screenshots/web-main.png)
- [Матричная анимация](docs/screenshots/web-matrix.png)
- [Providers & Suricata в отчёте](docs/screenshots/web-report.png)

Подробное описание разделов отчёта — в [гайде](docs/report-guide.md).

```bash
./run.sh --console --console-sampler 5
./run.sh --console --console-sampler 20 --console-sampler-seed 42
./run.sh --console --console-sampler 5 --console-sampler-demo
```

В интерактивном меню тот же sampler доступен как пункт 6 (спросит число выборов).
Без TTY `--console` не блокируется: используйте `--console-sampler` напрямую.

### DEMO с Python-образцом и Suricata

`./run.sh --demo --demo-malware` генерирует синтетический Python-образец (безопасный маркер,
не запускается), передаёт его через сгенерированный PCAP в Suricata и добавляет
результат в отчёт: алерт, SHA-256/MD5/SHA-1 файла и найденные IOC попадают в
оценку риска. В Docker TMH Suricata установлена внутри образа; вне Docker она
запускается локально или через `docker.io/jasonish/suricata:latest`, если локального
бинарника нет. Если ни то, ни другое нет, команда завершается с кодом 2 и понятной ошибкой.

```bash
./run.sh --demo --demo-malware --risk-model baseline_v1 --format json --output out
```

В `report.json` раздел `malware_demo` содержит имя/хеш образца, статус Suricata
и алерты; находка по SHA-256 имеет `alert_count=1` и ненулевой score. Образец
не исполняется: это тестовый сигнал для проверки детекта и модели риска.

## Режимы

| Режим | Сеть | Что делает |
|---|---|---|
| `--demo` | выключена | синтетические логи и фикстуры всех 6 API, Telegram только имитируется |
| `--offline` | выключена | свои EVE/PCAP/Zeek/IOC без внешних API |
| `--live` | только разрешённые HTTPS | реальные запросы к TI по allowlist или конкретным IOC |

Без аргументов выводится справка, сеть не открывается.

Примеры:

```bash
# LIVE: только разрешённые IOC, ключи из .env
python main.py --live --logs workspace/input/eve.json \
  --allowlist workspace/profiles/approved_iocs.txt --format both

# LIVE: PCAP с топологией и таймлайном
python main.py --live --pcap workspace/input/capture.pcapng \
  --allowlist workspace/profiles/approved_iocs.txt --topology --timeline

# Ручной IOC: lookup только этого канонического значения
python main.py --live --ioc 8.8.8.8 --deep

# OFFLINE: EVE + Zeek + инвентарь
python main.py --offline --logs workspace/input/eve.json \
  --zeek-dir examples/zeek --inventory examples/inventory.json
```

Флаги: `--config`, `--output`, `--profile/--no-profile`, `--inventory`, `--zeek-dir`,
`--window-minutes`, `--dns-threshold`, пороги риска, `--risk-model`, `--max-indicators`,
`--providers`, `--deep`, `--related-pass`, `--topology`, `--timeline`, `--timelapse`, `--geo`, `--full`,
`--interactive`, `--allow-manual-file`, `--allow-full-urls`, `--allow-file-hashes`,
`--notify`, `--log-level`, `--version`.

`--related-pass` включает второй, конечный проход по связанным IOC, полученным в ответах
обогащения; `--deep`/`--full` увеличивает шанс получить связи, но сам флаг не обязателен, если
провайдер вернул `related` и без глубокого режима. Второй проход работает только в `LIVE`,
проверяет ту же политику/allowlist/бюджет, ограничен `enrichment.related_pass_limit` (по умолчанию 20)
и добавляет findings с origin `related`; дубли не создаются, результаты уже существующих находок
сливаются. Детали и все счётчики `enrichment.related_pass` — в [гайде отчёта](docs/report-guide.md).

Коды выхода:

- `0` — обязательные артефакты созданы (частичная полнота не меняет код);
- `1` — внутренний сбой;
- `2` — ошибка аргументов/конфигурации, включая `--live` без источника разрешения (сеть не открывается);
- `3` — нет пригодных данных или не создан обязательный отчёт (диагностика сохраняется).

## Конфигурация и секреты

Приоритет: встроенные безопасные значения < `config.json` < `TMH_*` < CLI.

- `config.json` — окна, пороги, модель, лимиты HTTP, TTL кэша, политика передачи.
- `.env` — секреты (из `.env.example`, в `.gitignore`): `VT_API_KEY`, `URLSCAN_API_KEY`,
  `OPENTIP_API_KEY`, `HYBRID_API_KEY`, `OTX_API_KEY`, `THREATFOX_AUTH_KEY`,
  `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
- Секреты не печатаются в консоль и `monitoring.log`, даже при `DEBUG`.

`--live` сам по себе не разрешает запросы: нужен `--allowlist` или явные `--ioc` (файл —
только с `--allow-manual-file`). `--ioc`/`--ioc-file` одновременно являются входом и разрешением
для своих значений; allowlist дополнительно разрешает IOC, найденные в логах, поэтому итоговый
набор — объединение разрешённого (а не пересечение). Всегда блокируются внутренние/служебные адреса
и домены; полный URL — только по флагу, хеши — по настройке/флагу (см. «Хеши файлов»). Лимиты:
100 запросов на запуск, VT 15 с между запросами, уважение `Retry-After`.

### Хеши файлов

Хеши (MD5/SHA1/SHA256) отправляются в TI API только при явном разрешении. В текущем
`config.json` передача включена (`privacy.allow_file_hashes: true`), чтобы проверки хешей
не блокировались флагом; код и ТЗ по умолчанию остаются строгими. В веб-интерфейсе галочка
«Передавать хеши файлов» включена.

Чтобы запретить передачу для запуска:

```bash
python main.py --live --ioc <md5-hash> --deny-file-hashes --providers virustotal
```

Или постоянно: `"allow_file_hashes": false` в `config.json` или
`TMH_ALLOW_FILE_HASHES=false` в окружении. Разрешить — соответственно
`--allow-file-hashes` / `true` / `TMH_ALLOW_FILE_HASHES=true`.

Флаг или настройка сами по себе сеть не открывают: IOC должен быть разрешён (`--ioc` или
allowlist). Хеш уходит только выбранным провайдерам, поддерживающим этот тип; для проверки
только VirusTotal используйте `--providers virustotal`. Веб-интерфейс то же самое — галочка.
Если хеш получен из логов, а не введён вручную, ему также нужен источник разрешения;
иначе сначала будет «IOC не разрешён».

## Модели риска

Risk Score — приоритет для аналитика, а не вероятность и не CVSS. Два варианта, выбор явный
(`--risk-model` или `config.json`). Баллы моделей нельзя смешивать в одну шкалу.

| Источник | Что даёт балл | Где |
|---|---|---|
| Suricata | число подозрительных наблюдений и severity alert (1/2/3) | `detection.py` → `N`, `S` |
| VirusTotal | статистика антивирусов: `M` malicious, `P` suspicious | `providers/virustotal.py` → `M/P` |
| OpenTIP (Kaspersky) | зона для того же типа IOC: Red 20 / Orange 10 / Yellow 5 | `providers/opentip.py` → `K` |
| urlscan.io | результаты поиска URL: до 10 | `providers/urlscan.py` → `U` |
| Hybrid Analysis | результаты поиска хеша: до 15 | `providers/hybrid.py` → `H` |
| OTX / ThreatFox | контекст, sightings, даты, confidence — без баллов v1 | провайдеры |

Формулы (см. `docs/risk-model.md`):

- `baseline_v1` (по умолчанию): `min(4N, 40) + S0 + min(8M + 4P, 40)`, где `S0` = 20/10/5 для
  severity 1/2/3. Максимум 100, демонстрирует все уровни на паре Suricata + VirusTotal.
- `multi_v1`: `L + V + K + U + H`; `L = min(2N, 20) + S` (S = 10/5/2), `V = min(5M + 2P, 25)`,
  `K` — зона OpenTIP, `U` — urlscan (только URL, и только при `--allow-full-urls`/разрешённом
  lookup), `H` — Hybrid (только хеши, и только при разрешённом lookup для MD5/SHA1/SHA256).
  При дефолтной политике `U`/`H` не применимы, максимум 75.

Уровни: `0–19 low`, `20–49 medium`, `50–74 high`, `75–100 critical` (границы настраиваются).

Состояние оценки:

- `complete` — есть локальные наблюдения, все **применимые** источники скоринга информативны
  (возвращают содержательный вердикт/контекст), данных нет stale; балл и уровень в рамках
  применимых источников.
- `preliminary` — нет локальных наблюдений (`no_local_evidence`), часть применимых источников
  не дала вердикта (`policy_skipped`, `provider_error` и т.п.), или есть stale-данные; балл
  показывается с предупреждением.
- `insufficient` — нет ни содержательных локальных наблюдений, ни внешних вердиктов: принудительно
  `0 / low` с явной пометкой «не оценено достоверно»; требуется проверка аналитиком. Ноль здесь
  **не означает безопасность**.

Отключённые/неприменимые источники (в т.ч. U без `--allow-full-urls`, H для не-хешей или без
`allow_file_hashes`) не входят в знаменатель `complete` и не перенормируют балл при отказе API.

Реагирование: `low` — запись, `medium` — предупреждение, `high` — предупреждение + Telegram (если
разрешено), `critical` — имитация блокировки/карантина + уведомление.

## Что получится на DEMO

Синтетика: `192.168.8.0/24` и `192.168.10.0/24`, учебные диапазоны, один повреждённый
строковый шаблон EVE (проверка устойчивости парсера). Цифры в таблице — для `--demo`
без `--demo-malware`; `--full` может расширить набор (например, связанные IOC), а
`--demo-malware` добавляет Python-образец и свои алерты. Поэтому итоговые IOC/алерты
смотрите в конкретном `report.json`/`manifest.json`, а не в одной строке таблицы.

Проверка:

```bash
python main.py --demo --full --ioc-file examples/ioc.txt --output /tmp/tmh_check
```

| IOC | Ожидаемый `baseline_v1` | `multi_v1` | Состояние |
|---|---|---|---|
| `ip:203.0.113.10` (12 alert, VT 8/0, K=Red) | **100 critical** | 85 critical | `complete` |
| `ip:198.51.100.20` (8 alert, VT 2/0, K=Red) | **68 high** | 56 high | `complete` |
| `ip:198.51.100.44` (5 alert, VT 1/0, K=Yellow) | **38 medium** | 25 medium | `complete` |
| `domain:update-sync.example.com` (VT 0/0, K=Green) | **4 low** | 2 low | `complete` |
| `sha256:e3b0c44…b855` (VT 4/0, K=Red) | **32 medium** | 55 high | `complete` |
| `ip:192.0.2.50` (ручной, трафика нет) | **0 low** | 0 low | `insufficient` |

## Отчёты

По умолчанию: `workspace/reports/<case>/<run>/`. Пишется атомарно, `manifest.json` — последний
и содержит размер и SHA256 файлов.

```text
manifest.json / monitoring.log
report.json / report.csv / report.html / analyst_report.md
hunting_recommendations.md
charts/{top_indicators,risk_levels,sources,correlation}.png
intelligence/{ioc_details,sightings,relationships}.json / references.md / ioc_graph.{html,png}
network/{hosts,connections}.csv / topology.json / network.{html,svg,drawio} / threat_map.png
geo/{global_map.html,global_map.png,globe.html,global_timelapse.gif}
timeline/{events.csv,events.json,timeline.html,timelapse.gif,activity_heatmap.png,activity_timeline.png}
ioc/{ip,domains,urls,hashes}.txt / indicators.json
assets/
```

HTML-отчёт — 14 разделов: Overview, IOC Explorer, Threat Intelligence,
Providers & Suricata, Relationships, Network Topology, Threat Map, Global IOC Map,
Timeline & Replay, Threat Hunting, Response, Data Sources & Coverage, Evidence &
Limitations, Export. Раздел Providers & Suricata показывает статус, хеши, артефакты
и алерты запущенного Suricata, а также результаты всех TI-провайдеров по IOC.
Есть темы, клавиатурная навигация и CSP без фоновых сетевых запросов.

## Тесты и качество

```bash
pip install -r requirements-dev.txt
python -m pytest -q
python -m pytest --cov=tmh --cov-report=term-missing
ruff check tmh tests examples && ruff format --check tmh tests examples
mypy tmh/domain tmh/application tmh/settings.py
```

Текущее состояние: **140 тестов**, покрытие `tmh` **83%**, `ruff`/`mypy` без замечаний.
CI (`.github/workflows/ci.yml`): ruff, формат, mypy, pytest с порогом 70%, pip-audit, Gitleaks,
Docker build и офлайн smoke с `network_mode none`.

## Проверка LIVE без раскрытия ключей

1. Создайте `.env` из `.env.example` и впишите `VT_API_KEY` (файл не коммитится).
2. Сделайте allowlist с одним публичным адресом, например `8.8.8.8`.
3. Запустите: `python main.py --live --ioc 8.8.8.8 --allowlist <allowlist> --providers virustotal --output /tmp/tmh_live_vt`.
4. Проверьте `report.json`: `mode=live`, `status=ok`/`not_found`, `cache_state=miss`; в
   `monitoring.log` — строка `enrichment_ioc ioc=ip:8.8.8.8` без значения ключа.

## Ограничения и публикация

- Реальные ключи в разработке не использовались; адаптеры проверены контрактными тестами с моками.
  VT public: 4 запроса/мин, 500/сутки, некоммерческое/учебное использование.
- Без TShark PCAP даёт понятную диагностику, не прерывая EVE/IOC; для воспроизводимости — Docker.
- GeoLite2 не входит в репозиторий; укажите пути `--geoip-*`. Без координат маркеры не рисуются.
- Без профиля/инвентаря подсети `/24` помечаются как предполагаемые группы, роли — `generic host`;
  `confirmed_compromisation` не выставляется автоматически.
- В Git — только синтетические фикстуры (`examples/`, `reports/demo/`). Реальные логи, дампы,
  ключи и отчёты из `workspace/` не публикуются.

Дополнительно: [архитектура](docs/architecture.md) · [модель риска](docs/risk-model.md) ·
[возможности API](docs/api-capabilities.md) · [приёмка](docs/acceptance.md) ·
[веб и бинарник](docs/web-and-binary.md) · [гайд отчёта по меню и скриншотов](docs/report-guide.md) ·
[третьи компоненты](THIRD_PARTY_NOTICES.md).

## Участие и лицензия

Идей и исправлений — по [CONTRIBUTING.md](CONTRIBUTING.md). Уязвимости — по [SECURITY.md](SECURITY.md)
(не публичный issue). Проект — MIT; изменения фиксируются в [CHANGELOG.md](CHANGELOG.md).
