# Threat Monitor & Hunter (TMH)

**Версия:** 1.1.0 (соответствует ТЗ `TMH_TZ_v1.1.md`) · **Лицензия:** MIT · **Python:** 3.12+

Автономный инструмент Blue Team / SOC для **пассивного** анализа журналов Suricata EVE, сетевых дампов PCAP/PCAPNG (через TShark) и логов Zeek, обогащения IOC сведениями из шести Threat Intelligence API, корреляции, оценки приоритета расследования, имитационного реагирования, построения сетевой топологии, географической карты и временной реконструкции событий.

Основной интерфейс — **CLI**, основной результат — **локальный автономный интерактивный HTML-отчёт** (работает из `file://` без сервера и сети), а также `CSV`, `JSON`, `PNG`, `SVG`, `draw.io` и `GIF`.

> **Границы безопасности:** TMH не сканирует сети, не захватывает живой трафик, не изменяет Firewall/ACL/EDR, не выполняет удалённые команды, не скачивает вредоносные образцы и не посещает исследуемые URL. Блокировка и карантин всегда являются **имитацией**. Risk Score — учебный приоритет расследования, **не CVSS** и не доказательство компрометации.

## Как это выглядит

Локальный веб-интерфейс (`python main.py --web`) — три шага, DEMO без сети и анализ своих файлов. Карточки и таблицы перестраиваются по ширине окна.

![Веб-интерфейс TMH](docs/screenshots/web-ui.png)

Автономный HTML-отчёт (`reports/demo/report.html`) открывается из файла, без сервера.

![Обзор DEMO-отчёта](docs/screenshots/report-overview.png)

Графики, которые преподаватель проверяет в ДЗ:

| Топ-5 IOC | Уровни риска |
|---|---|
| ![Топ IOC](docs/screenshots/chart-top-iocs.png) | ![Уровни риска](docs/screenshots/chart-risk-levels.png) |

### Консольный клиент

Три сценария `--client`: статус окружения, DEMO-разбор и список сохранённых отчётов. Вывод содержит только абстрактный `session=local`, без абсолютных путей и без ключей.

| Статус окружения | DEMO-разбор |
|---|---|
| ![TMH: статус консольного клиента](docs/screenshots/console-status.png) | ![TMH: демо-разбор консольного клиента](docs/screenshots/console-demo.png) |

| Список отчётов (пусто) | Список отчётов после DEMO |
|---|---|
| ![Консоль: отчётов нет](docs/screenshots/console-reports.png) | ![Консоль: сохранённые отчёты](docs/screenshots/console-reports-demo.png) |

Полный пример вывода DEMO — в разделе [«Ожидаемые результаты синтетического DEMO»](#5-ожидаемые-результаты-синтетического-demo); итоги по кейсу и таблица IOC показываются и в CLI, и в HTML-отчёте.

---

## 1. Быстрый запуск без ключей (DEMO)

### Вариант A: Python (Linux / macOS / Windows)

Требуется Python 3.12 или новее. Для анализа собственных PCAP на хосте дополнительно нужен установленный [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) (в Docker он уже включён).

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt      # для разработки: pip install -r requirements-dev.txt

# Помощь по всем командам и флагам
python main.py --help

# Базовый DEMO (P0: Suricata EVE + VirusTotal fixture, baseline_v1, ~14 с без GIF/3D)
python main.py --demo

# Полный DEMO (все 6 TI fixture, топология, 2D/3D карты, replay, GIF, draw.io + ручной IOC)
python main.py --demo --full --ioc-file examples/ioc.txt

# Полный DEMO с многофакторной моделью multi_v1 (явный выбор модели)
python main.py --demo --full --risk-model multi_v1 --ioc-file examples/ioc.txt
```

### Вариант B: Docker Compose

Подготовка каталогов (один раз):

```bash
cp .env.example .env
mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports
# Linux: чтобы контейнерный пользователь UID 10001 мог писать результаты:
sudo chown -R 10001:10001 workspace
docker compose build
```

Запуск:

```bash
# Автономный DEMO в изолированном контейнере без сети (network_mode: none, read-only root, non-root)
docker compose run --rm threat-monitor-offline --demo --full --output /workspace/reports/demo

# Интерактивная настройка профиля инфраструктуры
docker compose run --rm threat-monitor-offline --setup

# OFFLINE-анализ собственного PCAP без сети
docker compose run --rm threat-monitor-offline --offline --pcap /workspace/input/capture.pcapng --topology --timeline --timelapse
```

После выполнения откройте `workspace/reports/demo/report.html` в браузере. Готовый безопасный образец отчёта также находится в каталоге [`reports/demo/`](reports/demo/report.html).

---

## 1.1. Запуск одним бинарником и через Web (расширение за рамками ТЗ)

Для эксплуатации на хосте без установки Python предусмотрены автономный бинарник и локальный веб-интерфейс (опциональный режим `--web`; в базовом ТЗ v1.1 постоянный веб-сервис не входил):

```bash
# Сборка одного бинарника dist/tmh (требуются binutils и libpython3.13)
./scripts/build_binary.sh

# Установка в рабочий каталог /opt/work
sudo mkdir -p /opt/work
sudo cp dist/tmh run.sh /opt/work/
cd /opt/work
./run.sh                       # запускает Web на http://127.0.0.1:8080/?token=...
./run.sh --console             # интерактивный консольный клиент (меню в терминале)
./run.sh --client status       # статус окружения и настроенных ключей
./run.sh --client demo --full  # DEMO из консоли с таблицей рисков и ссылкой на HTML
./run.sh --client reports      # список сохранённых отчётов
./run.sh --demo --full         # или обычный CLI-запуск из /opt/work
```

Консольный клиент умеет также управлять **запущенным веб-сервером** из терминала через его API:
```bash
export TMH_WEB_TOKEN='<токен_из_ссылки_веб-сервера>'
./tmh --client status  --server http://127.0.0.1:8080
./tmh --client demo --full --server http://127.0.0.1:8080
./tmh --client reports --server http://127.0.0.1:8080
./tmh --console --server http://127.0.0.1:8080   # интерактивное меню поверх Web API
```

Рабочий каталог берётся из текущего каталога (`$PWD`, например `/opt/work`) или `--workdir`; входы, кэш и отчёты хранятся в `<workdir>/workspace/`. Подробности, меры безопасности веб-режима и пример systemd unit — в [`docs/web-and-binary.md`](docs/web-and-binary.md).

---

## 2. Режимы работы и примеры CLI

| Режим | Сеть | Назначение |
|---|---|---|
| `--demo` | **Полностью отключена** (включая DNS) | Фиксированные синтетические логи и ответы всех 6 API, геолокация помечена `DEMO`, Telegram только имитируется |
| `--offline` | **Полностью отключена** | Анализ собственных EVE/PCAP/Zeek/IOC без обращения к внешним API |
| `--live` | Только разрешённые HTTPS API-хосты | Реальные запросы к TI по утверждённым IOC из `--allowlist` в рамках квот и бюджета |

Запуск без аргументов выводит справку и не выполняет сетевых запросов.

```bash
# LIVE-анализ EVE по allowlist (ключи читаются только из .env / окружения, никогда из CLI)
python main.py --live --logs workspace/input/eve.json --allowlist workspace/profiles/approved_iocs.txt --format both

# LIVE-анализ PCAP с топологией и хронологией
python main.py --live --pcap workspace/input/capture.pcapng --allowlist workspace/profiles/approved_iocs.txt --topology --timeline

# Ручной --ioc сам разрешает lookup только этого канонического IOC
python main.py --live --ioc 8.8.8.8 --deep

# Файл ручных IOC требует явного флага --allow-manual-file
python main.py --live --ioc-file workspace/input/ioc.txt --allow-manual-file

# OFFLINE-анализ EVE + Zeek + инвентаризации
python main.py --offline --logs workspace/input/eve.json --zeek-dir examples/zeek --inventory examples/inventory.json

# Настройка порогов риска и отключение профиля
python main.py --demo --no-profile --high-risk 50 --critical-risk 75

# LIVE с уведомлением Telegram (требуется --notify и TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)
python main.py --live --logs workspace/input/eve.json --allowlist workspace/profiles/approved_iocs.txt --notify
```

**Дополнительные флаги:** `--config`, `--output`, `--profile`, `--no-profile`, `--inventory`, `--zeek-dir`, `--window-minutes`, `--dns-threshold`, `--medium-risk`, `--high-risk`, `--critical-risk`, `--risk-model`, `--max-indicators`, `--providers`, `--deep`, `--topology`, `--timeline`, `--timelapse`, `--geo`, `--full`, `--interactive`, `--allow-manual-file`, `--allow-full-urls`, `--allow-file-hashes`, `--geoip-city`, `--geoip-country`, `--geoip-asn`, `--log-level`, `--version`.

**Коды возврата:**
- `0` — обязательные артефакты сформированы; частичная полнота (`manifest.status=partial`) не меняет код 0, но `status=failed` с кодом 0 недопустим;
- `1` — непредвиденный внутренний сбой;
- `2` — ошибка аргументов или конфигурации (включая `--live` без источника разрешения IOC — сеть не открывается, каталог кейса не создаётся);
- `3` — нет пригодных входных данных или не сформирован обязательный отчёт (при этом сохраняется диагностический `manifest.json`).

---

## 3. Конфигурация, секреты и безопасный LIVE

### Файлы настроек

1. **`config.json`** — только несекретные параметры (окна детекции, пороги риска, модель, лимиты HTTP, TTL кэша, политика передачи).
2. **`.env`** — секреты (создаётся из `.env.example`, исключён из Git и Docker build context):
   ```dotenv
   VT_API_KEY=your_virustotal_key
   URLSCAN_API_KEY=
   OPENTIP_API_KEY=
   HYBRID_API_KEY=
   OTX_API_KEY=
   THREATFOX_AUTH_KEY=
   TELEGRAM_BOT_TOKEN=
   TELEGRAM_CHAT_ID=
   ```
3. **Переменные окружения `TMH_*`** (например `TMH_RISK_MODEL`, `TMH_HIGH_RISK`, `TMH_MAX_REQUESTS_PER_RUN`) и **CLI-флаги**.
4. Приоритет: встроенные безопасные значения < `config.json` < `TMH_*` < CLI. Значения секретов не печатаются в консоль и `monitoring.log` даже в режиме `DEBUG`.

### Политика передачи наружу (SEC-02, deny by default)

Флаг `--live` включает только возможность сети, но **не** список IOC. Без источника разрешения `--live` завершается с **кодом 2** до открытия сети и записи файлов. Источники разрешения:
1. Непустой `--allowlist` (файл `workspace/profiles/approved_iocs.txt`):
   ```text
   # Разрешённые публичные IP, сети и домены
   8.8.8.8
   1.1.1.0/24
   example.com
   ```
2. Один или несколько `--ioc VALUE` — разрешают lookup только этих канонических IOC.
3. `--ioc-file` **вместе с `--allow-manual-file`**.
4. Если `--allowlist` указан одновременно с `--ioc` / `--allow-manual-file`, пересечение **сужает**, а не расширяет набор разрешённых IOC.

Правила защиты:
- Всегда блокируются (даже если внесены в allowlist): RFC1918, loopback, link-local, multicast, unspecified, reserved, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), документационные диапазоны, внутренние CIDR и суффиксы из профиля, однометочные и служебные домены (`.local`, `.internal` и т. п.).
- Полный URL по умолчанию заменяется на lookup только его хоста (`coarser_match=host_only_lookup`); передача полного URL включается `privacy.allow_full_urls=true` или `--allow-full-urls`.
- Передача хешей файлов по умолчанию запрещена (`privacy.allow_file_hashes=false`); включается `--allow-file-hashes`.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) канонизируется в один IPv4 IOC `a.b.c.d`. Межисточниковая корреляция потоков использует Community ID v1 (seed 0) с сохранением входного ID.
- HTTP-клиент проверяет TLS, блокирует редиректы на произвольные хосты, ограничивает ответ 5 MiB и ведёт бюджет (100 запросов/запуск). Общий бюджет **не отменяет** per-provider pacing: у VirusTotal public выдерживается интервал 15 с (4/мин) на **каждый** запрос, включая `--deep`, и суточный лимит 500. При 429 учитываются `Retry-After` / `X-Rate-Limit-Reset`: если ожидание >30 с (`http.max_retry_wait_seconds`), провайдер останавливается до конца запуска.

---

## 4. Модели риска, полнота данных и реагирование

Подробное описание формул: [`docs/risk-model.md`](docs/risk-model.md).

- **`baseline_v1` (по умолчанию):** `R = clamp(min(4N,40) + S0 + min(8M+4P,40), 0, 100)`. Позволяет продемонстрировать все 4 уровня на Suricata + VirusTotal.
- **`multi_v1` (явный выбор `--risk-model multi_v1`):** `R = clamp(L + V + K + U + H, 0, 100)`, где `L = min(2N,20)+S` (макс 30), `V = min(5M+2P,25)` (макс 25), `K` — зона OpenTIP по типу объекта (для хешей Orange=0/unknown), `U` — urlscan (до 10, только при `allow_full_urls`), `H` — Hybrid Analysis (до 15, только для хешей при `allow_file_hashes`). При дефолтной политике U и H **не applicable** для IP/доменов, максимум `multi_v1` = L+V+K = **75**. OTX и ThreatFox дают контекст, но не увеличивают score v1. Баллы двух моделей нельзя сравнивать как единую шкалу.
- **Уровни по умолчанию:** `0–19 low`, `20–49 medium`, `50–74 high`, `75–100 critical`.
- **Состояние оценки (`assessment_state`):**
  - `complete` — все применимые scoring-источники дали содержательный результат, есть локальные наблюдения, нет stale-данных;
  - `preliminary` — не хватает части источников, есть stale-кэш или ручной IOC без локальных наблюдений (`no_local_evidence`);
  - `insufficient` — нет содержательных наблюдений и вердиктов: принудительно `score=0 / low` с пометкой «не оценено достоверно» (ноль **не означает безопасность**).

### Реагирование (только имитация изменения состояния)

| Уровень | Действия |
|---|---|
| `low` | Запись в отчёт и журнал; при `insufficient` — предупреждение о нехватке данных |
| `medium` | Запись + предупреждение в консоли |
| `high` | Предупреждение + уведомление Telegram (если разрешено `--notify` и `telegram_enabled`) |
| `critical` | Имитация блокировки IP/домена/URL или карантина хеша (`simulated=true`) + уведомление (если разрешено) |

Для `manual`/`related` IOC вместо блокировки формируется рекомендация аналитику. Telegram-уведомления дедуплицируются по `(case_id, ioc_id)`, содержат обезличенный defanged IOC и не отправляются в DEMO/OFFLINE.

---

## 5. Ожидаемые результаты синтетического DEMO

Сценарий: `192.168.8.0/24` (WS-01 Windows, linux-01), `192.168.10.0/24` (dc-01 AD/DNS/SMB). Нормальная активность → обращения к учебным IOC из documentation ranges → всплеск DNS → последующие SSH и SMB соединения. В `examples/eve.json` намеренно добавлена одна повреждённая строка (строка 76) для демонстрации устойчивости парсера.

Команда проверки:

```bash
python main.py --demo --full --ioc-file examples/ioc.txt --output /tmp/tmh_check
```

| IOC | События | Ожидаемый `baseline_v1` (по умолчанию) | Ожидаемый `multi_v1` | Состояние | Ключевые действия |
|---|---|---:|---:|---|---|
| `ip:203.0.113.10` | 12 alert (sev 1), VT 8/0, K=Red, U=malicious | **100 critical** (1/1) | **85 critical** (3/3; H только для хешей) | `complete` | `simulate_block`, `notify` (simulated в DEMO) |
| `ip:198.51.100.20` | 8 alert (sev 1), VT 2/0, K=Red | **68 high** (1/1) | **56 high** (3/3) | `complete` | `console_warning`, `notify` (simulated) |
| `ip:198.51.100.44` | 5 alert (sev 2), VT 1/0, K=Yellow | **38 medium** (1/1) | **25 medium** (3/3) | `complete` | `console_warning` |
| `domain:update-sync.example.com` | 35 DNS-запросов за 17.5 с (2 дубля и 3 ответа проигнорированы → 1 аномалия), VT 0/0, K=Green | **4 low** (1/1) | **2 low** (3/3) | `complete` | `log` |
| `sha256:e3b0c44…b855` | fileinfo из потока C2, VT 4/0, K=Red, H=malicious | **32 medium** (1/1) | **55 high** (3/3) | `complete` | `log` / `console_warning` |
| `ip:192.0.2.50` (из `examples/ioc.txt`) | Ручной IOC, локального трафика нет, все API `timeout` | **0 low** (0/1) | **0 low** (0/3) | `insufficient` | `manual_review`, без выдуманных узлов и дуг |

Все четыре уровня риска наглядно показаны на `charts/risk_levels.png`, а топ-5 активных IOC — на `charts/top_indicators.png`. В базовом режиме `--demo` без `--full` тяжёлые GIF/3D/карты пропускаются (`status=skipped` в `manifest.json`), что укладывается в норму NFR-04 ≤30 с (~14 с).

---

## 6. Комплект отчётов

По умолчанию результаты пишутся в `workspace/reports/<case_id>/<run_id>/` (атомарная запись, `manifest.json` создаётся последним и содержит размер и SHA256 каждого файла):

```text
├── manifest.json / monitoring.log
├── report.json / report.csv / report.html / analyst_report.md
├── hunting_recommendations.md
├── charts/{top_indicators,risk_levels,sources,correlation}.png
├── intelligence/{ioc_details,sightings,relationships}.json / references.md / ioc_graph.{html,png}
├── network/{hosts,connections}.csv / topology.json / network.{html,svg,drawio} / threat_map.png
├── geo/{global_map.html,global_map.png,globe.html,global_timelapse.gif}
├── timeline/{events.csv,events.json,timeline.html,timelapse.gif,activity_heatmap.png,activity_timeline.png}
├── ioc/{ip,domains,urls,hashes}.txt / indicators.json
└── assets/                       # локальные CSS/JS/карта Natural Earth
```

HTML-отчёт содержит 13 разделов (Overview, IOC Explorer, Threat Intelligence, Relationships, Network Topology, Threat Map, Global IOC Map, Timeline & Replay, Threat Hunting, Response, Data Sources & Coverage, Evidence & Limitations, Export), тёмную/светлую темы, клавиатурную навигацию и не выполняет фоновых сетевых запросов (`Content-Security-Policy: connect-src 'none'`).

---

## 7. Задание повышенной сложности

### Блок А: корреляция, многофакторный риск, уровни и реагирование

- **Корреляция по IOC:** группировка по каноническому ключу `type:value` в явно заданном временном окне (`tmh/domain/correlation.py`). Направление alert определяется относительно профиля (`BoundaryResolver`), внутренний узел сохраняется отдельно от внешней стороны.
- **Формулы:** `baseline_v1` и `multi_v1` реализованы в `tmh/domain/risk.py`, документированы в `docs/risk-model.md`.
- **4 уровня и разные реакции:** `tmh/domain/response.py` (`log` / `console_warning` / `notify` / `simulate_block` / `simulate_quarantine` / `manual_review`).
- **Риск в отчёте:** `risk_score`, `risk_level`, `assessment_state`, `model_version`, `coverage` присутствуют в `report.csv`, `report.json` и HTML.
- **Второй PNG:** `charts/risk_levels.png` (все 4 уровня, включая нулевые столбцы, и счётчики `complete`/`preliminary`/`insufficient`).
- **Проверка тестами:** `tests/unit/test_risk.py`, `tests/unit/test_detection.py`, `tests/integration/test_cli_demo.py`.

### Блок Б: внешние настройки, CLI, устойчивость к отказам, logging и тесты

- **Внешние настройки:** `config.json` + `.env` + `TMH_*` + CLI (`tmh/settings.py`), секреты в `.env.example` представлены только именами.
- **CLI argparse:** взаимоисключающие режимы, все флаги из ТЗ, коды выхода 0/1/2/3 (`tmh/cli.py`).
- **Graceful degradation:** отсутствие ключа (`missing_key`), 401/403 (`auth_error`, без повторов), 429 (`rate_limited`, уважение `Retry-After`, остановка провайдера до конца запуска при долгом ожидании), timeout/5xx (не более 1 повтора), битый JSON (`invalid_response`), повреждённые строки EVE (пропуск с номером строки), отсутствие TShark/GeoIP или сбой опционального рендерера (обязательные отчёты сохраняются, `manifest.status=partial`).
- **Logging:** UTC-метки, уровни INFO/WARNING/ERROR, коды событий, фильтр `SecretRedactor`, вывод в консоль и `monitoring.log` (`tmh/logging_config.py`).
- **Тесты и CI:** 113 автоматических тестов без обращения к Интернету (`tests/`), включая AT-31/AT-32 из ТЗ v1.1, workflow `.github/workflows/ci.yml`.

---

## 8. Тестирование и качество кода

```bash
pip install -r requirements-dev.txt

# Все тесты
python -m pytest -v

# Покрытие (цель: >=70% проекта, >=80% domain/application)
python -m pytest --cov=tmh --cov-report=term-missing

# Линтинг, форматирование и типизация
ruff check tmh tests examples
ruff format --check tmh tests examples
mypy tmh/domain tmh/application tmh/settings.py    # или mypy tmh для всего пакета

# Аудит зависимостей
pip-audit -r requirements.txt
```

Текущее состояние: **113 тестов**, общее покрытие **>84%**, `ruff` и `mypy` — без замечаний.

---

## 9. Карта критериев домашней работы (10 баллов)

| Критерий | Реализация | Доказательство в репозитории | Баллы |
|---|---|---|---:|
| Два источника (EVE + VirusTotal) | `tmh/adapters/sources/eve.py`, `tmh/adapters/providers/virustotal.py` | `monitoring.log`, `report.json` (`providers.virustotal`), `docs/api-capabilities.md` | 1 |
| Анализ (агрегация alert, подозрительный DNS, нормализация) | `tmh/domain/detection.py`, `tmh/domain/validation.py` | CLI-вывод, `report.json`, `tests/unit/test_detection.py`, `test_validation.py` | 2 |
| Реагирование (консоль, имитация блокировки, Telegram) | `tmh/domain/response.py`, `tmh/adapters/telegram.py` | `report.json` (`actions`), `notification_status`, `tests/unit/test_security.py`, `test_cli_demo.py` | 2 |
| Отчёт CSV и JSON | `tmh/reporting/tables.py` | `reports/demo/report.csv`, `reports/demo/report.json` | 1 |
| График топ-5 IOC | `tmh/reporting/charts.py::plot_top_indicators` | `reports/demo/charts/top_indicators.png` | 1 |
| Описание README | Этот файл | `README.md` | 1 |
| Блок А (корреляция, формулы, 4 уровня, реакции, 2-й PNG) | `tmh/domain/correlation.py`, `risk.py`, `response.py` | `reports/demo/charts/risk_levels.png`, `tests/unit/test_risk.py`, раздел 7 | 1 |
| Блок Б (настройки, argparse, ошибки, logging, >=3 тестов) | `config.json`, `.env.example`, `tmh/cli.py`, `tmh/logging_config.py` | `tests/` (113 тестов), `.github/workflows/ci.yml`, раздел 7 | 1 |
| **Итого** | | | **10** |

---

## 10. Как преподавателю подтвердить реальный LIVE-запрос без раскрытия ключей

1. Создайте локальный `.env` из `.env.example` и внесите `VT_API_KEY` (ключ не попадёт в Git благодаря `.gitignore`).
2. Создайте `workspace/profiles/approved_iocs.txt` с одним публичным адресом, например:
   ```text
   8.8.8.8
   ```
3. Выполните команду:
   ```bash
   python main.py --live --ioc 8.8.8.8 --allowlist workspace/profiles/approved_iocs.txt --providers virustotal --output /tmp/tmh_live_vt
   ```
4. Проверьте в `/tmp/tmh_live_vt/manifest.json` и `report.json`:
   - `mode == "live"`;
   - `providers[0].provider == "virustotal"`, `status == "ok"` (или `not_found` для неизвестного API адреса), `cache_state == "miss"`;
   - в `monitoring.log` есть запись `enrichment_ioc ioc=ip:8.8.8.8 statuses={'virustotal': 'ok'}` без значения ключа.
5. Для проверки Telegram добавьте в `.env` `TELEGRAM_BOT_TOKEN` и `TELEGRAM_CHAT_ID` своего тестового бота и запустите команду с `--notify`. Успешная отправка фиксируется как `notification_status="sent"` и `status="executed"` в `report.json` (в DEMO всегда `simulated`).

---

## 11. Ограничения и правила публикации

- **LIVE-проверка API:** в среде разработки реальные ключи не использовались; все шесть адаптеров проверены контрактными тестами с моками. Для VirusTotal public API действуют лимиты 4 запроса/мин и 500 запросов/сутки, а также ограничение некоммерческого/учебного использования.
- **PCAP:** на хосте без TShark анализ PCAP завершается понятной диагностикой, не прерывая обработку EVE/IOC. Используйте Docker для воспроизводимого разбора PCAP.
- **GeoIP:** базы MaxMind GeoLite2 не входят в репозиторий и образ. Укажите пути `--geoip-city` / `--geoip-country` / `--geoip-asn`. При отсутствии координат маркеры не рисуются, случайные координаты в LIVE/OFFLINE запрещены.
- **Эвристика топологии:** без профиля/инвентаризации подсети `/24` подписываются как «предполагаемая группа», роли узлов — `generic host`. Статус `confirmed_compromise` не выставляется автоматически.
- **Публикация:** в Git разрешено выкладывать только синтетические фикстуры (`examples/`, `reports/demo/`). Реальные логи, PCAP, ключи, `.env`, профили и отчёты из `workspace/` публиковать запрещено.

Дополнительная документация: [`docs/architecture.md`](docs/architecture.md) · [`docs/risk-model.md`](docs/risk-model.md) · [`docs/api-capabilities.md`](docs/api-capabilities.md) · [`docs/acceptance.md`](docs/acceptance.md) · [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
