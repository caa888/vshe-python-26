# Threat Monitor & Hunter (TMH)

**Версия:** 1.1.0 · **Лицензия:** MIT · **Python:** 3.12+ · **ТЗ:** `TMH_TZ_v1.1.md`

TMH — локальный инструмент для специалистов Blue Team / SOC. Он выполняет пассивный разбор журналов Suricata EVE, сетевых дампов PCAP/PCAPNG (через TShark) и логов Zeek, выявляет подозрительные индикаторы компрометации (IOC) и уязвимости (CVE), обогащает их сведениями из внешних Threat Intelligence API (включая Vulners), рассчитывает приоритет расследования и формирует отчёт. Сеть не сканируется, живой трафик не захватывается, а блокировка в отчёте является имитацией.

Основные интерфейсы — CLI, интерактивный HTML-отчёт (открывается из файла без сервера), опциональный локальный веб-интерфейс и консольный клиент.

> **Границы применения:** TMH не выполняет активное сканирование, не изменяет Firewall/ACL/EDR, не запускает удалённые команды, не скачивает вредоносные образцы и не посещает исследуемые URL.
> Risk Score — учебный приоритет расследования, **не CVSS** и не доказательство компрометации.

## Быстрая проверка по ТЗ (одна команда)

Базовый сценарий задания запускается одной командой и **не требует интернета, ключей API, Docker или tshark**:

```bash
pip install -r requirements.txt
python main.py --demo
```

Команда читает синтетические логи Suricata EVE, проверяет IOC через фикстуры VirusTotal и CVE через Vulners, рассчитывает Risk Score, имитирует реагирование и сохраняет готовый результат в `workspace/reports/<case>/<run>/`:

- `report.json` и `report.csv` — отчёт с оценкой и уровнем риска каждой угрозы;
- `charts/top_indicators.png` — график топ-5 подозрительных IOC;
- `charts/risk_levels.png` — график распределения угроз по уровням риска (блок А);
- `report.html` — автономный отчёт, который открывается в браузере прямо из файла.

Веб-интерфейс (`./run.py`), Docker, PCAP/Zeek, GeoIP и 3D-карты — **опциональные расширения**, для выполнения базового ТЗ и повышенной сложности они не нужны.

### Источники данных и соответствие ТЗ

ТЗ требует минимум **2 источника из 3** — в проекте поддерживаются **все три**:

1. **Логи Suricata EVE** (`examples/eve.json`, флаг `--logs`) — сетевые алерты, частые DNS-запросы и CVE из метаданных правил.
2. **API VirusTotal** (`VT_API_KEY`) — проверка репутации IP, доменов, URL и хешей файлов.
3. **API Vulners** (`VULNERS_API_KEY`) — поиск уязвимостей CVE и оценка опасности по CVSS-баллу (NVD/CNA), EPSS и CISA KEV.

**Почему добавлены другие TI-провайдеры (OpenTIP, Hybrid Analysis, urlscan.io, OTX, ThreatFox):** для базовой оценки они не обязательны и отключаются флагом `--providers virustotal,vulners`. Они используются в задании повышенной сложности (блок А) для перекрёстной корреляции нескольких независимых источников в модели `multi_v1`: один сервис может не знать IOC или ошибаться, а совпадение вердиктов повышает точность приоритета расследования. Все дополнительные адаптеры работают через бесплатные/публичные API и изолированы от доменной логики.

## Содержание

- [Быстрая проверка по ТЗ (одна команда)](#быстрая-проверка-по-тз-одна-команда)
- [Языки и инструменты](#языки-и-инструменты)
- [Структура репозитория](#структура-репозитория)
- [Быстрый старт](#быстрый-старт)
- [Fish](#fish)
- [Скриншоты веб-интерфейса и отчёта](#скриншоты-веб-интерфейса-и-отчёта)
- [Консольный режим и sampler](#консольный-режим-и-sampler)
- [DEMO с Python-образцом и Suricata](#demo-с-python-образцом-и-suricata)
- [Режимы и параметры CLI](#режимы-и-параметры-cli)
- [Конфигурация, allowlist и секреты](#конфигурация-allowlist-и-секреты)
- [Модели риска](#модели-риска)
- [Задание повышенной сложности](#задание-повышенной-сложности)
- [Что получится на DEMO](#что-получится-на-demo)
- [Отчёты](#отчёты)
- [Тесты и качество](#тесты-и-качество)
- [Проверка LIVE без раскрытия ключей](#проверка-live-без-раскрытия-ключей)
- [Ограничения и публикация](#ограничения-и-публикация)

## Языки и инструменты

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat&logo=docker&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat&logo=javascript&logoColor=black)

- **Python 3.12+** — основной код, Python-лаунчер `run.py`, анализ, модель риска, отчёты, CLI и веб-сервер.
- **Docker / Compose** — изолированный офлайн-режим и проверки в CI.
- **YAML / JSON / TOML** — конфигурация, профиль инфраструктуры и метаданные пакета (форматы конфигурации, не языки).
- **HTML / CSS / JavaScript + Jinja2** — автономный отчёт и веб-интерфейс (шаблоны и статика в `tmh/reporting/`).

## Структура репозитория

```text
.
├── main.py                 # точка входа CLI
├── run.py                  # Python-лаунчер: выбор окружения, workspace, --web по умолчанию
├── TMH_TZ_v1.1.md          # актуальное ТЗ (v1.0 сохранено для истории)
├── tmh/                    # основной пакет
│   ├── cli.py              # argparse, режимы, коды выхода
│   ├── console_client.py   # --client status/demo/reports, интерактивное меню
│   ├── console_tui.py      # псевдографика и sampler взвешенных выборов
│   ├── demo_malware.py     # синтетический Python-образец и проверка Suricata
│   ├── settings.py         # конфигурация и приоритет источников
│   ├── logging_config.py   # журналы UTC, фильтр секретов
│   ├── domain/             # предметная логика и модели (без сетевых вызовов)
│   │   ├── detection.py    # агрегация событий, аномалии DNS
│   │   ├── correlation.py  # группировка по IOC
│   │   ├── risk.py         # baseline_v1 / multi_v1, уровни, состояния
│   │   ├── response.py     # имитация реагирования
│   │   ├── privacy.py      # политика внешней передачи (SEC-02)
│   │   └── models.py       # сущности и сериализация
│   ├── adapters/           # источники и внешние API
│   │   ├── sources/        # eve, pcap (TShark), zeek, manual, inventory
│   │   └── providers/      # virustotal, urlscan, otx, opentip, hybrid, threatfox, vulners
│   ├── application/        # оркестрация пайплайна и порты
│   ├── reporting/          # отчёты, графики, экспорт, шаблоны и статика
│   ├── network/            # топология, связи, хронология
│   ├── hunting/            # профиль, анкета, рекомендации
│   └── web/                # локальный веб-сервер и страница
├── examples/               # синтетические фикстуры (EVE, PCAP, Zeek, IOC, инвентаризация)
├── tests/                  # модульные и интеграционные тесты (без внешней сети)
├── docs/                   # ТЗ, архитектура, модель риска, API, приёмка, гайд отчёта, скриншоты
├── config.json             # несекретные настройки
├── .env.example            # имена переменных без значений
├── Dockerfile / compose.yaml
├── CONTRIBUTING.md / SECURITY.md / CHANGELOG.md / THIRD_PARTY_NOTICES.md
└── .github/                # CI и шаблоны issue/PR
```

Слой `tmh/domain` не выполняет сетевых вызовов, а `tmh/adapters` изолируют работу с источниками и внешними API. Это позволяет тестировать логику с моками и не зависеть от квот сервисов.

## Быстрый старт

### Python

```bash
python -m venv .venv
source .venv/bin/activate            # bash/zsh; Windows: .venv\Scripts\activate
pip install -r requirements.txt

python main.py --demo                # синтетические данные, ~14 с, без GIF и 3D
python main.py --demo --full --ioc-file examples/ioc.txt
```

### Fish

Файл `.venv/bin/activate` — скрипт bash. В fish команда `source .venv/bin/activate` останавливается на `case` (`'case' builtin not inside of switch block`). Для fish есть отдельный скрипт:

```fish
python -m venv .venv
source .venv/bin/activate.fish
pip install -r requirements.txt
```

Проверка, что активировано именно это окружение:

```fish
echo $VIRTUAL_ENV
which python
python -c 'import sys, tmh; print(sys.executable); print(tmh.__file__)'
```

Ожидается `VIRTUAL_ENV` с путём `.../vshe-python-26/.venv`, `which python` — `.venv/bin/python`, а импорт `tmh` — файл `tmh/__init__.py` из репозитория. Выход из окружения: `deactivate`. Дальше те же команды, что и в bash: `python main.py --demo` и `./run.py`.

Отчёт сохраняется в `workspace/reports/<case>/<run>/report.html` — откройте этот файл в браузере.

Для разбора PCAP на хосте требуется установленный `tshark`. В Docker-образе он уже есть.

> **Примечание: установка зависимостей через SOCKS-прокси (`socks5://` / `socks5h://`)**
>
> Если в окружении заданы `http_proxy`/`https_proxy`/`ALL_PROXY` со схемой `socks5h://`, возможны три ситуации:
> 1. **`OSError: Missing dependencies for SOCKS support` в новом `.venv`.** `pip` не может скачать пакеты через SOCKS без `PySocks`, которого ещё нет в чистом окружении. Поставьте `PySocks` напрямую (в обход прокси) один раз, затем продолжите обычную установку:
>    ```bash
>    env -u http_proxy -u https_proxy -u ALL_PROXY pip install PySocks==1.7.1
>    pip install -r requirements-dev.txt
>    ```
>    Если прокси для PyPI не нужен, можно сразу выполнить `env -u http_proxy -u https_proxy -u ALL_PROXY pip install -r requirements-dev.txt`.
> 2. **`TypeError: PoolKey.__new__() got an unexpected keyword argument 'key_proxy_ssl_context'` в `pip 26.3.1`.** Конфликт включённого по умолчанию бэкенда `truststore` с SOCKS-прокси. Отключите его на время установки: `export PIP_USE_DEPRECATED=legacy-certs` (или добавляйте флаг `--use-deprecated=legacy-certs` к команде `pip install`), либо закрепите версию `pip==26.2.2`.
> 3. **`WARNING: Ignoring incompletely removed distribution ~umpy-...dist-info`.** Остатки прерванной установки в уже существующем `.venv` (`python -m venv .venv` поверх старой папки её не очищает). Для чистого окружения пересоздайте его: `rm -rf .venv && python -m venv .venv`.

### Docker

```bash
cp .env.example .env                 # при необходимости заполните ключи
mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports
docker compose build
docker compose run --rm threat-monitor-offline
```

Контейнер работает без сети (`network_mode: none`), с read-only корневой ФС и от непривилегированного пользователя. Отчёт: `workspace/reports/demo/report.html`.

Проверка со встроенным Suricata внутри того же контейнера:

```bash
docker compose run --rm threat-monitor-malware
```

Образ `runtime` устанавливает Suricata из Debian bookworm-backports и запускает её локально внутри контейнера (без внешнего Docker-демона и `docker.sock`). Отчёт: `workspace/reports/demo-malware/report.html`.

В Docker-образе `run.py` не копируется: entrypoint — `python main.py`. Для веб-режима внутри контейнера используйте `python main.py --web --workdir /workspace`; для локального веб-запуска на хосте — `./run.py` (он выбирает Python-окружение).

### Порядок запуска: веб, консоль, Docker

Все команды ниже — из корня репозитория. В репозитории нет собранного бинарника и не требуется его сборка: `run.py` запускает Python-код из репозитория или активное `.venv`.

| Команда | Что делает | Что использует |
|---|---|---|
| `./run.py` | веб-интерфейс, рабочий каталог — текущий (`$PWD` или `TMH_WORKDIR`) | Python-окружение с зависимостями |
| `python main.py --web` | то же, но с активированным venv и кодом из репозитория | `.venv` / системный Python с зависимостями |
| `./run.py --console` | интерактивное меню или разовые команды `--client ...` | то же Python-окружение |

1. **Веб (опционально, локально):** `./run.py` — без аргументов запускает веб. Первый вход показывает оверлей **Threat Monitor & Hunter** с описанием функционала и кнопкой «Начать, к работе»; после него доступна форма запуска. Альтернатива с активированным venv: `python main.py --web`. Откройте выведенную ссылку с токеном, пройдите онбординг и выберите задачу. Во время выполнения отображается матричная анимация; по завершении или ошибке она останавливается и открывается доступ к `report.html`.
2. **Консольный клиент:** `./run.py --console` для интерактивного меню или `./run.py --client status|reports|demo` для разовых команд. Для управления запущенным веб-сервером укажите `--server http://127.0.0.1:8080` и токен. Консольный клиент сам не открывает порт и не запускает веб-сервер; локальные и удалённые режимы используют один и тот же набор полей и правил валидации.
3. **Docker (one-shot):** `docker compose build`, затем `docker compose run --rm threat-monitor-offline` (базовый DEMO) или `docker compose run --rm threat-monitor-malware` (DEMO с Suricata внутри образа). Постоянный веб-сервер в Docker не запускается; веб-режим — опциональный флаг `--web` на хосте.

### Веб-интерфейс, валидация и Python-лаунчер

`run.py` — Python-лаунчер: создаёт workspace, выбирает подходящий Python (`.venv/bin/python`, затем `python3` с preflight `import tmh.cli`) и запускает CLI. `--web` включает локальный веб-сервер; `--console` — меню; без аргументов `run.py` открывает веб, а `python main.py` без аргументов печатает справку.

Веб-форма принимает EVE JSON, PCAP/PCAPNG, Zeek (набор логов) и список IOC. По умолчанию включён **пошаговый режим**: сначала выбирается сценарий (Тест/DEMO, Свои логи/OFFLINE или Проверка через API/LIVE), затем показываются только нужные для него поля — отдельно «Что проверить сейчас» (`--ioc`) и «Какие находки из логов разрешено отправлять в API» (`--allowlist`), а также статус наличия ключей в `.env`. Переключатель «Пошаговый режим» возвращает вид со всеми полями на одной странице. Перед запуском поля проверяются и на клиенте, и на сервере (`POST /api/validate`): некорректные IOC/пути, отсутствие входных данных и LIVE без allowlist отклоняются до запуска задачи. Подробности — в [`docs/web-and-launcher.md`](docs/web-and-launcher.md).

## Скриншоты веб-интерфейса и отчёта

Все скриншоты сделаны на синтетических данных (`--demo`), без реальных ключей и адресов инфраструктуры.

### Онбординг при первом входе

![Онбординг «Threat Monitor & Hunter»](docs/screenshots/web-onboarding.png)

### Основная форма запуска (шаг 1 — сценарий)

Выбор задачи: Тест (DEMO), Свои логи (OFFLINE) или Проверка через API (LIVE). Галочка «Пошаговый режим» переключает форму на классический вид со всеми полями.

![Основная форма веб-интерфейса](docs/screenshots/web-main.png)

### Шаг LIVE — выбор интеграций и параметров

Все 7 TI-провайдеров с чекбоксами и статусом ключей из `.env`, статус Telegram и раздельные поля «Что проверить сейчас» и «Какие находки из логов разрешено отправлять в API».

![Шаг LIVE с интеграциями](docs/screenshots/web-live-step.png)

### Индикатор выполнения задачи

Во время анализа отображается спокойный индикатор прогресса с текущим этапом (без декоративных анимаций); по завершении открывается доступ к `report.html` и дашборду.

### Раздел отчёта «Обзор»

Итоговый вердикт по кейсу, ключевые метрики, 4 этапа ТЗ, графики топ-5 IOC и уровней риска.

![Обзор кейса в HTML-отчёте](docs/screenshots/report-overview.png)

### Раздел отчёта «Провайдеры и Suricata»

Сводная таблица всех интеграций запуска (локальные источники, 7 TI-провайдеров и Telegram) со статусами и счётчиками.

![Провайдеры и Suricata в HTML-отчёте](docs/screenshots/web-report.png)

Подробное описание всех разделов отчёта — в [гайде по отчёту](docs/report-guide.md).

## Консольный режим и sampler

Интерактивное меню (`./run.py --console`) отображает рамки и индикаторы в терминале (с автоматическим переходом на ASCII, если кодировка не поддерживает Unicode). Пункт **6** запускает sampler — случайный выбор действий по весам: `status` (вес 5), `reports` (вес 3), а при флаге `--console-sampler-demo` добавляется быстрый `demo` (вес 2). Параметр `--console-sampler-seed` делает прогон воспроизводимым.

![Интерактивное меню TMH](docs/screenshots/console-tui.png)

```bash
./run.py --console --console-sampler 5
./run.py --console --console-sampler 20 --console-sampler-seed 42
./run.py --console --console-sampler 5 --console-sampler-demo
```

Без TTY интерактивное меню не блокируется: используйте `--console-sampler` напрямую или разовые команды `--client`.

## DEMO с Python-образцом и Suricata

Команда `./run.py --demo --demo-malware` генерирует синтетический Python-образец (безопасный маркер, который **не исполняется**), передаёт его через сгенерированный PCAP в Suricata и добавляет результат в отчёт: алерт, хеши SHA-256/MD5/SHA-1 файла и найденные IOC участвуют в оценке риска.

Порядок выбора детектора:
1. локальный бинарник `suricata`, если он установлен на хосте;
2. иначе Docker-образ `docker.io/jasonish/suricata:latest` (загружается только при явном запуске `--demo-malware`);
3. если недоступны оба варианта, команда завершается с кодом `2` и понятным сообщением.

```bash
./run.py --demo --demo-malware --risk-model baseline_v1 --format json --output out
```

В `report.json` раздел `malware_demo` содержит имя и хеши образца, статус Suricata и список алертов; находка по SHA-256 получает `alert_count=1` и ненулевой Risk Score. Это тестовый сигнал для проверки детектора и модели риска, а не реальное ВПО.

## Режимы и параметры CLI

| Режим | Сеть | Что делает |
|---|---|---|
| `--demo` | выключена | синтетические логи и фикстуры всех 7 API, Telegram только имитируется |
| `--offline` | выключена | разбор своих EVE/PCAP/Zeek/IOC без обращения к внешним API |
| `--live` | только разрешённые HTTPS-хосты | реальные запросы к TI API по allowlist или явно заданным IOC |

`python main.py` без аргументов печатает справку и не открывает сеть. Исключение — `./run.py` без аргументов: он запускает веб-интерфейс (см. выше).

Примеры:

```bash
# LIVE: только разрешённые IOC, ключи читаются из .env
python main.py --live --logs workspace/input/eve.json \
  --allowlist workspace/profiles/approved_iocs.txt --format both

# LIVE: PCAP с топологией и хронологией
python main.py --live --pcap workspace/input/capture.pcapng \
  --allowlist workspace/profiles/approved_iocs.txt --topology --timeline

# Ручной IOC: lookup только этого канонического значения
python main.py --live --ioc 8.8.8.8 --deep

# Проверка уязвимости CVE через Vulners (CVSS, EPSS, CISA KEV, AI-скор)
python main.py --live --ioc CVE-2026-3909 --providers vulners

# OFFLINE: EVE + Zeek + инвентаризация
python main.py --offline --logs workspace/input/eve.json \
  --zeek-dir examples/zeek --inventory examples/inventory.json
```

Основные флаги: `--config`, `--workdir`, `--output`, `--profile` / `--no-profile`, `--inventory`, `--zeek-dir`, `--window-minutes`, `--dns-threshold`, пороги риска, `--risk-model`, `--max-indicators`, `--providers`, `--deep`, `--related-pass`, `--topology`, `--timeline`, `--timelapse`, `--geo`, `--full`, `--interactive`, `--allow-manual-file`, `--allow-full-urls`, `--allow-file-hashes` / `--deny-file-hashes`, `--notify` / `--notify-all`, `--log-level`, `--version`.

Флаг `--related-pass` включает второй, конечный проход по связанным IOC, полученным в ответах обогащения. Флаги `--deep` / `--full` увеличивают число получаемых связей, но `--related-pass` может сработать и без них, если провайдер вернул связи в базовом ответе. Повторный проход выполняется только в режиме `LIVE`, проверяет ту же политику, allowlist и бюджет, ограничен параметром `enrichment.related_pass_limit` (по умолчанию 20) и добавляет находки с origin `related`. Дубли не создаются: совпадения с уже существующими находками объединяются. Подробности и счётчики `enrichment.related_pass` — в [гайде по отчёту](docs/report-guide.md).

**Коды выхода:**

- `0` — обязательные артефакты сформированы (частичная полнота `partial` не меняет код `0`);
- `1` — непредвиденный внутренний сбой;
- `2` — ошибка аргументов или конфигурации, включая `--live` без источника разрешения (сеть не открывается);
- `3` — нет пригодных входных данных или не сформирован обязательный отчёт (диагностический манифест сохраняется).

## Конфигурация, allowlist и секреты

Приоритет настроек: встроенные безопасные значения < `config.json` < переменные `TMH_*` < CLI.

- `config.json` — окна анализа, пороги риска, модель, лимиты HTTP, TTL кэша и политика передачи. Если `--config` не указан и файла `config.json` в рабочем каталоге нет, применяются встроенные значения по умолчанию.
- `.env` — секреты (создаётся из `.env.example`, исключён из Git): `VT_API_KEY`, `URLSCAN_API_KEY`, `OPENTIP_API_KEY`, `HYBRID_API_KEY`, `OTX_API_KEY`, `THREATFOX_AUTH_KEY`, `VULNERS_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
- Значения секретов не печатаются в консоль и `monitoring.log` даже при уровне `DEBUG`.

### Правила разрешения в LIVE (`--live`)

Флаг `--live` включает только возможность сети, но **не** список IOC. Без источника разрешения запуск завершается с кодом `2` до открытия сети. Источники разрешения:

1. **Только `--ioc` (или `--ioc-file` с `--allow-manual-file`), без `--allowlist`:** разрешены только явно введённые вручную IOC; индикаторы, найденные в логах, получат статус `policy_skipped`.
2. **Указан `--allowlist`:** разрешены только IOC, входящие в allowlist. При одновременном указании `--allowlist` и `--ioc` / `--allow-manual-file` allowlist **сужает (пересекает) набор**, а не расширяет его.

Дополнительные ограничения:
- Всегда блокируются (даже если внесены в allowlist) приватные, служебные и зарезервированные адреса (RFC1918, loopback, link-local, multicast, CGNAT, IPv6 ULA, documentation ranges), внутренние CIDR и суффиксы из профиля, а также однометочные и служебные домены.
- Полный URL передаётся только при `privacy.allow_full_urls=true` или `--allow-full-urls`; иначе выполняется lookup только его хоста (`coarser_match=host_only_lookup`).
- Общий бюджет — 100 HTTP-запросов за запуск. Он не отменяет per-provider pacing: для VirusTotal public выдерживается интервал 15 с (4/мин) на каждый запрос, включая `--deep` и повторы. При `429` учитываются `Retry-After` / `X-Rate-Limit-Reset`; если ожидание превышает 30 с, провайдер останавливается до конца запуска.

### Хеши файлов

Передача хешей (MD5/SHA1/SHA256) во внешние API регулируется настройкой `privacy.allow_file_hashes` и флагами `--allow-file-hashes` / `--deny-file-hashes`:

- в поставляемом `config.json` установлено `privacy.allow_file_hashes: true`, а в веб-интерфейсе галочка «Передавать хеши файлов» отмечена по умолчанию;
- встроенное значение по умолчанию (если `config.json` отсутствует) — строгое (`false`).

Чтобы запретить передачу хешей на конкретный запуск:

```bash
python main.py --live --ioc <md5-hash> --deny-file-hashes --providers virustotal
```

Для постоянного запрета установите `"allow_file_hashes": false` в `config.json` или `TMH_ALLOW_FILE_HASHES=false` в окружении.

Сам флаг или настройка сеть не открывают: хеш должен быть разрешён через `--ioc`, `--allow-manual-file` или allowlist (в том числе для хешей, найденных в логах). Запрос уходит только тем провайдерам, которые поддерживают данный тип IOC; для проверки только в VirusTotal используйте `--providers virustotal`.

## Модели риска

Risk Score — приоритет для аналитика, а не вероятность компрометации и не CVSS. Модель выбирается явно (`--risk-model` или `risk.model` в `config.json`). Баллы разных моделей нельзя сравнивать как единую шкалу.

| Источник | Что даёт балл | Компонент |
|---|---|---|
| Suricata | число уникальных подозрительных наблюдений `N` и максимальная серьёзность alert `S` (severity 1/2/3) | `L` |
| VirusTotal | статистика антивирусов: `M` malicious, `P` suspicious | `V` |
| OpenTIP (Kaspersky) | зона `Zone` для того же типа объекта | `K` |
| urlscan.io | максимум по релевантным архивным сканам (только при разрешённом lookup URL) | `U` |
| Hybrid Analysis | максимум по отчётам (только для хешей при разрешённом lookup) | `H` |
| Vulners | официальный CVSS NVD (или CNA из `/search/id`) для IOC типа `CVE`; EPSS, CISA KEV и AI-скор — в отчёте | `C` |
| OTX / ThreatFox | контекст, sightings, даты, confidence — без баллов в v1 | — |

Формулы (подробности в [`docs/risk-model.md`](docs/risk-model.md)):

- **`baseline_v1` (по умолчанию):** `min(4N, 40) + S0 + min(8M + 4P, 40) + C`, где `S0 = 20/10/5` для severity `1/2/3`, а `C = min(5 × CVSS, 50)` — только для `CVE`. Максимум 100 — демонстрирует все уровни на паре Suricata + VirusTotal / Vulners.
- **`multi_v1`:** `L + V + K + U + H + C`, где `L = min(2N, 20) + S` (`S = 10/5/2`), `V = min(5M + 2P, 25)`;
  - `K` (OpenTIP): для IP/доменов/URL — `Red = 20`, `Orange = 10`, `Yellow = 5`; для хешей — `Red = 20`, `Yellow = 5`, а `Orange` и незнакомые зоны дают `0 (unknown)`;
  - `U` (urlscan): до 10 баллов, только при разрешённом политикой lookup URL;
  - `H` (Hybrid Analysis): до 15 баллов, только для MD5/SHA1/SHA256 при разрешённом lookup хешей;
  - `C` (Vulners): `min(4 × CVSS, 40)` — только для `CVE`.
  При политике по умолчанию (`allow_full_urls=false`) компонент `U` не применим, `H` применим только к разрешённым хешам, а `C` — только к CVE; для IP/доменов максимум `L + V + K` = 75.

**Уязвимости (Vulners):** CVE извлекаются автоматически из алертов Suricata (`alert.metadata.cve`, `alert.references` и текст сигнатуры) или задаются вручную (`--ioc CVE-2026-3909`, `--ioc-file`, веб-форма). Провайдер сначала запрашивает `POST /api/v3/search/lucene/` (`id:CVE-... AND type:cve`) для получения официального CVSS NVD; если NVD-записи ещё нет, выполняется fallback на `POST /api/v3/search/id` (карточка `CVELIST`). Вердикт: `CVSS >= 7.0` или наличие в CISA KEV → `malicious`, `4.0–6.9` → `suspicious`, `0.1–3.9` → `benign`, без оценки → `unknown`.

Уровни по умолчанию: `0–19 low`, `20–49 medium`, `50–74 high`, `75–100 critical` (границы настраиваются).

**Состояние оценки (`assessment_state`):**

- `complete` — есть локальные наблюдения, все **применимые** источники скоринга информативны и нет устаревших данных кэша (`stale`);
- `preliminary` — нет локальных наблюдений (`no_local_evidence`), часть применимых источников не дала вердикта (`policy_skipped`, `provider_error` и т. п.) или есть `stale`-данные; балл показывается с предупреждением;
- `insufficient` — нет ни содержательных локальных наблюдений, ни внешних вердиктов: принудительно `0 / low` с пометкой «не оценено достоверно»; требуется проверка аналитиком. Ноль здесь **не означает безопасность**.

Отключённые и неприменимые источники (в том числе `U` без `--allow-full-urls` и `H` для не-хешей или без разрешения хешей) не входят в знаменатель `complete` и не перенормируют балл при отказе API.

**Реагирование (имитация):** `low` — запись в журнал и отчёт; `medium` — предупреждение в консоли; `high` — предупреждение + уведомление Telegram (если разрешено `--notify`); `critical` — имитация блокировки/карантина + уведомление.

**Правила отправки в Telegram (только LIVE при `--notify` и заполненных `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`):**
- При `high` и `critical` уведомление отправляется всегда, если передан `--notify`.
- Для ручных (`--ioc`) и связанных (`related`) IOC при `--notify` отправляется **уведомление о результате проверки репутации** (даже при `low`/`medium`, с явной пометкой, что это не инцидент).
- Для наблюдаемых в логах IOC с уровнем `low`/`medium` уведомление по умолчанию пропускается с явной записью `skipped_below_threshold` в отчёте; флаг `--notify-all` включает отправку для всех уровней.
- При `insufficient` отправка пропускается (`skipped_insufficient_data`). Любая ошибка Telegram API (например, `chat not found` или блокировка бота) сохраняется в `report.json` с описанием причины.

## Задание повышенной сложности

Требования раздела 22 ТЗ раскрыты ниже; дополнительный блок — расширение 17.12.2026 (веб/консоль/валидация).

### Блок А: сопоставление, риск и реакция

- Сопоставление: IOC нормализуются и группируются; одинаковые значения из логов/ручного ввода/файлов сливаются в одно событие/находку, provenance и связи сохраняются (`tmh/domain/correlation.py`, `tmh/network/relationships.py`).
- Формулы: `baseline_v1` и `multi_v1` приведены в разделе «Модели риска» и `docs/risk-model.md`; уровни `0–19/20–49/50–74/75–100` и состояния `complete/preliminary/insufficient`.
- Реакция: `low` — журнал/отчёт; `medium` — консольное предупреждение; `high` — предупреждение + Telegram (при `--notify`); `critical` — имитация блокировки/карантина + уведомление; `insufficient` — без отправки.
- Второй PNG: `charts/risk_levels.png` и `charts/top_indicators.png` в каждом полном отчёте; проверяются в `test_full_demo_end_to_end`.

### Блок Б: конфигурация, CLI, ошибки, logging, тесты

- Конфигурация: `config.json` < `TMH_*` < CLI; приоритет и приватные политики в `tmh/settings.py`, пример — `config.json`/`.env.example`; секреты только в `.env`, не в Git.
- `argparse`: полный список флагов в `python main.py --help`; `--demo|--offline|--live`, `--ioc|--ioc-file`, `--allowlist|--allow-manual-file`, `--risk-model`, `--format`, `--deep|--related-pass`, `--full|--topology|--timeline|--timelapse|--geo`, `--notify|--notify-all`.
- Ошибки/деградация: отсутствие источника → код 2, пустой вход → 3, битый конфиг → 2, частичный отчёт → `status=partial`; тесты `test_cli_config_errors`, `test_optional_renderer_failure_keeps_base_report`, `test_empty_eve_returns_exit_3_with_diagnostic`.
- Logging: `monitoring.log` UTC, фильтр секретов, `redactor`; тесты `test_telegram_and_dashboard`/`test_secrets`.
- Тесты и команды: `python -m pytest -v`, `python -m pytest --cov=tmh --cov-report=term-missing`, `ruff check/format`, `mypy` (включая `tmh/web/payload.py`, `tmh/web/server.py`, `tmh/console_client.py`). Текущий прогон: 197 тестов (195 passed, 2 skipped без Suricata/Docker), покрытие >80%.

### Карта критериев

| Критерий | Где реализовано/проверяется |
|---|---|
| EVE/PCAP/Zeek, IOC, риск, отчёт | `tmh/adapters`, `tmh/application/pipeline.py`, `tmh/reporting`, `tests/integration/test_cli_demo.py` |
| Шесть TI, multi_v1, кэш/бюджет | `tmh/adapters/providers`, `tmh/application/pipeline.py`, `tests/integration/test_*providers*` |
| Сеть/топология/связи | `tmh/network/*`, `tests/unit/test_hunting_network.py` |
| HTML/карты/timeline/GIF/draw.io | `tmh/reporting/templates`, `tmh/reporting/exporter.py`, `test_full_demo_end_to_end` |
| Веб/консоль/валидация/онбординг | `tmh/web/payload.py`, `tmh/web/server.py`, `tmh/web/page.py`, `tmh/console_client.py`, `tests/integration/test_web_validation.py`, `test_console_client.py` |
| Дубли/взаимосвязи | `tests/integration/test_duplicate_ioc.py`, `test_web_related_pass.py` |
| Docker/NFR/CI | `Dockerfile`, `compose.yaml`, `.github/workflows/ci.yml` |

### Период хранения и ретроспективы

По умолчанию период хранения каждого типа источника — **1 день** (`sysmon`, `auditd`, `journald`, `edr`, `siem`, `mail`, `suricata`, `zeek`). В `--setup` срок спрашивается отдельно по каждому типу; Enter и «неизвестно» сохраняют 1 день в `retention_days`. Рекомендации используют срок своего источника (`tmh/hunting/questionnaire.py`, `tmh/hunting/templates.py`). Без профиля действует тот же дефолт — 1 день.

### Известное осознанное отступление: хеши

В этом сборе разрешена передача хешей файлов (`privacy.allow_file_hashes: true`, чекбокс UI включён, консольный manual не запрещает их); это сделано по указанию заказчика, а не по дефолту ТЗ `SEC-02`. Для возврата к deny-by-default поставьте `false` в `config.json`/`.env` (`TMH_ALLOW_FILE_HASHES=0`) и снимите чекбокс в вебе. Иначе: `allow_full_urls` по умолчанию остаётся `false`.

## Что получится на DEMO

Синтетическая инфраструктура: `192.168.8.0/24` и `192.168.10.0/24`, учебные documentation ranges и одна намеренно повреждённая строка JSON в `examples/eve.json` (строка 76) для проверки устойчивости парсера.

Цифры в таблице соответствуют запуску `--demo --full --ioc-file examples/ioc.txt` без `--demo-malware`. Флаг `--demo-malware` добавляет Python-образец и свои алерты, а `--related-pass` в LIVE может добавить связанные IOC.

Проверка:

```bash
python main.py --demo --full --ioc-file examples/ioc.txt --output /tmp/tmh_check
```

| IOC | Ожидаемый `baseline_v1` | Ожидаемый `multi_v1` | Состояние |
|---|---:|---:|---|
| `ip:203.0.113.10` (12 alert, VT 8/0, K=Red, U=malicious) | **100 critical** | **85 critical** | `complete` |
| `ip:198.51.100.20` (8 alert, VT 2/0, K=Red) | **68 high** | **56 high** | `complete` |
| `cve:CVE-2026-3909` (5 alert sev 2, Vulners CVSS 8.8 HIGH) | **74 high** | **50 high** | `complete` |
| `ip:198.51.100.44` (5 alert, VT 1/0, K=Yellow) | **38 medium** | **25 medium** | `complete` |
| `domain:update-sync.example.com` (35 DNS-запросов → 1 аномалия, VT 0/0, K=Green) | **4 low** | **2 low** | `complete` |
| `sha256:e3b0c44…b855` (fileinfo, VT 4/0, K=Red, H=malicious) | **32 medium** | **55 high** | `complete` |
| `ip:192.0.2.50` (ручной, локального трафика нет) | **0 low** | **0 low** | `insufficient` |

## Отчёты

По умолчанию отчёты пишутся в `workspace/reports/<case>/<run>/` атомарно. Файл `manifest.json` создаётся последним и содержит статус, причины деградации, размер и SHA256 каждого артефакта.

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

HTML-отчёт сфокусирован на этапах ТЗ и построен по практикам веб-дизайна: спокойная единая палитра со веб-интерфейсом, контрастные бейджи уровней риска, адаптивная сетка и печать в PDF. На вкладке **«Обзор»** показан итоговый вердикт по кейсу, ключевые метрики, 4 шага выполнения ТЗ, графики топ-5 IOC и уровней риска, а также таблица приоритетов расследования. В разделе **«IOC и уязвимости»** первая находка открывается автоматически, выбранная строка подсвечивается, заголовки сортируются, а липкая карточка справа показывает вклад в Risk Score, CVSS/EPSS/CISA KEV из Vulners, статусы провайдеров и действия реагирования. Основные разделы: **«IOC и уязвимости»**, **«Threat Intelligence»**, **«Провайдеры и Suricata»** (сводка всех интеграций и CVSS Vulners), **«Реагирование»**, **«Источники и покрытие»** и **«Экспорт»**. Расширенные разделы собраны в меню **«Дополнительно»**; активная вкладка сохраняется в адресе (`#tab-...`), ссылки на не сгенерированные файлы скрыты. Предусмотрены тёмная и светлая темы (с учётом системной), skip-link, клавиатурная навигация и CSP без фоновых сетевых запросов.

## Тесты и качество

```bash
pip install -r requirements-dev.txt
python -m pytest -q
python -m pytest --cov=tmh --cov-report=term-missing
ruff check tmh tests examples run.py && ruff format --check tmh tests examples run.py
mypy tmh/domain tmh/application tmh/settings.py tmh/launcher.py tmh/web/payload.py tmh/web/server.py tmh/console_client.py
```

Текущее состояние на 19.12.2026: **197 тестов** (195 проходят, 2 интеграционных теста `--demo-malware` пропускаются при отсутствии Suricata/Docker на хосте), покрытие пакета `tmh` — **выше 80%**, `ruff` и `mypy` — без замечаний. В CI (`.github/workflows/ci.yml`): Ruff, проверка форматирования, mypy, pytest с порогом покрытия 70%, `pip-audit`, Gitleaks, сборка Docker-образа и офлайн-проверка с `network_mode: none`.

## Проверка LIVE без раскрытия ключей

1. Создайте `.env` из `.env.example` и впишите `VT_API_KEY` (файл исключён из Git).
2. Создайте `workspace/profiles/approved_iocs.txt` с одним публичным адресом, например `8.8.8.8`.
3. Запустите:
   ```bash
   python main.py --live --ioc 8.8.8.8 --allowlist workspace/profiles/approved_iocs.txt \
     --providers virustotal --output /tmp/tmh_live_vt
   ```
4. Проверьте `report.json`: `mode=live`, `providers[0].status` равен `ok` или `not_found`, `cache_state=miss`. В `monitoring.log` есть строка `enrichment_ioc ioc=ip:8.8.8.8` без значения ключа.

## Ограничения и публикация

- **LIVE-проверка API:** 14.12.2026 с ключами владельца подтверждены реальные запросы к VirusTotal, OpenTIP, Hybrid Analysis (`GET /search/hash`), ThreatFox, OTX и реальная отправка уведомления Telegram. Метод Hybrid Analysis `POST /search/terms` на бесплатном restricted-ключе возвращает `HTTP 400` и честно фиксируется как ошибка без имитации вердикта. Для urlscan.io требуется ключ в формате UUID (строки `usk_...` сервер отклоняет). Контракты всех адаптеров дополнительно покрыты тестами с моками. Подробности — в [`docs/acceptance.md`](docs/acceptance.md).
- **Лимиты VirusTotal public API:** 4 запроса/мин и 500 запросов/сутки, только учебное и некоммерческое использование.
- **PCAP:** без установленного TShark анализ PCAP завершается понятной диагностикой, не прерывая обработку EVE и IOC. Для воспроизводимого разбора используйте Docker.
- **GeoIP:** базы MaxMind GeoLite2 не входят в репозиторий; укажите пути `--geoip-city`, `--geoip-country`, `--geoip-asn`. При отсутствии координат маркеры не рисуются, случайные координаты в LIVE/OFFLINE запрещены.
- **Топология без профиля:** без профиля или инвентаризации подсети `/24` помечаются как предполагаемые группы, роли узлов — `generic host`; статус `confirmed_compromise` автоматически не выставляется.
- **Публикация:** в Git разрешено выкладывать только синтетические фикстуры (`examples/`, `reports/demo/`). Реальные логи, дампы, ключи и отчёты из `workspace/` не публикуются.

Дополнительная документация: [архитектура](docs/architecture.md) · [модель риска](docs/risk-model.md) · [возможности API](docs/api-capabilities.md) · [приёмка](docs/acceptance.md) · [веб и Python-лаунчер](docs/web-and-launcher.md) · [гайд по разделам отчёта и скриншотам](docs/report-guide.md) · [сторонние компоненты](THIRD_PARTY_NOTICES.md).

## Участие и лицензия

Предложения и исправления — по правилам [CONTRIBUTING.md](CONTRIBUTING.md). Сообщения об уязвимостях — по [SECURITY.md](SECURITY.md) (не в публичных issue). Проект распространяется под лицензией MIT; история изменений — в [CHANGELOG.md](CHANGELOG.md).
