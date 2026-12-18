# Third-Party Notices

Собственный код TMH распространяется под лицензией MIT (см. `LICENSE`).

## Картографические данные

- **Natural Earth — 1:110m Admin 0 Countries** (`tmh/reporting/static/data/world_110m.json`).
  - Источник: https://www.naturalearthdata.com/ (репозиторий `nvkelso/natural-earth-vector`).
  - Лицензия: **Public Domain** (https://www.naturalearthdata.com/about/terms-of-use/). Разрешено свободное использование, модификация и распространение.
  - Модификация: координаты округлены до 0.1°, сохранены только `name`, `iso_a2`, `iso_a3` для автономной offline-визуализации.

## Python-зависимости (зафиксированы в `requirements.txt` и `requirements-dev.txt`)

| Пакет | Лицензия | Назначение |
|---|---|---|
| requests / urllib3 / certifi / charset-normalizer / idna / PySocks | Apache-2.0 / MIT / MPL-2.0 / MIT / BSD-3-Clause / BSD-3-Clause | HTTPS-клиент и IDNA-нормализация |
| pandas / numpy / python-dateutil / pytz / tzdata / six | BSD-3-Clause / MIT / Apache-2.0 / MIT / Apache-2.0 | Агрегация и экспорт CSV |
| matplotlib / contourpy / cycler / fonttools / kiwisolver / pillow / pyparsing / packaging | PSF / BSD-3-Clause / BSD-3-Clause / MIT / BSD-3-Clause / MIT-CMU / MIT / BSD-2-Clause | Графики PNG и GIF (Agg) |
| Jinja2 / MarkupSafe | BSD-3-Clause | Автоэкранируемые HTML-шаблоны |
| networkx | BSD-3-Clause | Расчёт графов топологии и связей |
| geoip2 / maxminddb | Apache-2.0 | Чтение локальных баз GeoLite2 (базы не распространяются) |
| python-dotenv | BSD-3-Clause | Загрузка локального `.env` |
| typing_extensions | PSF-2.0 | Аннотации типов |
| pytest / pytest-cov / coverage / pluggy / iniconfig / Pygments (dev) | MIT / MIT / Apache-2.0 / MIT / MIT / BSD-2-Clause | Тестирование и покрытие |
| ruff / mypy / mypy_extensions / pathspec (dev) | MIT / MIT / MIT / MPL-2.0 | Линтинг, форматирование и статическая типизация |
| pip-audit / CacheControl / cyclonedx-python-lib / boolean.py / license-expression / packageurl-python / pip-api / pip-requirements-parser / platformdirs / py-serializable / rich / markdown-it-py / mdurl / sortedcontainers / tomli / tomli-w / defusedxml / filelock / attrs / aiohttp / yarl / multidict / frozenlist / aiosignal / propcache / msgpack (dev) | Apache-2.0 / BSD / MIT / BSD-3-Clause и др. | Аудит зависимостей и безопасный разбор XML в тестах |
| scapy | GPL-2.0 | Генерация синтетических PCAP/PCAPNG фикстур и демонстрационного образца (`--demo-malware`) |
| pyinstaller / pyinstaller-hooks-contrib / altgraph / setuptools (build) | GPL-2.0-or-later с bootloader exception / MIT / MIT / MIT | Не используется в 1.1.0: PyInstaller и `scripts/build_binary.sh` удалены; строка сохранена по истории |

## Системные компоненты в Docker

- **TShark (Wireshark)** — GPL-2.0, устанавливается из репозитория Debian Bookworm в образ `runtime` для локального офлайн-разбора PCAP.

## Визуальные ориентиры

Scanopy, Radware Live Threat Map и Kaspersky Cybermap использовались исключительно как концептуальные визуальные референсы. Их исходный код, брендинг, телеметрия, шрифты и графические материалы **не использовались**.
