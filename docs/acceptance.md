# Протокол приёмки и статус реализации

Дата: 12.12.2026.

## 1. Статус этапов (Definition of Done)

| Этап | Объём | Код | Автотесты | Блокеры / примечания |
|---|---|---|---|---|
| 0. Подготовка | Репозиторий, архитектура, схемы данных, API capabilities | implemented | — | — |
| 1. P0 Vertical slice | EVE, VT, baseline/multi риск, CLI, реакция, CSV/JSON/2 PNG, logging, тесты, Docker, CI | implemented | passed (AT-01–12, AT-30) | LIVE-запрос VT и реальная отправка Telegram требуют ключей пользователя (см. раздел 3) |
| 2. P1 Intelligence | 6 TI API, sightings, relationships, deep, кэш/квоты, allowlist, ручной ввод, профиль, hunting | implemented | passed (AT-13–18) | LIVE-доступность тарифов остальных 5 API подтверждается ключами пользователя |
| 3. P1/P2 Network | PCAP/PCAPNG (TShark), Zeek import, inventory, топология, статусы узлов | implemented | passed (AT-19–21, AT-25) | В среде разработки `tshark` отсутствует: парсер проверен моками subprocess; в Docker `tshark` устанавливается |
| 4. P2 Dashboard | Offline HTML (`file://`), поиск, фильтры, replay, 2D-карта, PNG/SVG | implemented | passed (AT-22–24, AT-26, AT-28) | — |
| 5. P3 Full visualization | Canvas 3D-глобус + 2D fallback, GIF локальной/глобальной хронологии, draw.io | implemented | passed (AT-20, AT-27–29) | — |
| 6. Release | Security review, CI, README, THIRD_PARTY_NOTICES, reports/demo, лицензия MIT | implemented | passed (98 тестов, coverage 83.4%) | Push на GitHub выполняется с учётными данными владельца |

## 2. Матрица приёмочных тестов (AT)

| AT | Проверка | Тест / артефакт | Результат |
|---|---|---|---|
| AT-01 | DEMO EVE + VT fixture, JSON/CSV и 2 PNG | `tests/integration/test_cli_demo.py::test_full_demo_end_to_end` | passed |
| AT-02 | LIVE разрешённый IOC, EVE + VT | `tests/unit/test_providers.py::test_virustotal_ip_ok_and_cache`, `test_privacy.py` | mocked passed; LIVE — с ключом пользователя |
| AT-03 | Формулы baseline/multi, границы, максимум | `tests/unit/test_risk.py` | passed |
| AT-04 | Реакции на 4 уровня, только simulation | `tmh/domain/response.py`, `test_full_demo_end_to_end` | passed |
| AT-05 | Telegram mock, DEMO simulated, dedup | `test_telegram_notifier_mock_and_dedup` | passed; реальный чат — с токеном пользователя |
| AT-06 | HTTP 429, timeout, 401/403, 5xx, invalid JSON, пустой ответ | `tests/unit/test_providers.py` | passed |
| AT-07 | Повреждённая/пустая/отсутствующая строка EVE | `tests/unit/test_sources.py::test_eve_missing_empty_and_limits`, `test_empty_eve_returns_exit_3_with_diagnostic` | passed |
| AT-08 | CLI `--help`, параметры, несовместимые значения | `tests/integration/test_cli_demo.py::test_cli_help_and_no_args`, `test_cli_config_errors` | passed |
| AT-09 | Нормализация IPv4/IPv6/IDNA/hash/URL, дубли | `tests/unit/test_validation.py` | passed |
| AT-10 | DNS: норма, превышение, ответы/дубли, граница окна | `tests/unit/test_detection.py` | passed |
| AT-11 | Отсутствие ключей / недоступность API | `tests/unit/test_risk.py`, `tests/unit/test_providers.py` | passed |
| AT-12 | Docker offline `network_mode: none`, non-root | `compose.yaml`, `.github/workflows/ci.yml` (`docker-offline-smoke`) | конфигурация готова; запуск в CI / на хосте с Docker |
| AT-13 | Шесть адаптеров: ok/empty/error/unsupported | `tests/unit/test_providers.py` | passed |
| AT-14 | Policy block private/URL token/hash, redirect | `tests/unit/test_privacy.py`, `tests/unit/test_security.py` | passed |
| AT-15 | Кэш TTL, stale, quota, deep limit | `tests/unit/test_providers.py::test_stale_cache_returned_on_network_failure`, `test_rate_limit_429_stops_provider` | passed |
| AT-16 | OTX/ThreatFox даты и ссылки | `tests/unit/test_providers.py::test_otx_pulses_and_threatfox_ip_port`, `test_timeline_stable_order_and_ti_separation` | passed |
| AT-17 | Профиль setup, FreeIPA без AD, non-TTY | `tests/unit/test_hunting_network.py` | passed |
| AT-18 | Ручной IOC без локального трафика | `test_manual_ioc_no_fictional_hosts_or_arcs`, `test_manual_ioc_without_local_evidence` | passed |
| AT-19 | PCAP/PCAPNG, IPv6, DNS, ARP, VLAN, missing TShark | `tests/unit/test_sources.py`, `examples/capture.pcap`, `examples/capture.pcapng` | mocked passed; Docker содержит `tshark` |
| AT-20 | Дедупликация EVE/PCAP/Zeek, Community ID | `tmh/application/pipeline.py::_deduplicate_events`, `tests/unit/test_sources.py` | passed |
| AT-21 | Пассивная сеть + inventory / без inventory | `tests/unit/test_hunting_network.py` | passed |
| AT-22 | HTML offline из файла, поиск, выбор IOC, переходы | `test_full_demo_end_to_end`, `tmh/reporting/static/js/app.js` | passed |
| AT-23 | GeoIP known/unknown, отсутствие локальной точки | `tmh/adapters/geoip.py`, `tmh/application/pipeline.py::_build_geo` | passed |
| AT-24 | Replay slider, шаг, pause, скорость, фильтры | `tmh/reporting/static/js/app.js` (`initReplay`) | passed |
| AT-25 | Связанный хост после IOC без ложного заражения | `test_topology_inventory_and_one_hop_status` | passed |
| AT-26 | XSS / CSV formula / shell / XML / egress injection | `tests/unit/test_security.py` | passed |
| AT-27 | draw.io / SVG / PNG / GIF и 2D fallback | `test_full_demo_end_to_end`, `tmh/reporting/templates/globe.html.j2` | passed |
| AT-28 | Отказ опционального рендерера → базовый отчёт + partial | `test_optional_renderer_failure_keeps_base_report` | passed |
| AT-29 | Лимиты размера/событий/узлов/кадров | `tests/unit/test_sources.py::test_eve_missing_empty_and_limits` | passed |
| AT-30 | Репозиторий, README, отсутствие секретов и реальных логов | `.gitignore`, CI Gitleaks, `reports/demo/` | passed |

## 3. Что необходимо подтвердить перед финальной сдачей преподавателю

1. Выполнить реальный LIVE-запрос VirusTotal с собственным ключом на публичном IOC из allowlist (команда в README) и сохранить обезличенный фрагмент `manifest.json` / `report.json`.
2. Выполнить тестовую отправку Telegram в собственный чат (`--live --notify` с безопасным IOC) и зафиксировать `notification_status=sent`.
3. При наличии Docker запустить `docker compose run --rm threat-monitor-offline --demo --full` (в текущей среде разработки Docker-демон отсутствовал).
