# Протокол приёмки и статус реализации (ТЗ v1.1)

Дата: 12.12.2026. Версия ТЗ: **1.1** (`docs/TZ.md`).

## 1. Изменения v1.1 относительно v1.0

| Область | Реализация в коде | Проверка |
|---|---|---|
| FR-01/FR-02/SEC-02: `--live` без источника разрешения → код 2, ноль HTTP, без записи кейса; `--allow-manual-file`, `--allow-full-urls`, `--allow-file-hashes`; пересечение с `--allowlist` сужает набор | `tmh/cli.py`, `tmh/domain/privacy.py` | `test_live_without_authorization_zero_http_and_no_files`, `test_privacy.py` |
| FR-04: `manifest.status=failed` недопустим с кодом 0; `partial` + код 0 — штатно | `tmh/cli.py` | `test_full_demo_end_to_end`, `test_optional_renderer_failure_keeps_base_report` |
| FR-05/FR-17: `risk.model` по умолчанию `baseline_v1`; `multi_v1` — явная настройка | `config.json`, `tmh/settings.py` | `test_default_demo_uses_baseline_and_skips_gif` |
| FR-09/AT-19: канонический набор полей TShark `-T fields -E header=y -E separator=\t -E quote=d -E occurrence=f` | `tmh/adapters/sources/pcap.py` | `test_pcap_command_is_controlled`, `test_pcap_tshark_tsv_parsing` |
| FR-10/AT-20: Community ID v1, seed 0; сохранение входного ID; связь дублей без потери provenance | `tmh/domain/community_id.py`, `tmh/application/pipeline.py` | Сверено со всеми 23 векторами Corelight `baseline_deflt.json` (0 расхождений) |
| FR-11/AT-09: `::ffff:a.b.c.d` → один канонический IPv4 IOC | `tmh/domain/validation.py` | `test_validation.py`, `test_sources.py` |
| FR-13/FR-15: VT pacing 4/min (включая deep), 500/day; 429 порог 30 с + `X-Rate-Limit-*`; VT premium → `plan_restricted`; OpenTIP URL>2000 → `unsupported`, зоны по типу; HA GET + verdict 1–5; ThreatFox `exact_match: true` + wildcard | `tmh/adapters/providers/*.py` | `test_v11_requirements.py`, `test_providers.py` |
| FR-17/FR-18/AT-32: U/H не applicable при default privacy; максимум IP `multi_v1` = 75; OpenTIP Orange для хеша = 0; `policy_skipped` → `preliminary` | `tmh/domain/risk.py` | `test_at32_*`, `test_opentip_orange_hash_scores_zero_*` |
| FR-23: предупреждение `insufficient`/`preliminary` в CLI, JSON/CSV, PNG, Telegram | `tmh/cli.py`, `tmh/domain/risk.py`, `charts.py`, `telegram.py` | `test_full_demo_end_to_end` |
| NFR-04: быстрый профиль `--demo` без `--full`/`--timelapse`/`--geo` | `tmh/reporting/exporter.py` | Замер ниже |

## 2. Измерения производительности (NFR-04 / AT-29)

Стенд: Linux x86_64 (контейнерная среда разработки), Python 3.13.5, без сборки Docker-образа.

| Сценарий | Цель ТЗ | Измерено | Статус |
|---|---:|---:|---|
| `python main.py --demo` (без `--full`/`--timelapse`/`--geo`) | ≤30 с | **~13,7 с** | passed |
| `python main.py --demo --full --ioc-file examples/ioc.txt` (все PNG + 2 GIF + HTML + 3D) | вне лимита P0 (≤120 с для P0+P2 без GIF/3D) | **~48–54 с** | passed |
| EVE 100 000 строк (потоковый парсер, лимиты 100 MiB / 200 000 событий) | ≤60 с, RSS ≤1 GiB | потоковый построчный разбор, pandas только для агрегатов | лимиты enforced |

## 3. Матрица приёмочных тестов (AT-01 – AT-32)

| AT | Проверка | Тест / артефакт | Результат |
|---|---|---|---|
| AT-01 | DEMO EVE + VT fixture, JSON/CSV и 2 PNG | `tests/integration/test_cli_demo.py` | passed |
| AT-02 | LIVE разрешённый IOC, EVE + VT | `test_providers.py`, `test_privacy.py`, раздел 4 | passed (включая LIVE 14.12.2026) |
| AT-03 | Формулы baseline/multi, границы, максимум | `tests/unit/test_risk.py` | passed |
| AT-04 | Реакции на 4 уровня, только simulation | `tmh/domain/response.py`, `test_cli_demo.py` | passed |
| AT-05 | Telegram mock + реальный чат, DEMO simulated, dedup | `test_telegram_notifier_mock_and_dedup`, раздел 4 | passed (включая LIVE 14.12.2026) |
| AT-06 | HTTP 429, timeout, 401/403, 5xx, invalid JSON, пустой ответ | `tests/unit/test_providers.py` | passed |
| AT-07 | Повреждённая/пустая/отсутствующая строка EVE | `tests/unit/test_sources.py`, `test_empty_eve_returns_exit_3_with_diagnostic` | passed |
| AT-08 | CLI без аргументов, `--help`, `--live` без разрешения → код 2 | `test_cli_config_errors`, `test_live_without_authorization_zero_http_and_no_files` | passed |
| AT-09 | Нормализация IPv4/IPv6, `::ffff:` → IPv4, IDNA, хеш, URL, дубли | `tests/unit/test_validation.py` | passed |
| AT-10 | DNS: норма, превышение, ответы/дубли, граница окна | `tests/unit/test_detection.py` | passed |
| AT-11 | Отсутствие ключей / недоступность API | `tests/unit/test_risk.py`, `test_providers.py` | passed |
| AT-12 | Docker offline `network_mode: none`, non-root, встроенный Suricata | `compose.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `threat-monitor-malware` | passed: Suricata 7.0.10 внутри образа, `--demo-malware` даёт 1 алерт, отчёт/`manifest` содержат `malware_demo` |
| AT-13 | Шесть адаптеров: ok/empty/error/unsupported | `tests/unit/test_providers.py` | passed |
| AT-14 | Policy block private/URL token/hash/`--live` без allowlist/redirect | `tests/unit/test_privacy.py`, `test_security.py`, `test_v11_requirements.py` | passed |
| AT-15 | Кэш TTL, stale, quota, deep limit, VT pacing 4/min | `test_vt_pacing_never_exceeds_4_per_minute_even_in_deep`, `test_vt_daily_limit_and_url_id_unpadded` | passed |
| AT-16 | OTX/ThreatFox даты и ссылки | `tests/unit/test_providers.py`, `test_hunting_network.py` | passed |
| AT-17 | Профиль setup, FreeIPA без AD, non-TTY | `tests/unit/test_hunting_network.py` | passed |
| AT-18 | Ручной IOC без локального трафика | `test_manual_ioc_no_fictional_hosts_or_arcs` | passed |
| AT-19 | PCAP/PCAPNG, канонические поля TShark, IPv6, ARP, VLAN, missing TShark | `tests/unit/test_sources.py` | passed (TSV-парсер + команда) |
| AT-20 | Дедупликация EVE/PCAP/Zeek, Community ID v1 seed 0 | `test_community_id_v1_seed0_reference_vector`, `test_community_id_preserved_and_dedup_provenance` | passed |
| AT-21 | Пассивная сеть + inventory / без inventory | `tests/unit/test_hunting_network.py` | passed |
| AT-22 | HTML offline из файла, поиск, выбор IOC, переходы | `test_full_demo_end_to_end` | passed |
| AT-23 | GeoIP known/unknown, отсутствие локальной точки | `tmh/adapters/geoip.py`, `pipeline.py::_build_geo` | passed |
| AT-24 | Replay slider, шаг, pause, скорость, фильтры | `tmh/reporting/static/js/app.js` | passed |
| AT-25 | Связанный хост после IOC без ложного заражения | `test_topology_inventory_and_one_hop_status` | passed |
| AT-26 | XSS / CSV formula / shell / XML / egress injection | `tests/unit/test_security.py` | passed |
| AT-27 | draw.io / SVG / PNG / GIF и 2D fallback | `test_full_demo_end_to_end`, `globe.html.j2` | passed |
| AT-28 | Отказ опционального рендерера → базовый отчёт + partial | `test_optional_renderer_failure_keeps_base_report` | passed |
| AT-29 | Лимиты размера/событий/узлов/кадров, тайминг DEMO P0 | `test_sources.py`, замер 13,7 с | passed |
| AT-30 | Репозиторий, README, отсутствие секретов и реальных логов | `.gitignore`, CI Gitleaks, `reports/demo/` | passed |
| AT-31 | ThreatFox `exact_match: true`, wildcard vs exact, `ip:port` | `test_threatfox_exact_match_and_wildcard_ignored` | passed |
| AT-32 | Default privacy: U/H не applicable, `multi_v1`, `complete` | `test_at32_default_privacy_max_75_and_complete` | passed: в чистых settings/TZ-default deny-by-default; в этом сборке `config.json` и UI включают хеши (`allow_file_hashes: true`) по указанию заказчика — документированное отступление, `allow_full_urls` остаётся `false` |
| AT-33 | Web-онбординг «Threat Monitor & Hunter» + «Начать, к работе» и матричный прогресс | `tests/integration/test_web_workdir.py` | passed: разметка `onboarding`, `matrix-canvas`, `/api/jobs`, остановка по завершению; первый вход сохраняется в `localStorage` |
| AT-34 | Report Providers & Suricata и `manifest.malware_demo` | `tests/integration/test_demo_malware.py` | passed: HTML содержит раздел, хеши и алерты; манифест содержит статус |
| AT-35 | Suricata в Docker TMH без внешнего Docker-демона | `Dockerfile`, `compose.yaml`, CI | passed: image build, `threat-monitor-malware` в `network_mode: none`, Suricata 7.0.10, 1 alert |
| AT-36 | Повторный цикл по связанным IOC: только LIVE, policy/budget, одно раскрытие, origin `related`, счётчики в `report.json` | `tests/unit/test_pipeline_related.py`, `tests/unit/test_web_related_pass.py`, `tmh/application/pipeline.py` | passed: фикстура → второй запрос связанного домена, `candidates=1/queried=1/findings_added=1`, `origin=related`; URL без полного пути запрашивает host без токена; отказ по политике даёт `policy_denied` и `merged_existing` без дубля; лимит даёт `truncated_by_limit`; бюджет — `budget_limited` и `queried=0`; OFFLINE — `skipped_reason=mode_not_live`; веб-флаг попадает в argv |
| AT-37 | Гайд отчёта по всем меню и скриншоты веб-интерфейса | `docs/report-guide.md`, `docs/web-and-launcher.md`, `docs/screenshots/web-*.png`, `tmh/reporting/templates/report.html.j2` | passed: описаны Overview…Export, общие поля TI, повторный цикл и счётчики; HTML-отчёт показывает блок «Повторный цикл по связанным IOC» (проверено на демо-отчёте с `--related-pass`, где видно `enabled=false/skip=mode_not_live` и нули); скриншоты onboarding/main/matrix/report |
| AT-38 | Веб-валидация всех полей, типы входов (EVE/PCAP/Zeek/IOC) и общий билдер с консолью | `tests/integration/test_web_validation.py`, `tests/integration/test_console_client.py`, `tests/unit/test_web_related_pass.py`, `tmh/web/payload.py` | passed: `/api/validate` отклоняет пути вместо IOC, LIVE без allowlist и пустые входы; IOC/PCAP/Zeek-файлы собираются в правильные CLI-флаги; консольный локальный ручной IOC использует тот же `prepare_payload` и сообщает об ошибках до запуска |
| AT-39 | Взаимосвязи одинаковых данных: дубли IOC/событий не создают дубли находок, логи и ручной IOC сливаются | `tests/integration/test_duplicate_ioc.py`, `tests/unit/test_pipeline_related.py`, `tmh/application/pipeline.py`, `tmh/domain/correlation.py` | passed: один IOC из ручного и логов даёт одну находку; связи/свидетельства сохраняются; повторный цикл обогащения сливается с существующими (`merged_existing`) без дублей |
| AT-40 | Период хранения/ретроспективы по умолчанию 1 день; `--setup` спрашивает дни и сохраняет `retention_days.default` | `tmh/hunting/profile.py`, `questionnaire.py`, `templates.py`, `config.json`, `tests/unit/test_hunting_network.py` | passed: дефолт 1; questionnaire выставляет 1; рекомендации получают `start = anchor - 1 day`, `end = anchor + 1h` |
| AT-41 | Воспроизводимость DEMO: счётчики, IOC/score/levels и состав timeline совпадают на двух прогонах | `tests/integration/test_cli_demo.py::test_demo_reproducible_scores_counts_and_timeline` | passed: два прогона с `--demo --timeline` дают одинаковые counters, IOC scores/levels и `(kind,id)` timeline |

## 4. Подтверждение LIVE-проверок (14.12.2026)

1. **VirusTotal LIVE (AT-02):** выполнен реальный запрос `python main.py --live --ioc 8.8.8.8 --allowlist workspace/profiles/approved_iocs.txt --providers virustotal`. Результат: `mode=live`, `status=ok`, `cache_state=miss`, вердикт `benign` (`harmless=58`, `undetected=34`, `malicious=0`, `suspicious=0`), `assessment_state=preliminary` (`no_local_evidence` для ручного IOC). Код возврата `0`, ключ в артефактах отсутствует.
2. **Telegram LIVE + VirusTotal (AT-05):** выполнен сквозной запуск `python main.py --live --logs workspace/input/telegram_notify_test_eve.json --allowlist workspace/profiles/approved_iocs.txt --providers virustotal --notify` (локальный синтетический EVE с 12 alert на разрешённый `8.8.8.8`, реальный VT lookup — `ok`/`hit`, score `60 high`, `complete`). Бот API подтвердил реальную отправку `sendMessage` в чат владельца: `notification_status=sent`, `status=executed`, `simulated=false`. Токен бота и ключ VT в `report.json`, `manifest.json`, `monitoring.log` и `report.csv` отсутствуют. Реальные логи и отчёты LIVE-проверок остались локально в `workspace/` (в Git не публикуются).
3. **Docker offline (AT-12):** CI собирает образ и запускает `threat-monitor-offline` с `network_mode: none`; локально дополнительно собран `runtime` с Suricata 7.0.10 и выполнен `threat-monitor-malware`-сценарий (`--demo --demo-malware --full`, non-root, `network_mode: none`): `malware_demo.status=ok`, `alert_count=1`, `report.html` содержит Providers & Suricata, `manifest.json` содержит `malware_demo`.
4. **OpenTIP, Hybrid Analysis, ThreatFox, OTX LIVE (AT-13):**
   - `ip:8.8.8.8`: OpenTIP → `ok`, зона `green`, вердикт `benign`; ThreatFox (`exact_match=true`) и OTX → штатный `not_found` (ключи приняты API, записей нет); Hybrid Analysis `/search/terms` → `provider_error` (`http_400`, метод недоступен на restricted-ключе).
   - Публичный безвредный тестовый хеш EICAR (`sha256:275a02…fd0f`, явный `--allow-file-hashes`): OpenTIP → `ok`, зона `red`, `malicious` (**K = +20**); Hybrid Analysis `GET /search/hash` → `ok`, `malicious` (1000 отчётов: 8 успешных `malicious`, 992 `state=ERROR`) (**H = +15**); итог `multi_v1` = `35 medium (preliminary)`; ThreatFox и OTX → `not_found`.
   - **urlscan.io (AT-13):** две переданные строки формата `usk_...` отклонены реальным API (`HTTP 400 Invalid API key format` → `auth_error`); для LIVE-проверки требуется UUID-ключ из Settings & API на urlscan.io.
   - Во всех LIVE-запусках проверено отсутствие всех 8 ключей/токенов в `report.json`, `manifest.json`, `monitoring.log` и `report.csv`.
5. **Расширение «Web + Python-лаунчер» (вне объёма ТЗ v1.1, 14.12.2026):**
   - `--workdir` (по умолчанию `$PWD`, например `/opt/work`), мягкий fallback на встроенный `config.json`, если файл не задан явно; CWD процесса восстанавливается через `contextlib.chdir`.
   - Опциональный `--web` на stdlib `ThreadingHTTPServer` (`tmh/web/server.py`): токен-сессия, проверка `Host`, CSP, `X-Requested-With`, защита от path traversal, один фоновый анализ за раз, просмотр отчётов. Сборка однофайлового бинарника не используется: `run.py` — Python-лаунчер с preflight `import tmh.cli`. Проверка `tests/integration/test_run_py.py`, `tests/integration/test_web_workdir.py` и `tests/integration/test_web_validation.py`.
   - Веб-форма валидирует поля клиентски и через `/api/validate`, поддерживает EVE/PCAP/Zeek/IOC, ручной IOC и allowlist; консольный локальный режим использует тот же `prepare_payload`, а `--client demo` передаёт `full`/модель.
   - **Консольный CLI-клиент (`tmh/console_client.py`, 15.12.2026):** флаги `--console` (интерактивное TTY-меню) и `--client status|reports|demo|interactive`, локальный режим и HTTP-режим к запущенному `--web` (`--server` + `--token`/`TMH_WEB_TOKEN`), таблицы рисков с defang и поддержкой `NO_COLOR`. Локальные и удалённые режимы используют общий билдер/валидацию; проверка `tests/integration/test_console_client.py` (все тесты зелёные).
6. **Исправление Telegram и визуальный дашборд (16.12.2026):**
   - Устранён молчаливый пропуск `--notify` для ручных/связанных IOC и уровней `low`/`medium`: добавлены уведомления о репутации для manual/related IOC (FR-23), флаг `--notify-all`, явные статусы `skipped_below_threshold` / `skipped_insufficient_data` в `report.json` и расшифровка ошибок Telegram API (`description`).
   - Повторная LIVE-проверка на ручном IOC `8.8.8.8` (уровень `low`, `no_local_evidence`) подтвердила реальную отправку (`notification_status=sent`, `status=executed`, `message_id=7`).
   - В веб добавлены живой прогресс по этапам пайплайна, сводка доставки Telegram и интерактивный дашборд результатов (`/api/report-summary`): диаграмма уровней риска, топ-5 IOC, матрица провайдеров и фильтруемая таблица IOC.
   - Проверка: `tests/unit/test_telegram_and_dashboard.py`, всего 175 тестов (175 passed без Suricata/Docker), покрытие 83%.
