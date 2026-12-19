# Модель риска TMH (v1.1)

Risk Score — **учебный приоритет расследования**, а не CVSS, не вероятность компрометации и не автоматический вердикт об инциденте.

## 1. Модель `baseline_v1` (по умолчанию для P0)

`R = clamp(min(4N, 40) + S0 + min(8M + 4P, 40) + C, 0, 100)`, где `S0 = 20/10/5` для наиболее серьёзного alert severity `1/2/3`, `0` при отсутствии alert. Компонент `C = min(5 × CVSS, 50)` применяется **только** к IOC типа `CVE` (по данным Vulners); для IP/доменов/URL/хешей `C` не applicable и не меняет балл.

Максимум 100 позволяет продемонстрировать все четыре уровня риска на связке Suricata + VirusTotal. Выбор модели задаётся явно (`risk.model` в `config.json` или `--risk-model`); автоматического переключения при отказе API или privacy skip нет. Баллы `baseline_v1` и `multi_v1` несопоставимы как единая шкала.

## 2. Модель `multi_v1` (включается явно: `--risk-model multi_v1`)

`R = clamp(L + V + K + U + H + C, 0, 100)`

| Компонент | Источник | Формула | Максимум |
|---|---|---|---:|
| `L` | Локальная телеметрия | `min(2N, 20) + S`, где `S = 10/5/2` для наиболее серьёзного alert severity `1/2/3`, `0` при отсутствии | 30 |
| `V` | VirusTotal v3 | `min(5M + 2P, 25)` по прямому (`direct`) результату с валидным `last_analysis_stats` | 25 |
| `K` | Kaspersky OpenTIP | Подтверждённая зона `Zone` **того же типа объекта** (см. таблицу ниже) | 20 |
| `U` | urlscan.io | Максимум по релевантным отчётам: `direct malicious = 10`, `direct suspicious = 5`, `indirect malicious-context = 3`, иначе 0. Только при разрешённом политикой lookup URL | 10 |
| `H` | Hybrid Analysis | Максимум по релевантным отчётам: `direct malicious = 15`, `direct suspicious = 7`, `indirect malicious-context = 5`, иначе 0. Только при разрешённом lookup хеша и IOC типа hash | 15 |
| `C` | Vulners | `min(4 × CVSS, 40)` по прямому результату для IOC типа `CVE` (официальный CVSS NVD, при его отсутствии — CNA из `/search/id`). EPSS, CISA KEV и AI-скор сохраняются в отчёте как контекст | 40 |

Семантика зон OpenTIP (`Zone`):

| Zone | IP / domain / URL | Hash |
|---|---|---|
| Red | Dangerous → **20** | Malware → **20** |
| Orange | Not trusted → **10** | Не используется → **0 (unknown)** |
| Yellow | Adware and other → **5** | Adware and other → **5** |
| Green | 0 | 0 |
| Grey / нет данных / незнакомое | 0 (**unknown**, не benign) | 0 (**unknown**, не benign) |

Правила v1.1:
- `N` — число уникальных локальных подозрительных наблюдений: `alert_count + anomaly_count` (дедуплицированные DNS-аномалии). Пакеты, flows и штатные соединения в `N` не входят.
- **U** при дефолтной политике (`allow_full_urls=false`) **не applicable** для scoring: даёт 0 и не входит в знаменатель `complete`.
- **H** applicable только для IOC типа MD5/SHA1/SHA256 при `allow_file_hashes=true` (или в DEMO). Поиск IP/host через `/search/terms` даёт контекст, но не балл H.
- **C** (Vulners) applicable только для IOC типа `CVE`. CVE извлекаются из `alert.metadata.cve`, `alert.references` и текста сигнатуры Suricata либо задаются вручную (`--ioc CVE-2026-3909`). При отсутствии CVSS (`0.0` / не оценено) `C = 0`, вердикт `unknown`.
- При дефолтной политике для IP/домена максимум `multi_v1` = `L + V + K` = **75**.
- **OTX и ThreatFox** добавляют sightings, внешние даты, confidence и ссылки, но **не увеличивают score v1**.
- Устаревший кэш (`cache_state=stale`) и косвенные совпадения VT/OpenTIP дают 0 баллов. Балл **не перенормируется** при недоступности API.

## 3. Уровни и состояния оценки

Уровни по умолчанию: `0–19 low`, `20–49 medium`, `50–74 high`, `75–100 critical`. Границы настраиваются (`1 <= medium < high < critical <= 100`).

| `assessment_state` | Условие | Отображение |
|---|---|---|
| `complete` | Есть локальные наблюдения, все **applicable** scoring-источники информативны, нет stale-данных | Числовой балл и уровень в рамках применимых источников |
| `preliminary` | Нет локальных наблюдений (`no_local_evidence`), или часть applicable scoring-источников не дала вердикта (например `policy_skipped`), или есть stale-данные | Числовой балл и уровень с предупреждением в CLI, JSON/CSV, PNG и Telegram |
| `insufficient` | Нет ни содержательных локальных наблюдений, ни внешних вердиктов | Принудительно `score=0`, `level=low`, явная пометка «не оценено достоверно», требуется проверка аналитиком |

В знаменатель `complete` **не входят**: отключённые провайдеры, `unsupported` для данного типа IOC, а также источники, исключённые privacy по типу (U без `allow_full_urls`, H для не-хешей или без `allow_file_hashes`).

## 4. Полнота данных (Coverage)

Для каждого IOC считаются: `configured`, `applicable` (поддерживаемый тип **и** разрешённый политикой), `attempted`, `successful` (`ok`/`not_found`), `informative` (содержательный вердикт/контекст), `freshness` — отдельно для scoring-группы (`2/2 applicable scoring sources informative`).

## 5. Контрольные примеры (проверены в `tests/unit/test_risk.py` и `test_v11_requirements.py`)

| N, severity | VT M/P | K | U | H | `multi_v1` | `baseline_v1` |
|---|---|---|---|---|---:|---:|
| 1, 3 | 0/0 | unknown | unknown | unknown | 4 low (preliminary) | 4 low |
| 5, 2 | 1/0 | Yellow | not_found | not_found (hash) | 25 medium (complete) | 38 medium |
| 8, 1 | 2/0 | Red | not_found | not_found (hash) | 56 high (complete) | 68 high |
| 12, 1 | 8/0 | Red | direct malicious | direct malicious (явно разрешены URL/hash) | 100 critical (complete) | 100 critical |
| 12, 1 | 8/0 | unavailable | unavailable | unavailable | 55 high (preliminary) | 100 critical (preliminary) |
| 12, 1 | 8/0 | policy_skipped | policy_skipped | policy_skipped (типы разрешены) | 55 high (preliminary) | 100 critical (preliminary) |
| 12, 1 (IP, default privacy) | 8/0 | Red | не applicable | не applicable | **75 critical (complete, 2/2)** | 100 critical |
