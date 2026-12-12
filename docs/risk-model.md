# Модель риска TMH (v1.0)

Risk Score — **учебный приоритет расследования**, а не CVSS, не вероятность компрометации и не автоматический вердикт об инциденте.

## 1. Модель `multi_v1` (основная)

`R = clamp(L + V + K + U + H, 0, 100)`

| Компонент | Источник | Формула | Максимум |
|---|---|---|---:|
| `L` | Локальная телеметрия | `min(2N, 20) + S`, где `S = 10/5/2` для наиболее серьёзного alert severity `1/2/3`, `0` при отсутствии | 30 |
| `V` | VirusTotal v3 | `min(5M + 2P, 25)` по прямому (`direct`) результату с валидным `last_analysis_stats` | 25 |
| `K` | Kaspersky OpenTIP | Подтверждённая зона: `Red = 20`, `Orange = 10`, `Yellow = 5`, иное/незнакомое = 0 | 20 |
| `U` | urlscan.io | Максимум по релевантным отчётам: `direct malicious = 10`, `direct suspicious = 5`, `indirect malicious-context = 3`, иначе 0 | 10 |
| `H` | Hybrid Analysis | Максимум по релевантным отчётам: `direct malicious = 15`, `direct suspicious = 7`, `indirect malicious-context = 5`, иначе 0 | 15 |

- `N` — число уникальных локальных подозрительных наблюдений: `alert_count + anomaly_count` (дедуплицированные DNS-аномалии). Пакеты, flows и штатные соединения в `N` не входят.
- `M`, `P` — неотрицательные целые `malicious` и `suspicious` из VT `last_analysis_stats`.
- **OTX и ThreatFox** добавляют sightings, внешние даты, confidence и ссылки, но **не увеличивают score v1** (во избежание двойного учёта пересекающихся источников).
- Устаревший кэш (`cache_state=stale`) и косвенные совпадения VT/OpenTIP дают 0 баллов, но отображаются в отчёте.
- Балл **не перенормируется** при недоступности API.

## 2. Модель `baseline_v1` (воспроизводимый вертикальный срез P0)

`R = clamp(min(4N, 40) + S0 + min(8M + 4P, 40), 0, 100)`, где `S0 = 20/10/5` для severity `1/2/3`.

Максимум 100 позволяет продемонстрировать все четыре уровня риска на связке Suricata + VirusTotal. Выбор модели задаётся явно (`risk.model` в `config.json` или `--risk-model`), автоматического переключения при отказе API нет. Баллы `baseline_v1` и `multi_v1` несопоставимы как единая шкала.

## 3. Уровни и состояния оценки

Уровни по умолчанию: `0–19 low`, `20–49 medium`, `50–74 high`, `75–100 critical`. Границы настраиваются (`1 <= medium < high < critical <= 100`).

| `assessment_state` | Условие | Отображение |
|---|---|---|
| `complete` | Есть локальные наблюдения, все применимые scoring-источники информативны, нет stale-данных | Числовой балл и уровень в рамках применимых источников |
| `preliminary` | Нет локальных наблюдений (`no_local_evidence`), или часть scoring-источников не дала вердикта, или есть stale-данные | Числовой балл и уровень с предупреждением о предварительности |
| `insufficient` | Нет ни содержательных локальных наблюдений, ни внешних вердиктов | Принудительно `score=0`, `level=low`, явная пометка «не оценено достоверно», требуется проверка аналитиком |

## 4. Полнота данных (Coverage)

Для каждого IOC считаются: `configured`, `applicable` (поддерживающие тип IOC), `attempted`, `successful` (`ok`/`not_found`), `informative` (содержательный вердикт/контекст), `freshness` — отдельно для scoring-группы (`2/4 applicable scoring sources informative`).

## 5. Контрольные примеры (проверены в `tests/unit/test_risk.py`)

| N, severity | VT M/P | K | U | H | `multi_v1` | `baseline_v1` |
|---|---|---|---|---|---:|---:|
| 1, 3 | 0/0 | unknown | unknown | unknown | 4 low (preliminary) | 4 low |
| 5, 2 | 1/0 | Yellow | not_found | not_found | 25 medium (complete) | 38 medium |
| 8, 1 | 2/0 | Red | not_found | not_found | 56 high (complete) | 68 high |
| 12, 1 | 8/0 | Red | direct malicious | direct malicious | 100 critical (complete) | 100 critical |
| 12, 1 | 8/0 | missing_key | missing_key | timeout | 55 high (preliminary) | 100 critical (preliminary) |
