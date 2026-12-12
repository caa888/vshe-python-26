# Отчёт Threat Monitor & Hunter — кейс `case-20261212-120000-bbc3fd41`

- **Режим:** `demo`
- **Модель риска:** `multi_v1` (учебный приоритет расследования, не CVSS)
- **Настройки (SHA256):** `d7e771d0b25ac6d38dfd1e80378df8af63e261dae1a645a807772b94d09bae2f`
- **Окно анализа:** `2026-12-12T09:09:00+00:00` — `2026-12-12T10:09:00+00:00`

## Сводка

| Уровень | Количество IOC |
|---|---:|
| low | 5 |
| medium | 1 |
| high | 1 |
| critical | 1 |

## Приоритеты расследования

| IOC | Origin | Alerts | Аномалии | Score | Уровень | Состояние | Покрытие |
|---|---|---:|---:|---:|---|---|---|
| `ip:203[.]0[.]113[.]10` | observed | 12 | 0 | 100 | critical | complete | 4/4 scoring |
| `ip:198[.]51[.]100[.]20` | observed | 8 | 0 | 56 | high | complete | 4/4 scoring |
| `ip:198[.]51[.]100[.]44` | observed | 5 | 0 | 25 | medium | complete | 4/4 scoring |
| `domain:update-sync[.]example[.]com` | observed | 0 | 1 | 2 | low | complete | 4/4 scoring |
| `md5:d41d8cd98f00b204e9800998ecf8427e` | observed | 0 | 0 | 0 | low | complete | 3/3 scoring |
| `sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709` | observed | 0 | 0 | 0 | low | complete | 3/3 scoring |
| `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | observed | 0 | 0 | 0 | low | complete | 3/3 scoring |
| `ip:192[.]0[.]2[.]50` | manual | 0 | 0 | 0 | low | insufficient | 0/4 scoring |

## Ограничения

- Risk Score — учебный приоритет расследования, не CVSS и не вероятность компрометации
- Отсутствие вердикта (unknown/not_found) не означает безопасность
- Реагирование выполняется в режиме имитации; сетевое состояние не изменяется
