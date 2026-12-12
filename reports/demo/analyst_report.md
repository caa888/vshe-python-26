# Отчёт Threat Monitor & Hunter — кейс `case-20261212-120000-f32a3944`

- **Режим:** `demo`
- **Модель риска:** `baseline_v1` (учебный приоритет расследования, не CVSS)
- **Настройки (SHA256):** `32393442e5882f73656e5a81271660c09d95053ad3c7c73a3dc04dab4019e633`
- **Окно анализа:** `2026-12-12T09:09:00+00:00` — `2026-12-12T10:09:00+00:00`

## Сводка

| Уровень | Количество IOC |
|---|---:|
| low | 4 |
| medium | 2 |
| high | 1 |
| critical | 1 |

## Приоритеты расследования

| IOC | Origin | Alerts | Аномалии | Score | Уровень | Состояние | Покрытие |
|---|---|---:|---:|---:|---|---|---|
| `ip:203[.]0[.]113[.]10` | observed | 12 | 0 | 100 | critical | complete | 1/1 scoring |
| `ip:198[.]51[.]100[.]20` | observed | 8 | 0 | 68 | high | complete | 1/1 scoring |
| `ip:198[.]51[.]100[.]44` | observed | 5 | 0 | 38 | medium | complete | 1/1 scoring |
| `domain:update-sync[.]example[.]com` | observed | 0 | 1 | 4 | low | complete | 1/1 scoring |
| `md5:d41d8cd98f00b204e9800998ecf8427e` | observed | 0 | 0 | 0 | low | complete | 1/1 scoring |
| `sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709` | observed | 0 | 0 | 0 | low | complete | 1/1 scoring |
| `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | observed | 0 | 0 | 32 | medium | complete | 1/1 scoring |
| `ip:192[.]0[.]2[.]50` | manual | 0 | 0 | 0 | low | insufficient | 0/1 scoring |

## Ограничения

- Risk Score — учебный приоритет расследования, не CVSS и не вероятность компрометации
- Отсутствие вердикта (unknown/not_found) не означает безопасность
- Реагирование выполняется в режиме имитации; сетевое состояние не изменяется
