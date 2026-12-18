# Changelog

Все заметные изменения документируются здесь. Формат — Keep a Changelog, версии — SemVer.

## [1.1.0] — 2026-12-15

### Добавлено

- Python-лаунчер `run.py` и веб-интерфейс (`python main.py --web`): запуск DEMO/OFFLINE/LIVE, загрузка EVE/PCAP/Zeek/IOC, ручной IOC и allowlist, валидация полей клиентски и через `/api/validate`, список задач и отчётов, тёмная/светлая тема, адаптивная вёрстка.
- Консольный клиент (`--client status|demo|reports`) и интерактивное меню (`--console`); локальный и удалённый режимы используют общий билдер argv и правила валидации.
- Псевдографика в консоли и sampler: случайные выборы пунктов по весам с seed
  (`--console-sampler`, `--console-sampler-seed`, `--console-sampler-demo`).
- DEMO со сгенерированным Python-образцом: Suricata проверяет PCAP, хеши и
  алерт попадают в оценку риска (`--demo-malware`).
- Python-лаунчер `run.py`; сборка однофайлового бинарника (PyInstaller) и `scripts/build_binary.sh` убраны.
- Расширенный HTML-отчёт: 14 разделов, топология, карты, timeline/replay, hunting, response,
  data sources, evidence & limitations, export.
- Веб-онбординг первого входа с названием **Threat Monitor & Hunter** и описанием
  (флаг `tmh_onboarding_seen` в `localStorage`) и матричный прогресс запуска:
  Canvas-анимация останавливается по `completed`/`failed`, с учётом
  `prefers-reduced-motion`.
- Валидация формы: `/api/validate` отклоняет некорректные IOC/пути, пустые входы
  и LIVE без allowlist до запуска задачи; консольный локальный режим использует
  тот же `prepare_payload`.
- Взаимосвязи одинаковых данных: одинаковые IOC из ручного ввода, файлов и логов
  сливаются в одну находку, а повторный цикл обогащения обновляет существующие
  записи (`merged_existing`) без создания дублей.
- Период хранения/ретроспективы по умолчанию — **1 день**; `--setup` спрашивает
  число дней и сохраняет `retention_days.default`; рекомендации используют этот
  период. Добавлен тест воспроизводимости DEMO (два прогона: counters, IOC/score,
  timeline).
- Действия CI закреплены на commit SHA (checkout/setup-python/gitleaks), чтобы
  соответствовать NFR-07.
- Раздел README «Задание повышенной сложности» с блоками А/Б и картой критериев;
  acceptance обновлён (AT-33/AT-39/AT-40/AT-41, счётчики 175/83%).
- Раздел **Providers & Suricata** в HTML-отчёте и `malware_demo` в `manifest.json`.
- Повторный цикл по связанным IOC (`--related-pass`): только LIVE, проверка политики/allowlist и
  HTTP-бюджет, лимит, счётчики в `enrichment.related_pass`, merge без дублей; URL без полного пути
  запрашивается по host без передачи токена/пути; `policy_denied`, `budget_limited`,
  `truncated_by_limit` видимы в отчёте. В DEMO/OFFLINE — пропуск (`skipped_reason`).
- `docs/report-guide.md`: описание всех 14 разделов отчёта, общих полей TI и счётчиков повторного
  цикла; `docs/screenshots/web-*.png` — онбординг, форма, матричный прогон и Providers & Suricata.
- Suricata 7.0.10 в образе Docker (`bookworm-backports`) и сервис
  `threat-monitor-malware`; `scapy` стал runtime-зависимостью для генерации PCAP.
- Тесты и CI: 175 тестов, покрытие `tmh` ≈ 83%, GitHub Actions с ruff/mypy/pytest/pip-audit/
  gitleaks и Docker smoke (включая встроенный Suricata).

### Удалено

- `scripts/build_binary.sh`, PyInstaller и шаг сборки однофайлового бинарника
  (`dist/tmh`). `run.py` теперь всегда работает через Python-код или активное
  `.venv`; `TMH_BIN` остаётся только для явно указанного уже собранного исполняемого
  файла и не является рекомендуемым путём сборки.

### Изменено

- `run.sh` заменён Python-лаунчером `run.py` (`tmh/launcher.py`): сохранён выбор
  Python/TMH_BIN (при явном `TMH_BIN`)/`.venv`/`python3`, preflight
  `import tmh.cli`, создание `workspace/*`, дефолт `--web`,
  `--workdir`/`TMH_WORKDIR` и коды выхода; добавлены тесты выбора кандидатов,
  отказа при битом `TMH_BIN`, каталога `tmh`, readonly `--help` и
  относительного `--workdir`.
- Модель риска по умолчанию — `baseline_v1`; `multi_v1` включается явно.
- Исправлены: form-encoded запросы Hybrid для не-хешей, `exact_match` у ThreatFox, обработка
  повреждённых строк EVE, отсутствие абсолютных путей в веб-статусе и консольном выводе.
- README переписан: языковые теги, структура репозитория, краткое описание моделей риска.

### Исправлено

- `--client reports` корректно показывает отчёты после DEMO и не требует абсолютного пути.
- Web-сервис не отдаёт локальный рабочий каталог в `/api/status`.

## [1.0.0] — 2026-12-12

### Добавлено

- Базовый анализ Suricata EVE, нормализация, корреляция, риск `baseline_v1`, имитация
  реагирования, CSV/JSON/PNG-отчёт, Telegram-уведомление (имитация в DEMO), Docker, тесты.
- Адаптеры шести TI API и локальные источники (EVE, PCAP через TShark, Zeek, ручной IOC,
  инвентаризация).
- README, документация по ТЗ, acceptance-критериям и модели риска.

[1.1.0]: https://github.com/caa888/vshe-python-26/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/caa888/vshe-python-26/releases/tag/v1.0.0
