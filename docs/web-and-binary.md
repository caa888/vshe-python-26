# Запуск одним бинарником и через Web-интерфейс

> **Примечание к ТЗ v1.1:** в разделах 1.2 и NFR-06 постоянный веб-сервис вынесен за границы базового задания. Поэтому веб-режим реализован как **опциональный** флаг `--web`: стандартный CLI и Docker Compose остаются one-shot задачами без открытых портов и проходят исходную приёмку.

## 1. Что входит в комплект

- **`dist/tmh`** — автономный однофайловый исполняемый файл Linux x86_64 (PyInstaller, ~55 МБ). Python и виртуальное окружение на целевом хосте не требуются. Для разбора PCAP на хосте по-прежнему нужен `tshark`.
- **`run.py`** — Python-лаунчер. Берёт рабочий каталог из текущего каталога (`$PWD`, например `/opt/work`) или переменной `TMH_WORKDIR`. Без аргументов запускает веб-интерфейс; с аргументами передаёт их CLI. Выбирает `TMH_BIN`, `./tmh`, `dist/tmh`, `.venv/bin/python` или `python3` с preflight `import tmh.cli`.
- **`scripts/build_binary.sh`** — пересборка бинарника из исходников (`binutils` + `libpython3.12` + dev-зависимости).

## 2. Установка в `/opt/work`

```bash
# На машине сборки (в каталоге репозитория):
./scripts/build_binary.sh

# Установка в /opt/work:
sudo mkdir -p /opt/work
sudo cp dist/tmh run.py /opt/work/
sudo chmod 755 /opt/work/tmh /opt/work/run.py

# Опционально: скопируйте настройки и ключи (не попадают в Git)
sudo cp config.json /opt/work/config.json
sudo cp .env /opt/work/.env
sudo chmod 600 /opt/work/.env
```

Структура `/opt/work` после первого запуска:

```text
/opt/work/
├── tmh                       # единый бинарник
├── run.py                    # Python-лаунчер
├── config.json               # необязателен: без него используются безопасные значения по умолчанию
├── .env                      # необязателен: ключи TI и Telegram (chmod 600)
└── workspace/
    ├── input/                # сюда помещаются EVE / PCAP / Zeek / IOC файлы
    ├── profiles/             # allowlist и профиль инфраструктуры
    ├── cache/                # локальный кэш TI (раздельно demo/live)
    └── reports/              # сформированные отчёты
```

## 3. Запуск через Web

```bash
cd /opt/work
./run.py
```

В консоль будет выведена ссылка с одноразовым токеном сессии:

```text
=== TMH Web-интерфейс ===
Рабочий каталог: /opt/work
Откройте в браузере: http://127.0.0.1:8080/?token=...
```

- Сервер по умолчанию слушает **только `127.0.0.1:8080`**.
- При первом переходе токен обменивается на `HttpOnly; SameSite=Strict` cookie и удаляется из адресной строки.
- Если сервер запущен на удалённом хосте, пробросьте порт по SSH:
  ```bash
  ssh -L 8080:127.0.0.1:8080 user@<хост>
  # затем откройте выведенную ссылку http://127.0.0.1:8080/?token=... на своём компьютере
  ```
- Для фонового запуска как systemd-сервиса создайте unit с `WorkingDirectory=/opt/work`, `ExecStart=/opt/work/tmh --web`, `User=tmh`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/opt/work/workspace`.

### Возможности веб-интерфейса
1. **Демонстрация без сети:** запуск DEMO (`baseline_v1` или `multi_v1`, опционально `--full`);
   отдельный чекбокс добавляет сгенерированный Python-образец и проверку через Suricata.
2. **Анализ файлов и IOC:**
   - загрузка файлов в `workspace/input/` (лимит 100 МБ, проверка имён);
   - выбор файлов EVE/PCAP/Zeek из `workspace/input/`;
   - ручной ввод IOC и allowlist;
   - режимы `OFFLINE` (без сети) и `LIVE` (только по allowlist, с флагами `--deep`, `--allow-full-urls`, `--allow-file-hashes`, `--notify`).
3. **Живой прогресс и задачи:** в оверлее выполнения отображается текущий этап пайплайна (чтение входов → локальная детекция → TI-обогащение по каждому IOC → запись отчётов) и заполнение полосы прогресса; по завершении показывается сводка доставки Telegram (`отправлено / пропущено / ошибок`).
4. **Интерактивный дашборд результатов:** открывается автоматически после завершения задачи или по кнопке «Дашборд» у любого сохранённого отчёта. Содержит:
   - диаграмму распределения IOC по уровням риска (`critical` / `high` / `medium` / `low`) и состояниям оценки;
   - горизонтальную диаграмму топ-5 IOC по числу наблюдений;
   - матрицу статусов всех TI-провайдеров (`ok`, `not_found`, `missing_key`, `policy_skipped`);
   - фильтруемую по уровню и поиску таблицу IOC с раскрывающимися карточками (вердикты провайдеров, вклад в риск и статус/причина отправки Telegram).
5. **Сохранённые отчёты:** просмотр на дашборде, открытие `report.html` и скачивание `report.csv`, `report.json`, `manifest.json` и графиков прямо из браузера.

### Онбординг и матричная анимация

- При открытии `/` показывается оверлей «Что это за утилита»: название TMH, назначение (пассивный разбор логов/IOC, корреляция, Risk Score, отчёт) и кнопка **Далее**. До нажатия основная форма заблокирована оверлеем.
- При запуске задачи открывается полноэкранный оверлей с Canvas-анимацией в стиле «Матрицы». Анимация запускается вместе с POST `/api/run` и останавливается, когда `/api/jobs` показывает `completed` или `failed`; в этом же оверлее появляется результат и кнопка **Открыть отчёт** (или текст ошибки). Закрыть оверлей можно только после завершения задачи.
- При `prefers-reduced-motion: reduce` матрица рисуется статикой, а не анимируется.

### Providers & Suricata в отчёте

HTML-отчёт получил раздел **Providers & Suricata**: статус и режим Suricata (binary/docker), хеши и артефакты сгенерированного образца, список алертов с `flow_id`, а также таблица результатов всех TI-провайдеров по IOC. `report.json` сохраняет `malware_demo`, а `manifest.json` дополнительно включает `malware_demo`, чтобы статус Suricata был виден в манифесте артефактов.

### Повторный цикл по связанным IOC

Если первому ответу нужен глубокий контекст (`--deep`/`--full`), в `ProviderResult.related` могут быть
связанные IOC. Чекбокс **«Повторный цикл по связанным IOC»** (CLI `--related-pass`,
`enrichment.related_pass`) включает второй, конечный проход: кандидаты берутся только из `related`,
исключают уже проанализированные IOC, ограничиваются `related_pass_limit` (по умолчанию 20) и проходят
ту же политику/allowlist/HTTP-бюджет. Запрос идёт без повторного глубокого раскрытия; результат
добавляется отдельным finding с origin `related` (или сливается с существующей находкой без дубля),
а `report.json`/отчёт содержит счётчики `enrichment.related_pass`:
`enabled`, `candidates`, `queried`, `findings_added`, `policy_denied`, `budget_limited`,
`truncated_by_limit`, `merged_existing`, `unsupported`, `skipped_reason`. Отказ по политике остаётся
видимым как `policy_skipped` на находке, но не считается обогащением; в `DEMO`/`OFFLINE` и при
отсутствии `related` дополнительных запросов нет; реальные блокировки не выполняются.

Подробное описание всех разделов отчёта, общих полей TI и источников — в
[гайде отчёта](report-guide.md).

### Скриншоты веб-интерфейса

- [Онбординг](screenshots/web-onboarding.png)
- [Основная форма](screenshots/web-main.png)
- [Матричная анимация](screenshots/web-matrix.png)
- [Providers & Suricata](screenshots/web-report.png)

Скриншоты лежат в `docs/screenshots/`; после изменения UI их следует переснять и обновить гайд.

### Меры безопасности веб-режима
- Привязка к `127.0.0.1` по умолчанию; проверка заголовка `Host` (защита от DNS rebinding).
- Обязательный токен (`X-TMH-Token`, `Authorization: Bearer` или `HttpOnly` cookie), сравнение через `hmac.compare_digest`.
- Защита POST-запросов заголовком `X-Requested-With: XMLHttpRequest` и `SameSite=Strict`.
- Строгая CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- Защита от path traversal при загрузке файлов и отдаче отчётов; симлинки за пределы отчёта не отдаются.
- Политика SEC-02 сохраняется: LIVE без allowlist завершается ошибкой конфигурации до открытия сети.
- Одновременно выполняется только одна задача анализа; веб-интерфейс не выполняет команды ОС и не меняет сетевые настройки.

## 4. Запуск бинарника из CLI

```bash
cd /opt/work

# Справка
./tmh --help

# Быстрый DEMO (~14 с)
./run.py --demo

# Полный DEMO
./run.py --demo --full --ioc-file examples/ioc.txt

# Явное указание рабочего каталога из любой точки
/opt/work/tmh --workdir /opt/work --offline --logs /opt/work/workspace/input/eve.json

# LIVE по allowlist
./run.py --live --logs /opt/work/workspace/input/eve.json \
  --allowlist /opt/work/workspace/profiles/approved_iocs.txt
```

Если `config.json` в `/opt/work` отсутствует и `--config` не передан, используются встроенные настройки по умолчанию. Явно указанный несуществующий `--config` по-прежнему приводит к ошибке с кодом `2`.

### Docker: Suricata внутри образа

Образ `runtime` содержит `tshark` и Suricata 7.0.10 из Debian bookworm-backports.
Сервис `threat-monitor-malware` запускает `--demo --demo-malware --full --workdir /workspace
--output /workspace/reports/demo-malware` в `network_mode: none`; Suricata работает локально
внутри контейнера, без Docker-сокета и внешнего контейнера. Отчёт и манифест содержат
`malware_demo` со статусом, хешами, режимом `binary` и алертами.

```bash
docker compose build
docker compose run --rm threat-monitor-malware
```

На хосте Suricata может отсутствовать: тогда `--demo-malware` использует
`docker.io/jasonish/suricata:latest` (или код 2, если ни локального бинарника, ни Docker нет).

## 5. Консольный CLI-клиент

Консольный клиент (`tmh/console_client.py`) работает на стандартной библиотеке и входит в единый бинарник.

### Интерактивное меню
```bash
cd /opt/work
./run.py --console          # или ./tmh --console
```
Меню в терминале (требуется TTY; при запуске в pipe/CI выводит подсказку и завершается кодом 0):
1. Быстрый DEMO.
2. Полный DEMO (`--full`).
3. Проверка ручного IOC (локально или LIVE по VirusTotal с автоматическим созданием allowlist в `workspace/profiles/console_allowlist.txt`).
4. Просмотр последних отчётов и сводной таблицы IOC (defanged, alerts, аномалии, score, уровень, состояние, полнота).
5. Статус окружения и список настроенных ключей (только имена переменных, без значений).

### Одноразовые команды клиента
```bash
./run.py --client status        # JSON со статусом каталога, ключами и числом отчётов
./run.py --client demo          # быстрый DEMO + таблица результатов в консоли
./run.py --client demo --full   # полный DEMO
./run.py --client reports       # список последних отчётов
```

### Управление запущенным веб-сервером из консоли
Если `./run.py` уже запущен в режиме `--web`, консольный клиент может работать как тонкий HTTP-клиент к его API:
```bash
export TMH_WEB_TOKEN='<токен_из_стартовой_ссылки>'
./tmh --client status  --server http://127.0.0.1:8080
./tmh --client demo --full --server http://127.0.0.1:8080
./tmh --client reports --server http://127.0.0.1:8080
./tmh --console --server http://127.0.0.1:8080
```
Токен передаётся только в заголовке `X-TMH-Token` и не выводится в консоль. Цветной вывод автоматически отключается при перенаправлении в pipe или установленной переменной `NO_COLOR`.
