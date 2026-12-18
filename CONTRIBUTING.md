# Вклад в TMH

Спасибо, что хотите помочь проекту. Ниже — как быстро запустить окружение, что считается
приемлемым изменением и как оформить запрос.

## Требования

- Python 3.12+.
- Git.
- Для анализа PCAP на хосте — `tshark` (в Docker-образе уже установлен).

## Настройка

```bash
git clone https://github.com/caa888/vshe-python-26.git
cd vshe-python-26

python -m venv .venv
source .venv/bin/activate            # bash/zsh; Windows: .venv\Scripts\activate
# fish: source .venv/bin/activate.fish

pip install -r requirements.txt
pip install -r requirements-dev.txt
```

Секреты создаются локально и **не коммитятся**:

```bash
cp .env.example .env
# при необходимости вписать ключи в .env (файл в .gitignore)
```

## Проверка изменений

Перед открытием PR запустите:

```bash
ruff check tmh tests examples
ruff format --check tmh tests examples
mypy tmh/domain tmh/application tmh/settings.py
python -m pytest -q
```

Полный прогон с покрытием:

```bash
python -m pytest --cov=tmh --cov-report=term-missing
```

Ожидаемо: тесты зелёные, покрытие `tmh` не падает ниже 70%, `ruff` и `mypy` без замечаний.
Для сборки и запуска в Docker достаточно `docker compose build` и
`docker compose run --rm threat-monitor-offline --demo`.

## Как делать изменения

1. Создайте ветку от актуального `main`: `git switch -c fix/short-description`.
2. Вносите маленькие, цельные изменения. Одна задача — один PR.
3. Добавьте тест, если меняется поведение: unit-тест для логики, интеграционный — для CLI/Web.
4. Обновите документацию, если изменились команды, флаги или формат отчёта.
5. Проверьте, что в диффе нет секретов, локальных путей и файлов `workspace/`.
6. Откройте PR: опишите проблему, решение, как проверяли и какие файлы затронуты.

Коммиты оформляем в стиле Conventional Commits:

```
fix(web): remove workdir path from status response
docs(readme): describe project structure
test(risk): cover insufficient assessment state
```

## Что нельзя коммитить

- `.env` и любые ключи/API-токены (`.env` в `.gitignore`);
- реальные логи, дампы PCAP, профили инфраструктуры и отчёты из `workspace/`;
- сгенерированные артефакты с абсолютными путями и именами пользователей;
- изменения, скрывающие или обходящие политики приватности (`privacy.*`), allowlist и блокировку
  нестандартных/внутренних диапазонов — это часть безопасности, а не деталь реализации.

## Стиль и архитектура

- Код разделен на слои: `tmh/domain` — правила и модели, `tmh/application` — оркестрация,
  `tmh/adapters` — источники, API, рендеринг, `tmh/cli.py` — интерфейс.
- Внешние вызовы идут через порты (`tmh/application/ports.py`), поэтому тесты не ходят в сеть.
- Ошибки и частичная полнота должны быть видны: `manifest.json` и `report.json` несут
  `status`, `assessment_state` и счётчики по источникам.
- Не добавляйте LLM-вызовы, активное сканирование или изменение системных настроек: они вне
  границ проекта.

## Отчёт о проблеме

Опишите, что происходит, как воспроизвести (команда, входные файлы, окружение), ожидаемый и
фактический результат. Не прикладывайте реальные ключи и чувствительные данные — используйте
синтетические фикстуры из `examples/` или создайте свои.

## Лицензия

Проект распространяется по MIT. Внешние компоненты перечислены в `THIRD_PARTY_NOTICES.md`.
