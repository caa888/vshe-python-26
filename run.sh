#!/usr/bin/env bash
# Единая точка запуска TMH (бинарник или исходники) из рабочего каталога.
# По умолчанию используется текущий каталог ($PWD) или TMH_WORKDIR; без аргументов запускается веб-интерфейс.
set -euo pipefail
export PYTHONUNBUFFERED=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="${TMH_WORKDIR:-$PWD}"

if [[ ! -d "$WORKDIR" ]]; then
  echo "Рабочий каталог не существует: $WORKDIR" >&2
  exit 2
fi
WORKDIR="$(cd "$WORKDIR" && pwd)"

if [[ -n "${TMH_BIN:-}" ]]; then
  CMD=("$TMH_BIN")
elif [[ -x "$SCRIPT_DIR/tmh" ]]; then
  CMD=("$SCRIPT_DIR/tmh")
elif [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
  CMD=("$SCRIPT_DIR/.venv/bin/python" "$SCRIPT_DIR/main.py")
elif [[ -x "$SCRIPT_DIR/dist/tmh" ]]; then
  CMD=("$SCRIPT_DIR/dist/tmh")
else
  echo "Не найден исполняемый файл tmh или .venv/bin/python рядом со скриптом $SCRIPT_DIR" >&2
  exit 1
fi

cd "$WORKDIR"
mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports

has_workdir=0
has_mode=0
for arg in "$@"; do
  case "$arg" in
    --workdir|--workdir=*) has_workdir=1 ;;
    --web|--demo|--live|--offline|--setup|--console|--client|--client=*|-h|--help|--version) has_mode=1 ;;
  esac
done

if [[ "$has_mode" -eq 0 ]]; then
  set -- --web "$@"
fi

if [[ "$has_workdir" -eq 0 ]]; then
  set -- --workdir "$WORKDIR" "$@"
fi

exec "${CMD[@]}" "$@"
