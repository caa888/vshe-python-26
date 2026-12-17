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

python_can_run_tmh() {
  local py="$1"
  [[ -f "$SCRIPT_DIR/main.py" ]] || return 1
  [[ -n "$py" && -x "$py" ]] || return 1
  (cd "$SCRIPT_DIR" && PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" "$py" -c 'import tmh.cli' >/dev/null 2>&1)
}

if [[ -n "${TMH_BIN:-}" ]]; then
  if [[ ! -f "$TMH_BIN" || ! -x "$TMH_BIN" ]]; then
    echo "TMH_BIN не является исполняемым файлом: $TMH_BIN" >&2
    exit 1
  fi
  CMD=("$TMH_BIN")
elif [[ -f "$SCRIPT_DIR/tmh" && -x "$SCRIPT_DIR/tmh" ]]; then
  CMD=("$SCRIPT_DIR/tmh")
elif [[ -f "$SCRIPT_DIR/dist/tmh" && -x "$SCRIPT_DIR/dist/tmh" ]]; then
  CMD=("$SCRIPT_DIR/dist/tmh")
elif python_can_run_tmh "$SCRIPT_DIR/.venv/bin/python"; then
  CMD=("$SCRIPT_DIR/.venv/bin/python" "$SCRIPT_DIR/main.py")
elif python_can_run_tmh "$(command -v python3 || true)"; then
  CMD=("$(command -v python3)" "$SCRIPT_DIR/main.py")
else
  echo "Не найден рабочий Python для TMH. Установите зависимости:" >&2
  echo "  python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt" >&2
  echo "Или соберите бинарник: ./scripts/build_binary.sh" >&2
  exit 1
fi

cd "$WORKDIR"

has_workdir=0
has_mode=0
readonly_info=0
for arg in "$@"; do
  case "$arg" in
    --workdir|--workdir=*) has_workdir=1 ;;
    --web|--demo|--demo-malware|--live|--offline|--setup|--console|--client|--client=*|--console-sampler*|-h|--help|--version) has_mode=1 ;;
    -h|--help|--version) readonly_info=1 ;;
  esac
done

if [[ "$readonly_info" -eq 0 ]]; then
  mkdir -p workspace/input workspace/profiles workspace/cache workspace/reports
fi

if [[ "$has_mode" -eq 0 ]]; then
  set -- --web "$@"
fi

if [[ "$has_workdir" -eq 0 ]]; then
  set -- --workdir "$WORKDIR" "$@"
fi

exec "${CMD[@]}" "$@"
