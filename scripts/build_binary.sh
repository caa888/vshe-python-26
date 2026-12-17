#!/usr/bin/env bash
# Сборка автономного однофайлового бинарника TMH через PyInstaller.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

if ! "$PYTHON_BIN" -m PyInstaller --version >/dev/null 2>&1; then
  echo "PyInstaller не найден. Установите dev-зависимости: $PYTHON_BIN -m pip install -r requirements-dev.txt" >&2
  exit 1
fi

if ! command -v objdump >/dev/null 2>&1; then
  echo "Требуется objdump (пакет binutils): sudo apt-get install -y binutils" >&2
  exit 1
fi

CLEAN_ARGS=()
if [[ "${CLEAN:-0}" == "1" ]]; then
  CLEAN_ARGS=(--clean)
fi

"$PYTHON_BIN" -m PyInstaller \
  --noconfirm \
  "${CLEAN_ARGS[@]}" \
  --onefile \
  --name tmh \
  --strip \
  --add-data "tmh/reporting/templates:tmh/reporting/templates" \
  --add-data "tmh/reporting/static:tmh/reporting/static" \
  --add-data "examples:examples" \
  --add-data "config.json:." \
  --hidden-import "tmh.web.server" \
  --hidden-import "tmh.web.page" \
  --hidden-import "tmh.console_client" \
  --hidden-import "tmh.console_tui" \
  --hidden-import "tmh.demo_malware" \
  --hidden-import "matplotlib.backends.backend_agg" \
  --exclude-module pytest \
  --exclude-module mypy \
  --exclude-module ruff \
  --exclude-module pip_audit \
  main.py

chmod 755 dist/tmh
echo "Готов бинарник: $ROOT_DIR/dist/tmh"
echo "Установка в /opt/work (атомарно, даже если сервер запущен):"
echo "  sudo mkdir -p /opt/work && sudo cp dist/tmh /opt/work/.tmh.new && sudo mv -f /opt/work/.tmh.new /opt/work/tmh && sudo cp run.py /opt/work/run.py"
