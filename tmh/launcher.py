#!/usr/bin/env python3
"""Python launcher for TMH.

The launcher keeps the behavior of the old run.sh: choose a built binary or a
working Python environment, prepare the workspace, default to the web UI, and
exec the real CLI.  It is intentionally stdlib-only so it can run before the
application dependencies are installed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

READONLY_FLAGS = frozenset({"-h", "--help", "--version"})
MODE_FLAGS = frozenset(
    {
        "--demo",
        "--live",
        "--offline",
        "--demo-malware",
        "--setup",
        "--console",
        "--client",
        "--console-sampler",
        "--console-sampler-demo",
        "--interactive",
        "--web",
    }
)
WORKSPACE_DIRS = ("input", "profiles", "cache", "reports")


class LauncherError(Exception):
    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class LaunchPlan:
    command: tuple[str, ...]
    workdir: Path
    args: tuple[str, ...]
    env: dict[str, str]
    readonly: bool


def _workdir_option(argv: Sequence[str]) -> tuple[str | None, bool]:
    """Return (value, present) for --workdir / --workdir=..."""
    for index, arg in enumerate(argv):
        if arg == "--workdir":
            return (argv[index + 1] if index + 1 < len(argv) else None), True
        if arg.startswith("--workdir="):
            return arg.split("=", 1)[1], True
    return None, False


def _without_workdir_values(argv: Sequence[str]) -> list[str]:
    """Drop --workdir and its value so values cannot look like mode flags."""
    result: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--workdir":
            index += 2 if index + 1 < len(argv) else 1
            continue
        if arg.startswith("--workdir="):
            index += 1
            continue
        result.append(arg)
        index += 1
    return result


def _replace_workdir(argv: Sequence[str], workdir: Path) -> list[str]:
    result: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--workdir":
            if index + 1 < len(argv):
                result.extend(("--workdir", str(workdir)))
                index += 2
            else:
                result.append(arg)
                index += 1
            continue
        if arg.startswith("--workdir="):
            result.append(f"--workdir={workdir}")
            index += 1
            continue
        result.append(arg)
        index += 1
    return result


def _has_mode(args: Sequence[str]) -> bool:
    for arg in args:
        if arg in MODE_FLAGS:
            return True
        if arg.startswith("--client=") or arg.startswith("--console-sampler"):
            return True
    return False


def _is_readonly(args: Sequence[str]) -> bool:
    return any(arg in READONLY_FLAGS for arg in args)


def _default_workdir(cwd: Path) -> Path:
    override = os.environ.get("TMH_WORKDIR")
    raw = Path(override).expanduser() if override else cwd
    if not raw.is_absolute():
        raw = cwd / raw
    return raw.resolve()


def _base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _python_env(script_dir: Path) -> dict[str, str]:
    env = _base_env()
    old_path = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join(part for part in (str(script_dir), old_path) if part)
    return env


def _python_can_run(python: Path, script_dir: Path) -> bool:
    if not python.is_file() or not os.access(python, os.X_OK):
        return False
    if not (script_dir / "main.py").is_file():
        return False
    env = _python_env(script_dir)
    try:
        result = subprocess.run(  # noqa: S603 - preflight of a trusted local interpreter
            [str(python), "-c", "import tmh.cli"],
            cwd=str(script_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return False
    return result.returncode == 0


def _select_command(
    script_dir: Path,
    cwd: Path,
    python_check: Callable[[Path, Path], bool],
) -> tuple[tuple[str, ...], dict[str, str]]:
    tmh_bin = os.environ.get("TMH_BIN")
    if tmh_bin:
        candidate = Path(tmh_bin).expanduser()
        if not candidate.is_absolute():
            candidate = cwd / candidate
        candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise LauncherError(f"TMH_BIN не является исполняемым файлом: {candidate}")
        return (str(candidate),), _base_env()

    for candidate in (script_dir / "tmh", script_dir / "dist" / "tmh"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return (str(candidate),), _base_env()

    seen: set[str] = set()
    python_candidates = [
        script_dir / ".venv" / "bin" / "python",
        shutil.which("python3"),
        sys.executable,
    ]
    for raw in python_candidates:
        if not raw:
            continue
        python = Path(raw).expanduser()
        key = os.path.realpath(python)
        if key in seen:
            continue
        seen.add(key)
        if (
            python.is_file()
            and os.access(python, os.X_OK)
            and (script_dir / "main.py").is_file()
            and python_check(python, script_dir)
        ):
            return (str(python), str(script_dir / "main.py")), _python_env(script_dir)

    raise LauncherError(
        "Не найден рабочий Python или бинарник TMH.\n"
        "Установите зависимости:\n"
        "  python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt\n"
        "Затем запустите ./run.py (веб по умолчанию) или ./run.py --console."
    )


def build_plan(
    argv: Sequence[str],
    *,
    script_dir: Path,
    cwd: Path | None = None,
    python_check: Callable[[Path, Path], bool] = _python_can_run,
) -> LaunchPlan:
    script_dir = Path(script_dir).resolve()
    cwd = Path(cwd).resolve() if cwd is not None else Path.cwd()
    workdir_value, workdir_present = _workdir_option(argv)
    if workdir_present and workdir_value is not None:
        workdir = Path(workdir_value).expanduser()
        if not workdir.is_absolute():
            workdir = cwd / workdir
        workdir = workdir.resolve()
    else:
        workdir = _default_workdir(cwd)

    mode_args = _without_workdir_values(argv)
    readonly = _is_readonly(mode_args)
    if (not readonly or not workdir_present) and not workdir.is_dir():
        raise LauncherError(f"Рабочий каталог не существует: {workdir}", exit_code=2)

    args = list(argv)
    if workdir_present and workdir_value is not None:
        args = _replace_workdir(args, workdir)
    else:
        args = ["--workdir", str(workdir), *args]

    if not readonly and not _has_mode(args):
        args.append("--web")

    command, env = _select_command(script_dir, cwd, python_check)
    return LaunchPlan(
        command=command,
        workdir=workdir,
        args=tuple(args),
        env=env,
        readonly=readonly,
    )


def _ensure_workspace(workdir: Path) -> None:
    try:
        for name in WORKSPACE_DIRS:
            (workdir / name).mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise LauncherError(f"Не удалось создать workspace в {workdir}: {exc}") from exc


def execute(plan: LaunchPlan, exec_fn: Callable[..., None] = os.execvpe) -> None:
    try:
        exec_fn(plan.command[0], [*plan.command, *plan.args], plan.env)
    except OSError as exc:
        raise LauncherError(
            f"Не удалось запустить {plan.command[0]}: {exc}",
        ) from exc


def main(
    argv: Sequence[str] | None = None,
    *,
    script_dir: Path | None = None,
    cwd: Path | None = None,
    exec_fn: Callable[..., None] = os.execvpe,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    script_dir = (
        Path(script_dir).resolve()
        if script_dir is not None
        else Path(__file__).resolve().parents[1]
    )
    cwd = Path(cwd).resolve() if cwd is not None else Path.cwd()
    try:
        plan = build_plan(args, script_dir=script_dir, cwd=cwd)
        if not plan.readonly:
            _ensure_workspace(plan.workdir)
        execute(plan, exec_fn=exec_fn)
    except LauncherError as exc:
        print(f"tmh: {exc}", file=sys.stderr)
        return exc.exit_code
    return 0
