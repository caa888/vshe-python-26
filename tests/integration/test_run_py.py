from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _copy_launcher(tmp_path: Path) -> None:
    shutil.copy(ROOT / "run.py", tmp_path / "run.py")


def _fake_binary(path: Path, log: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {log.as_posix()}\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def _run(
    tmp_path: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
    workdir: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env.pop("TMH_BIN", None)
    env["TMH_WORKDIR"] = str(workdir or (tmp_path / "work"))
    if env_extra:
        env.update(env_extra)
    Path(env["TMH_WORKDIR"]).mkdir(parents=True, exist_ok=True)
    return subprocess.run(  # noqa: S603 - test launches the repository's own run.py
        [sys.executable, str(tmp_path / "run.py"), *args],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _args(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines()


def _has_pair(args: list[str], flag: str, value: str) -> bool:
    return any(args[index] == flag and args[index + 1] == value for index in range(len(args) - 1))


def test_default_web_and_workspace_dirs(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(tmp_path, [])

    assert result.returncode == 0, result.stderr
    args = _args(log)
    assert "--web" in args
    assert _has_pair(args, "--workdir", str((tmp_path / "work").resolve()))
    for name in ("input", "profiles", "cache", "reports"):
        assert (tmp_path / "work" / name).is_dir()


def test_explicit_mode_does_not_add_web(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(tmp_path, ["--demo"])

    assert result.returncode == 0, result.stderr
    args = _args(log)
    assert "--demo" in args
    assert "--web" not in args


@pytest.mark.parametrize(
    "args",
    [
        ["--live"],
        ["--offline"],
        ["--setup"],
        ["--console"],
        ["--console-sampler", "5"],
        ["--client", "status"],
        ["--demo-malware"],
        ["--interactive"],
    ],
)
def test_mode_like_flags_do_not_add_web(tmp_path: Path, args: list[str]) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(tmp_path, args)

    assert result.returncode == 0, result.stderr
    assert "--web" not in _args(log)


def test_help_is_readonly_and_has_no_workspace_side_effects(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(tmp_path, ["--help"])

    assert result.returncode == 0, result.stderr
    args = _args(log)
    assert "--help" in args
    assert "--web" not in args
    for name in ("input", "profiles", "cache", "reports"):
        assert not (tmp_path / "work" / name).exists()


def test_invalid_tmh_bin_does_not_fallback(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(
        tmp_path,
        ["--version"],
        env_extra={"TMH_BIN": str(tmp_path / "missing-bin")},
    )

    assert result.returncode == 1
    assert "TMH_BIN" in result.stderr
    assert not log.exists()


def test_directory_named_tmh_does_not_block_dist_binary(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    (tmp_path / "tmh").mkdir()
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)

    result = _run(tmp_path, ["--version"])

    assert result.returncode == 0, result.stderr
    assert "--version" in _args(log)


def test_missing_workspace_candidates_produce_actionable_error(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    # No main.py, no binaries and no usable Python: the launcher must fail clearly.
    (tmp_path / "work").mkdir()

    result = _run(tmp_path, ["--version"])

    assert result.returncode == 1
    assert "Не найден рабочий Python" in result.stderr


def test_python_candidate_is_used_without_dist_binary(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    (tmp_path / "main.py").write_text("", encoding="utf-8")
    log = tmp_path / "args.txt"
    fake_python = tmp_path / ".venv" / "bin" / "python"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-c" ]; then exit 0; fi\n'
        f"printf '%s\\n' \"$@\" > {log.as_posix()}\n",
        encoding="utf-8",
    )
    fake_python.chmod(0o755)

    result = _run(tmp_path, ["--version"])

    assert result.returncode == 0, result.stderr
    args = _args(log)
    assert str(tmp_path / "main.py") in args
    assert "--version" in args


def test_tmh_bin_overrides_dist_binary(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    dist_log = tmp_path / "dist.txt"
    bin_log = tmp_path / "bin.txt"
    _fake_binary(tmp_path / "dist" / "tmh", dist_log)
    _fake_binary(tmp_path / "custom-tmh", bin_log)

    result = _run(
        tmp_path,
        ["--version"],
        env_extra={"TMH_BIN": str(tmp_path / "custom-tmh")},
    )

    assert result.returncode == 0, result.stderr
    args = _args(bin_log)
    assert "--version" in args
    assert not dist_log.exists()


def test_invalid_workdir_exits_with_code_2(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)
    missing = tmp_path / "missing"

    result = _run(tmp_path, ["--workdir", str(missing), "--demo"])

    assert result.returncode == 2
    assert "Рабочий каталог не существует" in result.stderr
    assert not log.exists()


@pytest.mark.skipif(os.name == "nt", reason="launcher uses POSIX shell fixtures")
def test_relative_workdir_is_resolved(tmp_path: Path) -> None:
    _copy_launcher(tmp_path)
    log = tmp_path / "args.txt"
    _fake_binary(tmp_path / "dist" / "tmh", log)
    (tmp_path / "relative-work").mkdir()

    result = _run(tmp_path, ["--workdir", "relative-work", "--demo"])

    assert result.returncode == 0, result.stderr
    args = _args(log)
    assert _has_pair(args, "--workdir", str((tmp_path / "relative-work").resolve()))
    assert (tmp_path / "relative-work" / "reports").is_dir()
