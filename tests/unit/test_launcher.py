from __future__ import annotations

from pathlib import Path

import pytest
from tmh.launcher import LauncherError, build_plan


def _fake_binary(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)


def test_build_plan_defaults_to_web_in_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    _fake_binary(tmp_path / "dist" / "tmh")
    monkeypatch.setenv("TMH_WORKDIR", str(work))

    plan = build_plan([], script_dir=tmp_path, cwd=tmp_path)

    assert plan.command == (str(tmp_path / "dist" / "tmh"),)
    assert plan.workdir == work.resolve()
    assert plan.args == ("--workdir", str(work.resolve()), "--web")
    assert plan.readonly is False


def test_build_plan_readonly_flags_have_no_web_or_workdir(tmp_path: Path) -> None:
    _fake_binary(tmp_path / "dist" / "tmh")

    plan = build_plan(["--help"], script_dir=tmp_path, cwd=tmp_path)

    assert plan.readonly is True
    assert "--web" not in plan.args


def test_build_plan_workdir_equals_form_is_replaced(tmp_path: Path) -> None:
    relative = tmp_path / "relative"
    relative.mkdir()
    _fake_binary(tmp_path / "dist" / "tmh")

    plan = build_plan(["--workdir=relative", "--demo"], script_dir=tmp_path, cwd=tmp_path)

    assert plan.workdir == (tmp_path / "relative").resolve()
    assert f"--workdir={(tmp_path / 'relative').resolve()}" in plan.args
    assert "--web" not in plan.args


def test_build_plan_skips_directory_named_tmh(tmp_path: Path) -> None:
    (tmp_path / "tmh").mkdir()
    _fake_binary(tmp_path / "dist" / "tmh")

    plan = build_plan(["--demo"], script_dir=tmp_path, cwd=tmp_path)

    assert plan.command == (str(tmp_path / "dist" / "tmh"),)


def test_build_plan_invalid_tmh_bin_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TMH_BIN", str(tmp_path / "missing"))

    with pytest.raises(LauncherError, match="TMH_BIN"):
        build_plan(["--version"], script_dir=tmp_path, cwd=tmp_path)
