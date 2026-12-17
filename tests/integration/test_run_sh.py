import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_run_sh_ignores_directory_named_tmh(tmp_path):
    """A directory named tmh (the Python package) must not be chosen as binary."""
    shutil.copy(ROOT / "run.sh", tmp_path / "run.sh")
    (tmp_path / "tmh").mkdir()
    dist = tmp_path / "dist"
    dist.mkdir()
    fake = dist / "tmh"
    fake.write_text("#!/bin/sh\necho FAKE_DIST\n")
    fake.chmod(0o755)

    result = subprocess.run(  # noqa: S603 - тестовый запуск своего run.sh
        [str(tmp_path / "run.sh"), "--version"],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "TMH_WORKDIR": str(tmp_path)},
    )

    assert result.returncode == 0, result.stderr
    assert "FAKE_DIST" in result.stdout
    assert "Is a directory" not in result.stderr
