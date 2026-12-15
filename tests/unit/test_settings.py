from __future__ import annotations

import json

from tmh.settings import load_settings


def test_env_allow_file_hashes_overrides_config(tmp_path) -> None:
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"privacy": {"allow_file_hashes": False}}),
        encoding="utf-8",
    )

    settings = load_settings(config, env={"TMH_ALLOW_FILE_HASHES": "true"})

    assert settings.section("privacy")["allow_file_hashes"] is True
