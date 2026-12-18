from __future__ import annotations

from tmh.web.server import WebJob, _build_argv


def test_web_related_pass_flag_reaches_cli(tmp_path) -> None:
    job = WebJob(id="web-related-test", mode="live", full=False)
    argv = _build_argv(
        job,
        {
            "risk_model": "baseline_v1",
            "related_pass": True,
            "allowlist": "8.8.8.8",
            "iocs": "8.8.8.8",
        },
        tmp_path,
    )
    assert "--related-pass" in argv
    assert "--allowlist" in argv
