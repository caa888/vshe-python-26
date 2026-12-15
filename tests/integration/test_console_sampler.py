from __future__ import annotations

import sys
from collections.abc import Callable

from tmh import cli
from tmh.console_tui import run_sampler


def _actions(calls: list[str]) -> dict[str, Callable[[], int]]:
    return {
        "status": lambda: (calls.append("status"), 0)[1],
        "reports": lambda: (calls.append("reports"), 0)[1],
        "demo": lambda: (calls.append("demo"), 0)[1],
    }


WEIGHTS = {"status": 5, "reports": 3, "demo": 2}
LABELS = {"status": "Статус", "reports": "Отчёты", "demo": "DEMO"}


def test_sampler_draws_pseudographics_and_is_deterministic(capsys, tmp_path) -> None:
    calls: list[str] = []

    def draw(seed: int) -> list[str]:
        calls.clear()
        rc = run_sampler(
            30,
            _actions(calls),
            WEIGHTS,
            labels=LABELS,
            seed=seed,
        )
        assert rc == 0
        return list(calls)

    first = draw(42)
    second = draw(42)
    assert first == second
    assert len(first) == 30
    assert set(first) <= set(WEIGHTS)

    out = capsys.readouterr().out
    assert "TMH SAMPLER" in out
    assert "█" in out and "░" in out

    from tmh.console_client import ConsoleClient

    client = ConsoleClient.create(workdir=tmp_path)
    assert client.run_sampler(6, seed=3) == 0
    rendered = capsys.readouterr().out
    assert "┌" in rendered and "СТАТУС" in rendered


def test_sampler_includes_demo_when_weighted(capsys) -> None:
    calls: list[str] = []

    rc = run_sampler(
        60,
        _actions(calls),
        {"status": 1, "reports": 1, "demo": 1},
        labels=LABELS,
        seed=5,
    )
    assert rc == 0
    assert {"status", "reports", "demo"} <= set(calls)


def test_cli_sampler_runs_without_tty(tmp_path, capsys) -> None:
    rc = cli.main(["--workdir", str(tmp_path), "--console-sampler", "5"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "TMH SAMPLER" in out
    assert "█" in out
    assert "Итог: 5/5 успешно" in out


def test_sampler_rejects_zero_steps(capsys) -> None:
    rc = run_sampler(0, {"status": lambda: 0}, {"status": 1}, out=sys.stdout)
    assert rc == 2
    assert "хотя бы одно" in capsys.readouterr().out
