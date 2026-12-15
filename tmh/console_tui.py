"""Pseudo-graphics console UI and a weighted sampler for TMH."""

from __future__ import annotations

import random
import sys
import time
from collections.abc import Callable, Mapping
from typing import Any, TextIO

Action = Callable[[], int]

UNICODE_GLYPHS = {
    "tl": "┌",
    "tr": "┐",
    "bl": "└",
    "br": "┘",
    "h": "─",
    "v": "│",
    "full": "█",
    "empty": "░",
    "arrow": "▶",
}
ASCII_GLYPHS = {
    "tl": "+",
    "tr": "+",
    "bl": "+",
    "br": "+",
    "h": "-",
    "v": "|",
    "full": "#",
    "empty": "-",
    "arrow": ">",
}


def _glyphs(stream: TextIO) -> dict[str, str]:
    encoding = (getattr(stream, "encoding", None) or "ascii").lower()
    try:
        "┌─█".encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return ASCII_GLYPHS
    return UNICODE_GLYPHS


def _clip(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    return text[: width - 1] + "…"


def _box(
    title: str, lines: list[str], *, width: int = 72, glyphs: dict[str, str] | None = None
) -> str:
    g = glyphs or UNICODE_GLYPHS
    inner = max(8, width - 2)
    title = _clip(title, inner - 5)
    top = f"{g['tl']}─ {title} " + (g["h"] * max(0, inner - len(title) - 3)) + g["tr"]
    out = [top]
    for line in lines:
        text = _clip(line, inner - 2).ljust(inner - 2)
        out.append(f"{g['v']} {text} {g['v']}")
    out.append(f"{g['bl']}{g['h'] * inner}{g['br']}")
    return "\n".join(out)


def bar(frac: float, width: int = 28, glyphs: dict[str, str] | None = None) -> str:
    g = glyphs or UNICODE_GLYPHS
    frac = max(0.0, min(1.0, frac))
    filled = int(round(frac * width))
    return g["full"] * filled + g["empty"] * (width - filled)


def render_status(status: dict[str, Any], *, glyphs: dict[str, str] | None = None) -> str:
    g = glyphs or _glyphs(sys.stdout)
    keys = status.get("configured_keys") or []
    reports = int(status.get("reports_count") or 0)
    files = status.get("input_files") or []
    lines = [
        f"версия {status.get('version', '—')}",
        f"транспорт: {status.get('transport', 'local')}",
        f"сессия: {status.get('workdir', 'local')}",
        f"ключи в окружении: {len(keys) if isinstance(keys, list) else 0}",
        f"файлов ввода: {len(files) if isinstance(files, list) else 0}",
        f"сохранённых отчётов: {reports}",
    ]
    if status.get("transport") == "web":
        jobs = status.get("jobs") or []
        running = sum(
            1
            for job in jobs
            if isinstance(job, dict) and job.get("status") in {"queued", "running"}
        )
        lines.append(f"активных задач на сервере: {running}")
    lines.append("")
    lines.append(
        "риск: low "
        + bar(0.10, 8, g)
        + " medium "
        + bar(0.35, 8, g)
        + " high "
        + bar(0.62, 8, g)
        + " critical "
        + bar(0.88, 8, g)
    )
    return _box("СТАТУС", lines, glyphs=g)


def render_reports(reports: list[dict[str, Any]], *, glyphs: dict[str, str] | None = None) -> str:
    g = glyphs or _glyphs(sys.stdout)
    if not reports:
        return _box("ОТЧЁТЫ", ["Пока нет сохранённых отчётов"], glyphs=g)
    header = f"{'#':>2}  {'Кейс':<34} {'Режим':<8} {'Статус':<9} {'IOC':>4}  Модель"
    lines = [header, "-" * 74]
    for idx, rep in enumerate(reports[:10], start=1):
        case = str(rep.get("case_id", ""))[:34]
        lines.append(
            f"{idx:>2}  {case:<34} {str(rep.get('mode', '')):<8} "
            f"{str(rep.get('status', '')):<9} {int(rep.get('iocs', 0)):>4}  "
            f"{str(rep.get('risk_model', ''))}"
        )
    return _box("ОТЧЁТЫ", lines, width=88, glyphs=g)


def render_menu(*, glyphs: dict[str, str] | None = None) -> str:
    g = glyphs or _glyphs(sys.stdout)
    items = [
        "1. Быстрый DEMO",
        "2. Полный DEMO (--full)",
        "3. Проверить ручной IOC",
        "4. Показать последние отчёты",
        "5. Статус окружения и ключей",
        "6. Sampler: случайный выбор пунктов",
        "0. Выход",
    ]
    lines = [f"{g['arrow']} {item}" for item in items]
    lines.append("")
    lines.append("Ввод: номер пункта. Sampler использует веса и seed для повторяемости.")
    return _box("МЕНЮ TMH", lines, width=64, glyphs=g)


def run_sampler(
    steps: int,
    actions: Mapping[str, Action],
    weights: Mapping[str, float],
    *,
    labels: Mapping[str, str] | None = None,
    seed: int | None = None,
    delay: float = 0.0,
    out: TextIO | None = None,
) -> int:
    """Run ``steps`` weighted random menu actions and draw a console trace."""
    out = out or sys.stdout
    g = _glyphs(out)
    if steps < 1:
        print("Нужно хотя бы одно наблюдение", file=out)
        return 2
    if not actions or set(actions) != set(weights):
        print("Действия и веса должны совпадать по ключам", file=out)
        return 2
    if any(weight <= 0 for weight in weights.values()):
        print("Веса должны быть положительными", file=out)
        return 2

    rng = random.Random(seed)  # noqa: S311 - детерминированный sampler, не крипто
    total = sum(weights.values())
    names = labels or {key: key for key in actions}
    print("\n=== TMH SAMPLER ===", file=out)
    print(f"Шагов: {steps} | seed: {seed if seed is not None else 'random'}", file=out)
    print(f"Веса: {', '.join(f'{names[k]}={weights[k]:g}' for k in weights)}", file=out)

    failures = 0
    for index in range(1, steps + 1):
        key = rng.choices(list(weights), weights=[weights[k] for k in weights], k=1)[0]
        probability = weights[key] / total
        print(
            f"\n[{index:02d}/{steps}] {names.get(key, key)} | "
            f"вес {weights[key]:g}/{total:g} ({probability:.1%}) | "
            f"{bar(probability, 24, g)}",
            file=out,
        )
        try:
            rc = actions[key]()
        except Exception as exc:  # noqa: BLE001 - sampler should continue and report
            rc = 1
            print(f"Ошибка действия: {exc}", file=out)
        if rc != 0:
            failures += 1
            print(f"Код возврата: {rc}", file=out)
        print(f"Прогресс: {bar(index / steps, 24, g)}", file=out)
        if delay:
            time.sleep(delay)

    print(
        f"\nИтог: {steps - failures}/{steps} успешно, {failures} с ошибкой.",
        file=out,
    )
    return 0 if failures == 0 else 1
