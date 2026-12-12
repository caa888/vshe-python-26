from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from tmh.domain.models import IOC, IOCOrigin
from tmh.domain.validation import InvalidIOCError, make_ioc_id, normalize_ioc


@dataclass(frozen=True)
class ManualIOCResult:
    iocs: list[IOC]
    errors: list[str]


def parse_manual_iocs(
    values: list[str], *, origin: IOCOrigin = IOCOrigin.MANUAL
) -> ManualIOCResult:
    iocs: list[IOC] = []
    errors: list[str] = []
    seen: set[str] = set()
    for raw in values:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            kind, canonical = normalize_ioc(line)
        except InvalidIOCError as exc:
            errors.append(str(exc))
            continue
        ioc_id = make_ioc_id(kind, canonical)
        if ioc_id in seen:
            continue
        seen.add(ioc_id)
        iocs.append(IOC(id=ioc_id, type=kind, value=canonical, origin=origin))
    return ManualIOCResult(iocs=iocs, errors=errors)


def read_ioc_file(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"Файл IOC не найден: {path}")
    return path.read_text(encoding="utf-8").splitlines()
