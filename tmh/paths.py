from __future__ import annotations

import sys
from pathlib import Path


def bundle_root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(str(meipass))
    return Path(__file__).resolve().parent.parent


def find_resource(relative: str) -> Path:
    local = Path(relative)
    if local.exists():
        return local
    bundled = bundle_root() / relative
    if bundled.exists():
        return bundled
    return local
