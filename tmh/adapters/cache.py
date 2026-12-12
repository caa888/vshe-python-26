from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tmh.domain.models import CacheState, Mode


class FileCache:
    def __init__(self, root: Path, *, ttl_hours: int = 24, mode: Mode = Mode.LIVE) -> None:
        self.root = root / mode.value
        self.ttl_seconds = max(0, ttl_hours) * 3600
        self.mode = mode
        self.logger = logging.getLogger(__name__)

    @staticmethod
    def make_key(provider: str, kind: str, canonical_ioc: str, scope: str = "base") -> str:
        raw = f"{provider}\x00{kind}\x00{canonical_ioc}\x00{scope}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _path(self, provider: str, key: str) -> Path:
        return self.root / provider / key[:2] / f"{key}.json"

    def load(
        self, provider: str, key: str, *, now: datetime | None = None
    ) -> tuple[dict[str, Any] | None, CacheState, int | None]:
        path = self._path(provider, key)
        if not path.is_file():
            return None, CacheState.MISS, None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            stored_at = datetime.fromisoformat(record["stored_at"])
            current = now or datetime.now(UTC)
            age = max(0, int((current - stored_at).total_seconds()))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.logger.warning("cache_corrupt provider=%s error=%s", provider, type(exc).__name__)
            return None, CacheState.MISS, None
        state = CacheState.HIT if age <= self.ttl_seconds else CacheState.STALE
        return record.get("result"), state, age

    def save(
        self,
        provider: str,
        key: str,
        result: dict[str, Any],
        *,
        now: datetime | None = None,
    ) -> None:
        path = self._path(provider, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "mode": self.mode.value,
            "provider": provider,
            "stored_at": (now or datetime.now(UTC)).isoformat(),
            "result": result,
        }
        fd, tmp_name = tempfile.mkstemp(prefix=f".{key}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
            os.replace(tmp_name, path)
        except OSError as exc:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            self.logger.warning(
                "cache_write_failed provider=%s error=%s", provider, type(exc).__name__
            )
