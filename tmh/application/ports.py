from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from tmh.domain.models import IOC, Event, ProviderResult


@dataclass(frozen=True)
class RawRecord:
    source: str
    line_number: int | None
    frame_number: int | None
    payload: dict[str, Any]
    input_sha256: str


@dataclass(frozen=True)
class SourceStats:
    source: str
    path: str
    input_sha256: str | None = None
    records_read: int = 0
    events_emitted: int = 0
    errors: int = 0
    truncated: bool = False
    error_message: str | None = None
    error_lines: tuple[int, ...] = ()


@dataclass(frozen=True)
class CollectorOutput:
    events: list[Event]
    stats: SourceStats


class Collector(Protocol):
    def read(self, path: Path, *, max_bytes: int, max_events: int) -> CollectorOutput: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes
    elapsed_seconds: float

    def json(self) -> Any:
        import json

        return json.loads(self.body.decode("utf-8"))


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> HttpResponse: ...


class Provider(Protocol):
    name: str
    scoring: bool

    def supports(self, kind: Any) -> bool: ...

    def lookup(
        self,
        ioc: IOC,
        *,
        deep: bool = False,
        max_related: int = 20,
    ) -> ProviderResult: ...


class EvidenceSink(Protocol):
    def record_provider_evidence(
        self, provider: str, ioc_id: str, payload: dict[str, Any]
    ) -> str: ...


def iter_lines(path: Path, max_bytes: int) -> Iterator[tuple[int, str]]:
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, start=1):
            total += len(line.encode("utf-8", errors="replace"))
            if total > max_bytes:
                break
            yield line_no, line
