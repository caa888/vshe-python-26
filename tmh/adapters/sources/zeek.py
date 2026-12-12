from __future__ import annotations

import contextlib
import hashlib
import json
from pathlib import Path
from typing import Any

from tmh.application.ports import CollectorOutput, SourceStats, iter_lines
from tmh.domain.models import Event, EventType
from tmh.domain.validation import InvalidIOCError, normalize_domain, normalize_ip, parse_timestamp

ZEEK_LOG_TYPES = {
    "conn.log": EventType.CONN,
    "dns.log": EventType.DNS,
    "http.log": EventType.HTTP,
    "ssl.log": EventType.TLS,
    "files.log": EventType.FILEINFO,
}


class ZeekCollector:
    source_name = "zeek"

    def read_dir(self, directory: Path, *, max_bytes: int, max_events: int) -> CollectorOutput:
        if not directory.is_dir():
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name,
                    path=str(directory),
                    error_message=f"Каталог Zeek не найден: {directory}",
                ),
            )
        all_events: list[Event] = []
        total_read = 0
        total_errors = 0
        truncated = False
        checksums: list[str] = []
        for filename, event_type in ZEEK_LOG_TYPES.items():
            log_path = directory / filename
            if not log_path.is_file():
                continue
            remaining = max(0, max_events - len(all_events))
            if remaining == 0:
                truncated = True
                break
            out = self.read_file(log_path, event_type, max_bytes=max_bytes, max_events=remaining)
            all_events.extend(out.events)
            total_read += out.stats.records_read
            total_errors += out.stats.errors
            truncated = truncated or out.stats.truncated
            if out.stats.input_sha256:
                checksums.append(f"{filename}:{out.stats.input_sha256}")
        combined_hash = (
            hashlib.sha256("\n".join(checksums).encode()).hexdigest() if checksums else None
        )
        return CollectorOutput(
            events=all_events,
            stats=SourceStats(
                source=self.source_name,
                path=str(directory),
                input_sha256=combined_hash,
                records_read=total_read,
                events_emitted=len(all_events),
                errors=total_errors,
                truncated=truncated,
                error_message=None if total_read else "В каталоге Zeek нет пригодных JSON-логов",
            ),
        )

    def read_file(
        self, path: Path, event_type: EventType, *, max_bytes: int, max_events: int
    ) -> CollectorOutput:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
        events: list[Event] = []
        records = 0
        errors = 0
        truncated = False
        for line_no, line in iter_lines(path, max_bytes):
            records += 1
            stripped = line.strip()
            if not stripped:
                continue
            if len(events) >= max_events:
                truncated = True
                break
            try:
                payload = json.loads(stripped)
                if not isinstance(payload, dict):
                    raise ValueError("не объект")
                event = self._normalize(payload, path, event_type, line_no, digest.hexdigest())
            except (ValueError, TypeError):
                errors += 1
                continue
            if event is None:
                errors += 1
            else:
                events.append(event)
        return CollectorOutput(
            events=events,
            stats=SourceStats(
                source=self.source_name,
                path=str(path),
                input_sha256=digest.hexdigest(),
                records_read=records,
                events_emitted=len(events),
                errors=errors,
                truncated=truncated,
            ),
        )

    def _normalize(
        self,
        payload: dict[str, Any],
        path: Path,
        event_type: EventType,
        line_no: int,
        digest: str,
    ) -> Event | None:
        ts = parse_timestamp(payload.get("ts"))
        if ts is None:
            return None
        src_ip = _safe_ip(payload.get("id.orig_h"))
        dst_ip = _safe_ip(payload.get("id.resp_h"))
        dns_query = _str_or_none(payload.get("query"))
        if dns_query:
            with contextlib.suppress(InvalidIOCError):
                dns_query = normalize_domain(dns_query)
        hashes = {
            algo: payload[algo].lower()
            for algo in ("md5", "sha1", "sha256")
            if isinstance(payload.get(algo), str)
        }
        fields: dict[str, Any] = {
            "input_sha256": digest,
            "uid": payload.get("uid"),
        }
        for key in (
            "orig_bytes",
            "resp_bytes",
            "conn_state",
            "duration",
            "qtype_name",
            "answers",
            "trans_id",
            "method",
            "status_code",
            "subject",
            "issuer",
            "filename",
            "mime_type",
        ):
            if key in payload:
                fields[key] = payload[key]
        return Event(
            id=f"zeek:{path.stem}:{line_no}",
            timestamp=ts,
            source=self.source_name,
            sensor_id=path.parent.name or "zeek",
            type=event_type,
            evidence_ref=f"zeek:{path.name}:line:{line_no}",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=_int_or_none(payload.get("id.orig_p")),
            dst_port=_int_or_none(payload.get("id.resp_p")),
            protocol=str(payload.get("proto", "")).upper() or None,
            community_id=_str_or_none(payload.get("community_id")),
            dns_query=dns_query,
            dns_type="query" if dns_query else None,
            dns_id=str(payload["trans_id"]) if payload.get("trans_id") is not None else None,
            http_host=_str_or_none(payload.get("host")),
            http_path=_str_or_none(payload.get("uri")),
            tls_sni=_str_or_none(payload.get("server_name")),
            hashes=hashes,
            fields=fields,
        )


def _safe_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return normalize_ip(value)
    except InvalidIOCError:
        return None


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None
