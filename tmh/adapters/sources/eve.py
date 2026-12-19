from __future__ import annotations

import contextlib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from tmh.application.ports import CollectorOutput, SourceStats, iter_lines
from tmh.domain.models import Event, EventType
from tmh.domain.validation import (
    CVE_RE,
    InvalidIOCError,
    extract_cve_ids,
    normalize_cve,
    normalize_domain,
    normalize_ip,
    parse_timestamp,
)

EVENT_TYPE_MAP = {
    "alert": EventType.ALERT,
    "dns": EventType.DNS,
    "http": EventType.HTTP,
    "tls": EventType.TLS,
    "flow": EventType.FLOW,
    "fileinfo": EventType.FILEINFO,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


class SuricataEveCollector:
    source_name = "suricata_eve"

    def read(self, path: Path, *, max_bytes: int, max_events: int) -> CollectorOutput:
        if not path.is_file():
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name,
                    path=str(path),
                    error_message=f"Файл EVE не найден: {path}",
                ),
            )
        size = path.stat().st_size
        if size == 0:
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name,
                    path=str(path),
                    input_sha256=hashlib.sha256(b"").hexdigest(),
                    error_message="Файл EVE пуст",
                ),
            )
        digest = sha256_file(path)
        truncated = size > max_bytes
        events: list[Event] = []
        records = 0
        errors = 0
        error_lines: list[int] = []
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
                    raise ValueError("запись не является JSON-объектом")
                event = self._normalize(payload, path, line_no, digest)
            except (ValueError, TypeError, KeyError):
                errors += 1
                if len(error_lines) < 50:
                    error_lines.append(line_no)
                continue
            if event is None:
                errors += 1
                if len(error_lines) < 50:
                    error_lines.append(line_no)
                continue
            events.append(event)
        message = None
        if truncated:
            message = (
                f"Достигнут лимит входа ({max_bytes} байт или {max_events} событий), данные усечены"
            )
        return CollectorOutput(
            events=events,
            stats=SourceStats(
                source=self.source_name,
                path=str(path),
                input_sha256=digest,
                records_read=records,
                events_emitted=len(events),
                errors=errors,
                truncated=truncated,
                error_message=message,
                error_lines=tuple(error_lines),
            ),
        )

    def _normalize(
        self, payload: dict[str, Any], path: Path, line_no: int, digest: str
    ) -> Event | None:
        ts = parse_timestamp(payload.get("timestamp"))
        raw_type = payload.get("event_type")
        if ts is None or not isinstance(raw_type, str):
            return None
        event_type = EVENT_TYPE_MAP.get(raw_type, EventType.PACKET)
        src_ip = _safe_ip(payload.get("src_ip"))
        dst_ip = _safe_ip(payload.get("dest_ip") or payload.get("dst_ip"))
        flow_raw = payload.get("flow_id")
        flow_id = (
            str(flow_raw)
            if isinstance(flow_raw, (int, str)) and not isinstance(flow_raw, bool)
            else None
        )
        community_id = _str_or_none(payload.get("community_id"))
        sensor = (
            _str_or_none(payload.get("sensor_id")) or _str_or_none(payload.get("host")) or path.stem
        )

        signature = None
        severity = None
        dns_query = None
        dns_type = None
        dns_id = None
        http_host = None
        http_path = None
        tls_sni = None
        hashes: dict[str, str] = {}
        fields: dict[str, Any] = {}

        if event_type == EventType.ALERT and isinstance(payload.get("alert"), dict):
            alert = payload["alert"]
            signature = _str_or_none(alert.get("signature"))
            sev = alert.get("severity")
            severity = int(sev) if isinstance(sev, int) and not isinstance(sev, bool) else None
            fields["signature_id"] = alert.get("signature_id")
            fields["category"] = alert.get("category")
            fileinfo = payload.get("fileinfo")
            if isinstance(fileinfo, dict):
                fields["filename"] = fileinfo.get("filename")
                for algo in ("md5", "sha1", "sha256"):
                    if isinstance(fileinfo.get(algo), str):
                        hashes[algo] = fileinfo[algo].lower()
            cves = _extract_alert_cves(alert, signature)
            if cves:
                fields["cves"] = cves
        elif event_type == EventType.DNS and isinstance(payload.get("dns"), dict):
            dns = payload["dns"]
            dns_type = _str_or_none(dns.get("type"))
            dns_id_raw = dns.get("id")
            dns_id = str(dns_id_raw) if dns_id_raw is not None else None
            query_obj = dns.get("query")
            if isinstance(dns.get("rrname"), str):
                dns_query = dns["rrname"]
            elif isinstance(query_obj, str):
                dns_query = query_obj
                dns_type = dns_type or "query"
            elif isinstance(query_obj, dict) and isinstance(query_obj.get("rrname"), str):
                dns_query = query_obj["rrname"]
                dns_type = dns_type or "query"
            if dns_query:
                with contextlib.suppress(InvalidIOCError):
                    dns_query = normalize_domain(dns_query)
            fields["rrtype"] = dns.get("rrtype")
        elif event_type == EventType.HTTP and isinstance(payload.get("http"), dict):
            http = payload["http"]
            http_host = _str_or_none(http.get("hostname"))
            http_path = _str_or_none(http.get("url"))
            fields["method"] = http.get("http_method")
            fields["status"] = http.get("status")
        elif event_type == EventType.TLS and isinstance(payload.get("tls"), dict):
            tls = payload["tls"]
            tls_sni = _str_or_none(tls.get("sni"))
            fields["subject"] = tls.get("subject")
            fields["issuerdn"] = tls.get("issuerdn")
        elif event_type == EventType.FILEINFO and isinstance(payload.get("fileinfo"), dict):
            fi = payload["fileinfo"]
            fields["filename"] = fi.get("filename")
            for algo in ("md5", "sha1", "sha256"):
                if isinstance(fi.get(algo), str):
                    hashes[algo] = fi[algo].lower()
        elif event_type == EventType.FLOW and isinstance(payload.get("flow"), dict):
            flow = payload["flow"]
            for key in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"):
                fields[key] = flow.get(key)

        return Event(
            id=f"eve:{path.stem}:{line_no}",
            timestamp=ts,
            source=self.source_name,
            sensor_id=sensor,
            type=event_type,
            evidence_ref=f"eve:{path.name}:line:{line_no}",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=_safe_port(payload.get("src_port")),
            dst_port=_safe_port(payload.get("dest_port") or payload.get("dst_port")),
            protocol=_str_or_none(payload.get("proto")),
            flow_id=flow_id,
            community_id=community_id,
            signature=signature,
            severity=severity,
            dns_query=dns_query,
            dns_type=dns_type,
            dns_id=dns_id,
            http_host=http_host,
            http_path=http_path,
            tls_sni=tls_sni,
            hashes=hashes,
            fields={"input_sha256": digest, **fields},
        )


def _extract_alert_cves(alert: dict[str, Any], signature: str | None) -> list[str]:
    found: dict[str, None] = {}

    def add_raw(raw: str) -> None:
        for cve in extract_cve_ids(raw):
            found[cve] = None
        candidate = raw.strip()
        if candidate.lower().startswith("cve:"):
            candidate = candidate[4:].strip()
        if re.fullmatch(r"\d{4}-\d{4,7}", candidate):
            with contextlib.suppress(InvalidIOCError):
                found[normalize_cve(candidate)] = None

    if signature:
        add_raw(signature)
    metadata = alert.get("metadata")
    if isinstance(metadata, dict):
        for key, values in metadata.items():
            if str(key).lower() not in {"cve", "cves"}:
                continue
            items = values if isinstance(values, list) else [values]
            for item in items:
                if isinstance(item, str):
                    add_raw(item)
    elif isinstance(metadata, list):
        for item in metadata:
            if isinstance(item, str) and item.lower().startswith("cve"):
                add_raw(item)
    references = alert.get("references")
    if isinstance(references, list):
        for ref in references:
            if isinstance(ref, str):
                add_raw(ref)
    return [c for c in found if CVE_RE.match(c)]


def _safe_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return normalize_ip(value)
    except InvalidIOCError:
        return None


def _safe_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value <= 65535:
        return value
    if isinstance(value, str) and value.isdigit():
        port = int(value)
        return port if 0 <= port <= 65535 else None
    return None


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None
