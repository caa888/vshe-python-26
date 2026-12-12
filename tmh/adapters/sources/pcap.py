from __future__ import annotations

import contextlib
import csv
import hashlib
import shutil
import subprocess
from pathlib import Path
from typing import Any

from tmh.application.ports import CollectorOutput, SourceStats
from tmh.domain.community_id import compute_community_id
from tmh.domain.models import Event, EventType
from tmh.domain.validation import InvalidIOCError, normalize_domain, normalize_ip, parse_timestamp

PCAP_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "eth.src",
    "eth.dst",
    "vlan.id",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.stream",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "dns.flags.response",
    "http.host",
    "http.request.uri",
    "tls.handshake.extensions_server_name",
]


class PcapCollector:
    source_name = "pcap_tshark"

    def __init__(self, tshark_bin: str = "tshark", timeout_seconds: int = 120) -> None:
        self.tshark_bin = tshark_bin
        self.timeout_seconds = timeout_seconds

    def build_command(self, path: Path) -> list[str]:
        args = [
            self.tshark_bin,
            "-n",
            "-r",
            str(path),
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=\t",
            "-E",
            "quote=d",
            "-E",
            "occurrence=f",
        ]
        for field in PCAP_FIELDS:
            args.extend(["-e", field])
        return args

    def read(self, path: Path, *, max_bytes: int, max_events: int) -> CollectorOutput:
        del max_bytes
        if not path.is_file():
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name, path=str(path), error_message=f"PCAP не найден: {path}"
                ),
            )
        if shutil.which(self.tshark_bin) is None:
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name,
                    path=str(path),
                    error_message=(
                        "TShark не установлен. Установите tshark или запустите анализ PCAP в Docker."
                    ),
                ),
            )
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
        cmd = self.build_command(path)
        events: list[Event] = []
        truncated = False
        error_message: str | None = None
        try:
            proc = subprocess.Popen(  # noqa: S603 - controlled argument list, shell=False
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )
            try:
                assert proc.stdout is not None
                reader = csv.reader(proc.stdout, delimiter="\t", quotechar='"')
                header: list[str] | None = None
                for row in reader:
                    if not row:
                        continue
                    if header is None:
                        header = row
                        continue
                    if len(events) >= max_events:
                        truncated = True
                        proc.terminate()
                        break
                    record = dict(zip(header, row, strict=False))
                    try:
                        event = self._normalize_packet(record, path, digest.hexdigest())
                    except (ValueError, TypeError):
                        continue
                    if event is not None:
                        events.append(event)
                _, stderr = proc.communicate(timeout=self.timeout_seconds)
                if proc.returncode not in (0, None) and not events and not truncated:
                    error_message = f"TShark завершился с кодом {proc.returncode}: {stderr[:300]}"
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                truncated = True
                error_message = f"Превышен таймаут TShark ({self.timeout_seconds} с)"
        except OSError as exc:
            return CollectorOutput(
                events=[],
                stats=SourceStats(
                    source=self.source_name,
                    path=str(path),
                    input_sha256=digest.hexdigest(),
                    error_message=f"Ошибка запуска TShark: {exc}",
                ),
            )
        return CollectorOutput(
            events=events,
            stats=SourceStats(
                source=self.source_name,
                path=str(path),
                input_sha256=digest.hexdigest(),
                records_read=len(events),
                events_emitted=len(events),
                truncated=truncated,
                error_message=error_message,
            ),
        )

    def _normalize_packet(self, record: dict[str, str], path: Path, digest: str) -> Event | None:
        frame_no = record.get("frame.number") or None
        ts = parse_timestamp(record.get("frame.time_epoch"))
        if ts is None:
            return None
        src_ip = _safe_ip(record.get("ip.src") or record.get("ipv6.src"))
        dst_ip = _safe_ip(record.get("ip.dst") or record.get("ipv6.dst"))
        arp_src = _safe_ip(record.get("arp.src.proto_ipv4"))
        arp_dst = _safe_ip(record.get("arp.dst.proto_ipv4"))
        if src_ip is None and arp_src:
            src_ip, dst_ip = arp_src, arp_dst
        tcp_sport = record.get("tcp.srcport") or None
        udp_sport = record.get("udp.srcport") or None
        src_port = _int_or_none(tcp_sport or udp_sport)
        dst_port = _int_or_none(record.get("tcp.dstport") or record.get("udp.dstport"))
        proto = "TCP" if tcp_sport else ("UDP" if udp_sport else ("ARP" if arp_src else None))

        event_type = EventType.PACKET
        dns_query = record.get("dns.qry.name") or None
        dns_resp = record.get("dns.flags.response")
        dns_type = None
        if dns_query:
            event_type = EventType.DNS
            dns_type = "answer" if dns_resp in {"1", "True", "true"} else "query"
            with contextlib.suppress(InvalidIOCError):
                dns_query = normalize_domain(dns_query)
        elif record.get("http.host") or record.get("http.request.uri"):
            event_type = EventType.HTTP
        elif record.get("tls.handshake.extensions_server_name"):
            event_type = EventType.TLS
        elif arp_src:
            event_type = EventType.ARP

        flags_raw = record.get("tcp.flags") or ""
        tcp_flags = _parse_flags(flags_raw)
        fields: dict[str, Any] = {
            "input_sha256": digest,
            "frame_len": _int_or_none(record.get("frame.len")),
            "eth_src": record.get("eth.src") or None,
            "eth_dst": record.get("eth.dst") or None,
            "vlan_id": _int_or_none(record.get("vlan.id")),
            "tcp_stream": _int_or_none(record.get("tcp.stream")),
            "tcp_flags": flags_raw or None,
            "tcp_initiation": tcp_flags is not None
            and (tcp_flags & 0x02) != 0
            and (tcp_flags & 0x10) == 0,
        }
        community_id = compute_community_id(src_ip, dst_ip, proto, src_port, dst_port, seed=0)
        return Event(
            id=f"pcap:{path.stem}:{frame_no or 'unknown'}",
            timestamp=ts,
            source=self.source_name,
            sensor_id=path.stem,
            type=event_type,
            evidence_ref=f"pcap:{path.name}:frame:{frame_no}",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            community_id=community_id,
            dns_query=dns_query,
            dns_type=dns_type,
            http_host=record.get("http.host") or None,
            http_path=record.get("http.request.uri") or None,
            tls_sni=record.get("tls.handshake.extensions_server_name") or None,
            fields=fields,
        )


def _parse_flags(raw: str) -> int | None:
    try:
        return int(raw, 16) if raw else None
    except ValueError:
        return None


def _safe_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return normalize_ip(value)
    except InvalidIOCError:
        return None


def _int_or_none(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None
