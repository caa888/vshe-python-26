from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from tmh.application.ports import CollectorOutput, SourceStats
from tmh.domain.models import Event, EventType
from tmh.domain.validation import InvalidIOCError, normalize_domain, normalize_ip, parse_timestamp

PCAP_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "eth.src",
    "eth.dst",
    "vlan.id",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "arp.opcode",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "udp.srcport",
    "udp.dstport",
    "dns.id",
    "dns.qry.name",
    "dns.flags.response",
    "http.host",
    "http.request.uri",
    "tls.handshake.extensions_server_name",
    "dhcp.option.hostname",
    "dhcp.option.requested_ip_address",
]


class PcapCollector:
    source_name = "pcap_tshark"

    def __init__(self, tshark_bin: str = "tshark", timeout_seconds: int = 120) -> None:
        self.tshark_bin = tshark_bin
        self.timeout_seconds = timeout_seconds

    def build_command(self, path: Path) -> list[str]:
        args = [self.tshark_bin, "-n", "-r", str(path), "-T", "ek"]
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
                for line in proc.stdout:
                    stripped = line.strip()
                    if not stripped or '"layers"' not in stripped:
                        continue
                    if len(events) >= max_events:
                        truncated = True
                        proc.terminate()
                        break
                    try:
                        payload = json.loads(stripped)
                        layers = payload.get("layers", {})
                        event = self._normalize_packet(layers, path, digest.hexdigest())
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

    def _normalize_packet(self, layers: dict[str, Any], path: Path, digest: str) -> Event | None:
        frame_no = _first(layers.get("frame.number"))
        ts = parse_timestamp(_first(layers.get("frame.time_epoch")))
        if ts is None:
            return None
        src_ip = _safe_ip(_first(layers.get("ip.src")) or _first(layers.get("ipv6.src")))
        dst_ip = _safe_ip(_first(layers.get("ip.dst")) or _first(layers.get("ipv6.dst")))
        arp_src = _safe_ip(_first(layers.get("arp.src.proto_ipv4")))
        arp_dst = _safe_ip(_first(layers.get("arp.dst.proto_ipv4")))
        if src_ip is None and arp_src:
            src_ip, dst_ip = arp_src, arp_dst
        tcp_sport = _first(layers.get("tcp.srcport"))
        udp_sport = _first(layers.get("udp.srcport"))
        src_port = _int_or_none(tcp_sport or udp_sport)
        dst_port = _int_or_none(
            _first(layers.get("tcp.dstport")) or _first(layers.get("udp.dstport"))
        )
        proto = "TCP" if tcp_sport else ("UDP" if udp_sport else ("ARP" if arp_src else None))

        event_type = EventType.PACKET
        dns_query = _first(layers.get("dns.qry.name"))
        dns_resp = _first(layers.get("dns.flags.response"))
        dns_type = None
        if dns_query:
            event_type = EventType.DNS
            dns_type = "answer" if dns_resp == "1" else "query"
            with contextlib.suppress(InvalidIOCError):
                dns_query = normalize_domain(dns_query)
        elif layers.get("http.host") or layers.get("http.request.uri"):
            event_type = EventType.HTTP
        elif layers.get("tls.handshake.extensions_server_name"):
            event_type = EventType.TLS
        elif arp_src:
            event_type = EventType.ARP
        elif layers.get("dhcp.option.hostname") or layers.get("dhcp.option.requested_ip_address"):
            event_type = EventType.DHCP

        syn = _first(layers.get("tcp.flags.syn"))
        ack = _first(layers.get("tcp.flags.ack"))
        fields: dict[str, Any] = {
            "input_sha256": digest,
            "frame_len": _int_or_none(_first(layers.get("frame.len"))),
            "eth_src": _first(layers.get("eth.src")),
            "eth_dst": _first(layers.get("eth.dst")),
            "vlan_id": _int_or_none(_first(layers.get("vlan.id"))),
            "arp_opcode": _first(layers.get("arp.opcode")),
            "dhcp_hostname": _first(layers.get("dhcp.option.hostname")),
            "dhcp_requested_ip": _safe_ip(_first(layers.get("dhcp.option.requested_ip_address"))),
            "tcp_initiation": syn == "1" and ack in {None, "0"},
        }
        return Event(
            id=f"pcap:{path.stem}:{frame_no or len(digest)}",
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
            dns_query=dns_query,
            dns_type=dns_type,
            dns_id=_first(layers.get("dns.id")),
            http_host=_first(layers.get("http.host")),
            http_path=_first(layers.get("http.request.uri")),
            tls_sni=_first(layers.get("tls.handshake.extensions_server_name")),
            fields=fields,
        )


def _first(value: Any) -> str | None:
    if isinstance(value, list) and value:
        return str(value[0])
    if isinstance(value, str):
        return value
    return None


def _safe_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return normalize_ip(value)
    except InvalidIOCError:
        return None


def _int_or_none(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None
