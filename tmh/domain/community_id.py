from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

from tmh.domain.models import Event
from tmh.domain.validation import InvalidIOCError, normalize_ip

PROTO_NUMBERS = {
    "ICMP": 1,
    "TCP": 6,
    "UDP": 17,
    "ICMPV6": 58,
    "ICMP6": 58,
    "SCTP": 132,
}
TRANSPORT_PROTOS = frozenset({1, 6, 17, 58, 132})


def compute_community_id(
    src_ip: str | None,
    dst_ip: str | None,
    proto: str | int | None,
    src_port: int | None = None,
    dst_port: int | None = None,
    *,
    seed: int = 0,
) -> str | None:
    if not src_ip or not dst_ip or proto is None or not (0 <= seed <= 65535):
        return None
    try:
        src_packed = ipaddress.ip_address(normalize_ip(src_ip)).packed
        dst_packed = ipaddress.ip_address(normalize_ip(dst_ip)).packed
    except (ValueError, InvalidIOCError):
        return None
    if len(src_packed) != len(dst_packed):
        return None

    if isinstance(proto, str):
        proto_num = PROTO_NUMBERS.get(proto.upper())
        if proto_num is None and proto.isdigit():
            proto_num = int(proto)
    else:
        proto_num = proto
    if proto_num is None or not (0 <= proto_num <= 255):
        return None

    sport = src_port or 0
    dport = dst_port or 0
    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
        return None

    if (src_packed, sport) > (dst_packed, dport):
        src_packed, dst_packed = dst_packed, src_packed
        sport, dport = dport, sport

    buf = bytearray()
    buf += struct.pack("!H", seed)
    buf += src_packed
    buf += dst_packed
    buf += struct.pack("BB", proto_num, 0)
    if proto_num in TRANSPORT_PROTOS:
        buf += struct.pack("!HH", sport, dport)
    if len(buf) % 4 != 0:
        return None
    digest = hashlib.sha1(bytes(buf), usedforsecurity=False).digest()
    return "1:" + base64.b64encode(digest).decode("ascii")


def resolve_community_id(event: Event) -> str | None:
    if event.community_id:
        return event.community_id
    return compute_community_id(
        event.src_ip, event.dst_ip, event.protocol, event.src_port, event.dst_port, seed=0
    )


def directed_tuple_key(event: Event) -> tuple[str, str, str, int, int] | None:
    if not event.src_ip or not event.dst_ip:
        return None
    return (
        event.src_ip,
        event.dst_ip,
        (event.protocol or "IP").upper(),
        event.src_port or 0,
        event.dst_port or 0,
    )
