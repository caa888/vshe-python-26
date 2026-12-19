from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from tmh.domain.models import IOC, Candidate, Event, EventType, IOCOrigin, IOCType
from tmh.domain.validation import InvalidIOCError, make_ioc_id, normalize_domain

LOCAL_SUFFIXES = (".local", ".localhost", ".arpa", ".internal", ".lan", ".home.arpa")
_HASH_TYPES = {
    "md5": IOCType.MD5,
    "sha1": IOCType.SHA1,
    "sha256": IOCType.SHA256,
}


@dataclass(frozen=True)
class BoundaryResolver:
    internal_cidrs: tuple[str, ...] = ()
    internal_domains: tuple[str, ...] = ()

    @property
    def has_profile(self) -> bool:
        return bool(self.internal_cidrs)

    def is_internal(self, ip: str | None) -> bool | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if self.internal_cidrs:
            for cidr in self.internal_cidrs:
                try:
                    if addr in ipaddress.ip_network(cidr, strict=False):
                        return True
                except ValueError:
                    continue
            return False
        if addr.is_private or addr.is_link_local or addr.is_loopback:
            return True
        return None

    def is_internal_domain(self, domain: str) -> bool:
        d = domain.rstrip(".").lower()
        if d.endswith(LOCAL_SUFFIXES):
            return True
        return any(d == suf or d.endswith(f".{suf}") for suf in self.internal_domains)

    def zone_for(self, ip: str) -> tuple[str, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown", "unknown"
        for cidr in self.internal_cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if addr in net:
                return str(net), "profile"
        internal = self.is_internal(ip)
        if internal is True:
            if addr.version == 4:
                return f"{ipaddress.ip_network(f'{ip}/24', strict=False)}", "heuristic_/24"
            return "private-ipv6", "heuristic"
        if internal is False:
            return "external", "profile"
        return "unknown", "unknown"


@dataclass(frozen=True)
class Anomaly:
    id: str
    kind: str
    ioc: IOC
    internal_ip: str
    window_start: str
    window_end: str
    count: int
    threshold: int
    event_ids: tuple[str, ...]
    counting_method: str
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "ioc": self.ioc.to_dict(),
            "internal_ip": self.internal_ip,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "count": self.count,
            "threshold": self.threshold,
            "event_ids": list(self.event_ids),
            "counting_method": self.counting_method,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class DetectionResult:
    candidates: list[Candidate]
    anomalies: list[Anomaly]
    suspicious_event_ids: set[str]
    methods: list[str]


def detect(
    events: list[Event],
    *,
    dns_window_seconds: int = 60,
    dns_query_threshold: int = 30,
    boundary: BoundaryResolver | None = None,
    excluded_domains: tuple[str, ...] = (),
) -> DetectionResult:
    resolver = boundary or BoundaryResolver()
    excluded = {d.rstrip(".").lower() for d in excluded_domains}
    methods: list[str] = []
    suspicious_ids: set[str] = set()
    candidate_events: dict[str, list[str]] = {}
    candidate_reasons: dict[str, set[str]] = {}
    candidate_meta: dict[str, tuple[str | None, str]] = {}

    def add_candidate(
        ioc: IOC, event_id: str, reason: str, internal_ip: str | None, direction: str
    ) -> None:
        suspicious_ids.add(event_id)
        candidate_events.setdefault(ioc.id, []).append(event_id)
        candidate_reasons.setdefault(ioc.id, set()).add(reason)
        if ioc.id not in candidate_meta or candidate_meta[ioc.id][0] is None:
            candidate_meta[ioc.id] = (internal_ip, direction)

    alert_flows: set[str] = set()
    alert_communities: set[str] = set()
    for event in events:
        if event.type == EventType.ALERT:
            src_internal = resolver.is_internal(event.src_ip)
            dst_internal = resolver.is_internal(event.dst_ip)
            internal_ip: str | None = None
            external_ip: str | None = None
            direction = "unknown"
            if src_internal is True and dst_internal is not True:
                internal_ip, external_ip, direction = event.src_ip, event.dst_ip, "outbound"
            elif dst_internal is True and src_internal is not True:
                internal_ip, external_ip, direction = event.dst_ip, event.src_ip, "inbound"
            elif src_internal is None and dst_internal is None:
                external_ip = event.dst_ip or event.src_ip
            else:
                internal_ip = event.src_ip if src_internal else event.dst_ip
                direction = "lateral_or_unknown"
            if external_ip:
                ioc = IOC(
                    id=make_ioc_id(IOCType.IP, external_ip),
                    type=IOCType.IP,
                    value=external_ip,
                    origin=IOCOrigin.OBSERVED,
                )
                add_candidate(
                    ioc,
                    event.id,
                    f"Suricata alert: {event.signature or 'без сигнатуры'}",
                    internal_ip,
                    direction,
                )
            for algo, value in event.hashes.items():
                hash_type = _HASH_TYPES.get(algo)
                if hash_type is None:
                    continue
                hash_ioc = IOC(
                    id=make_ioc_id(hash_type, value),
                    type=hash_type,
                    value=value,
                    origin=IOCOrigin.OBSERVED,
                )
                add_candidate(
                    hash_ioc,
                    event.id,
                    f"Suricata alert: файл {event.fields.get('filename') or 'sample'}",
                    internal_ip,
                    direction,
                )
            for cve_id in event.fields.get("cves", ()):
                if not isinstance(cve_id, str):
                    continue
                cve_ioc = IOC(
                    id=make_ioc_id(IOCType.CVE, cve_id),
                    type=IOCType.CVE,
                    value=cve_id,
                    origin=IOCOrigin.OBSERVED,
                )
                add_candidate(
                    cve_ioc,
                    event.id,
                    f"Suricata alert CVE: {event.signature or cve_id}",
                    internal_ip,
                    direction,
                )
            if event.flow_id:
                alert_flows.add(event.flow_id)
            if event.community_id:
                alert_communities.add(event.community_id)

    anomalies = detect_dns_anomalies(
        events,
        window_seconds=dns_window_seconds,
        threshold=dns_query_threshold,
        resolver=resolver,
        excluded_domains=excluded,
    )
    for anomaly in anomalies:
        add_candidate(
            anomaly.ioc,
            anomaly.event_ids[0],
            f"DNS-аномалия: {anomaly.count} запросов за {dns_window_seconds} с",
            anomaly.internal_ip,
            "outbound",
        )
        suspicious_ids.update(anomaly.event_ids)
        candidate_events[anomaly.ioc.id].extend(anomaly.event_ids[1:])
        methods.append(anomaly.counting_method)

    for event in events:
        if event.type == EventType.ALERT:
            continue
        related = (event.flow_id and event.flow_id in alert_flows) or (
            event.community_id and event.community_id in alert_communities
        )
        if not related:
            continue
        for ioc in extract_event_iocs(event):
            internal = resolver.is_internal(event.src_ip)
            add_candidate(
                ioc,
                event.id,
                f"Событие {event.type.value} в потоке кандидата",
                event.src_ip if internal else event.dst_ip,
                "outbound" if internal else "unknown",
            )

    candidates: list[Candidate] = []
    for ioc_id, event_ids in candidate_events.items():
        reason = "; ".join(sorted(candidate_reasons[ioc_id]))
        internal_ip, direction = candidate_meta[ioc_id]
        ioc = _ioc_from_id(ioc_id)
        candidates.append(
            Candidate(
                ioc=ioc,
                reason=reason,
                event_ids=tuple(dict.fromkeys(event_ids)),
                internal_ip=internal_ip,
                direction=direction,
            )
        )
    if not methods:
        methods.append("no_dns_queries")
    return DetectionResult(
        candidates=candidates,
        anomalies=anomalies,
        suspicious_event_ids=suspicious_ids,
        methods=list(dict.fromkeys(methods)),
    )


def detect_dns_anomalies(
    events: list[Event],
    *,
    window_seconds: int = 60,
    threshold: int = 30,
    resolver: BoundaryResolver | None = None,
    excluded_domains: set[str] | None = None,
) -> list[Anomaly]:
    res = resolver or BoundaryResolver()
    excluded = excluded_domains or set()
    seen_transactions: set[tuple[str, ...]] = set()
    buckets: dict[tuple[str, str, int], list[Event]] = {}
    methods_used: set[str] = set()

    for event in events:
        if event.type != EventType.DNS or not event.dns_query:
            continue
        if event.fields.get("counted") is False:
            continue
        if event.dns_type == "answer":
            continue
        if not event.src_ip:
            continue
        try:
            domain = normalize_domain(event.dns_query)
        except InvalidIOCError:
            continue
        if domain in excluded or res.is_internal_domain(domain):
            continue
        tx_key: tuple[str, ...]
        if event.dns_id and event.flow_id:
            tx_key = ("tx", event.src_ip, event.flow_id, event.dns_id, domain)
            method = "dns_transaction_id"
        elif event.flow_id:
            tx_key = ("flow", event.src_ip, event.flow_id, domain)
            method = "flow_id"
        else:
            second = int(event.timestamp.timestamp())
            tx_key = ("tuple", event.src_ip, event.dst_ip or "", domain, str(second))
            method = "tuple_fallback"
        if tx_key in seen_transactions:
            continue
        seen_transactions.add(tx_key)
        methods_used.add(method)
        epoch = int(event.timestamp.timestamp())
        window_index = epoch // max(1, window_seconds)
        buckets.setdefault((event.src_ip, domain, window_index), []).append(event)

    anomalies: list[Anomaly] = []
    for (src_ip, domain, window_index), bucket in sorted(buckets.items()):
        if len(bucket) < threshold:
            continue
        bucket.sort(key=lambda e: (e.timestamp, e.id))
        start_ts = bucket[0].timestamp
        end_ts = bucket[-1].timestamp
        limitations: list[str] = []
        if "tuple_fallback" in methods_used:
            limitations.append(
                "Часть записей не содержит DNS ID/flow_id: дедупликация по 5-tuple и секунде"
            )
        limitations.append(
            "Превышение порога DNS — аномалия для проверки, а не доказательство атаки"
        )
        ioc = IOC(
            id=make_ioc_id(IOCType.DOMAIN, domain),
            type=IOCType.DOMAIN,
            value=domain,
            origin=IOCOrigin.OBSERVED,
            first_local_seen=start_ts,
            last_local_seen=end_ts,
        )
        anomalies.append(
            Anomaly(
                id=f"dns:{src_ip}:{domain}:{window_index}",
                kind="dns_query_spike",
                ioc=ioc,
                internal_ip=src_ip,
                window_start=start_ts.isoformat(),
                window_end=end_ts.isoformat(),
                count=len(bucket),
                threshold=threshold,
                event_ids=tuple(e.id for e in bucket),
                counting_method="dns_transaction_id"
                if "dns_transaction_id" in methods_used
                else sorted(methods_used)[0],
                limitations=tuple(limitations),
            )
        )
    return anomalies


def extract_event_iocs(event: Event) -> list[IOC]:
    result: list[IOC] = []
    if event.dns_query:
        try:
            domain = normalize_domain(event.dns_query)
            result.append(
                IOC(make_ioc_id(IOCType.DOMAIN, domain), IOCType.DOMAIN, domain, IOCOrigin.OBSERVED)
            )
        except InvalidIOCError:
            pass
    if event.tls_sni:
        try:
            domain = normalize_domain(event.tls_sni)
            result.append(
                IOC(make_ioc_id(IOCType.DOMAIN, domain), IOCType.DOMAIN, domain, IOCOrigin.OBSERVED)
            )
        except InvalidIOCError:
            pass
    if event.http_host:
        try:
            domain = normalize_domain(event.http_host)
            result.append(
                IOC(make_ioc_id(IOCType.DOMAIN, domain), IOCType.DOMAIN, domain, IOCOrigin.OBSERVED)
            )
        except InvalidIOCError:
            pass
    for algo, value in event.hashes.items():
        algo_l = algo.lower()
        if algo_l in {"md5", "sha1", "sha256"} and value:
            kind = IOCType(algo_l)
            result.append(
                IOC(make_ioc_id(kind, value.lower()), kind, value.lower(), IOCOrigin.OBSERVED)
            )
    return result


def _ioc_from_id(ioc_id: str) -> IOC:
    kind_raw, _, value = ioc_id.partition(":")
    kind = IOCType(kind_raw)
    return IOC(ioc_id, kind, value, IOCOrigin.OBSERVED)
