from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import networkx as nx

from tmh.adapters.sources.inventory import InventoryData
from tmh.domain.detection import BoundaryResolver
from tmh.domain.models import Connection, Event, EventType, Finding, Host, HostStatus
from tmh.domain.validation import normalize_ip

SERVICE_PORTS = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    88: "Kerberos",
    135: "RPC",
    139: "SMB",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM",
}


@dataclass
class NetworkGraph:
    hosts: dict[str, Host] = field(default_factory=dict)
    connections: list[Connection] = field(default_factory=list)
    subnets: dict[str, dict[str, Any]] = field(default_factory=dict)
    services: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    hidden_nodes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hosts": [h.to_dict() for h in self.hosts.values()],
            "connections": [c.to_dict() for c in self.connections],
            "subnets": self.subnets,
            "services": self.services,
            "truncated": self.truncated,
            "hidden_nodes": self.hidden_nodes,
        }


class NetworkBuilder:
    def __init__(
        self,
        *,
        resolver: BoundaryResolver | None = None,
        max_nodes: int = 500,
        investigation_window_minutes: int = 60,
    ) -> None:
        self.resolver = resolver or BoundaryResolver()
        self.max_nodes = max_nodes
        self.investigation_window = timedelta(minutes=investigation_window_minutes)

    def build(
        self,
        events: list[Event],
        findings: list[Finding],
        inventory: InventoryData | None = None,
        *,
        confirmed_hosts: dict[str, str] | None = None,
    ) -> NetworkGraph:
        graph = NetworkGraph()
        confirmed_hosts = confirmed_hosts or {}
        if inventory is not None:
            for host in inventory.hosts:
                graph.hosts[host.id] = host

        observed_ips: dict[str, Host] = {}
        mac_by_ip: dict[str, set[str]] = {}
        conn_map: dict[tuple[str, str, str], Connection] = {}
        service_map: dict[tuple[str, int, str], dict[str, Any]] = {}
        alert_ips: set[str] = set()
        ioc_ips: dict[str, list[Finding]] = {}
        for finding in findings:
            if finding.ioc.type.value == "ip" and finding.ioc.origin.value == "observed":
                ioc_ips.setdefault(finding.ioc.value, []).append(finding)

        ordered_events = sorted(events, key=lambda e: (e.timestamp, e.source, e.id))
        for event in ordered_events:
            src = self._ensure_host(graph, observed_ips, event.src_ip)
            dst = self._ensure_host(graph, observed_ips, event.dst_ip)
            if src is not None and event.timestamp is not None:
                src.last_seen = (
                    max(src.last_seen, event.timestamp) if src.last_seen else event.timestamp
                )
                src.first_seen = (
                    min(src.first_seen, event.timestamp) if src.first_seen else event.timestamp
                )
            if dst is not None and event.timestamp is not None:
                dst.last_seen = (
                    max(dst.last_seen, event.timestamp) if dst.last_seen else event.timestamp
                )
                dst.first_seen = (
                    min(dst.first_seen, event.timestamp) if dst.first_seen else event.timestamp
                )
            if event.fields.get("eth_src") and event.src_ip:
                mac_by_ip.setdefault(event.src_ip, set()).add(str(event.fields["eth_src"]).lower())
            if event.fields.get("eth_dst") and event.dst_ip:
                mac_by_ip.setdefault(event.dst_ip, set()).add(str(event.fields["eth_dst"]).lower())
            if event.fields.get("dhcp_hostname") and src is not None and not src.hostname:
                src.hostname = str(event.fields["dhcp_hostname"])
            if event.type == EventType.ALERT:
                if event.src_ip:
                    alert_ips.add(event.src_ip)
                if event.dst_ip:
                    alert_ips.add(event.dst_ip)
            if src is not None and dst is not None:
                proto = (event.protocol or "IP").upper()
                key = (src.id, dst.id, proto)
                conn = conn_map.get(key)
                if conn is None:
                    conn = Connection(
                        src_host_id=src.id,
                        dst_host_id=dst.id,
                        protocol=proto,
                        first_seen=event.timestamp,
                        last_seen=event.timestamp,
                    )
                    conn_map[key] = conn
                if conn.first_seen is None or event.timestamp < conn.first_seen:
                    conn.first_seen = event.timestamp
                if conn.last_seen is None or event.timestamp > conn.last_seen:
                    conn.last_seen = event.timestamp
                if event.dst_port is not None and event.dst_port not in conn.ports:
                    conn.ports.append(event.dst_port)
                if event.type == EventType.ALERT:
                    conn.alert_count += 1
                elif event.type in {EventType.PACKET, EventType.ARP, EventType.DHCP}:
                    conn.packet_count += 1
                elif event.type in {
                    EventType.FLOW,
                    EventType.CONN,
                    EventType.DNS,
                    EventType.HTTP,
                    EventType.TLS,
                }:
                    conn.flow_count += 1
                if event.evidence_ref and len(conn.evidence_ids) < 50:
                    conn.evidence_ids.append(event.evidence_ref)
                if (
                    event.dst_port is not None
                    and event.dst_port in SERVICE_PORTS
                    and src.zone != dst.zone
                ):
                    svc_key = (dst.id, event.dst_port, proto)
                    svc = service_map.get(svc_key)
                    if svc is None:
                        svc = {
                            "host_id": dst.id,
                            "ip": dst.addresses[0] if dst.addresses else dst.id,
                            "port": event.dst_port,
                            "protocol": proto,
                            "service_hint": SERVICE_PORTS[event.dst_port],
                            "connection_count": 0,
                        }
                        service_map[svc_key] = svc
                    svc["connection_count"] += 1

        for ip, macs in mac_by_ip.items():
            mac_host = observed_ips.get(ip)
            if mac_host is not None:
                mac_host.mac_observations = sorted(macs)

        self._assign_statuses(graph, observed_ips, conn_map, alert_ips, ioc_ips, confirmed_hosts)
        self._assign_subnets(graph)
        graph.connections = sorted(
            conn_map.values(),
            key=lambda c: (
                c.first_seen or datetime.min.replace(tzinfo=None),
                c.src_host_id,
                c.dst_host_id,
            ),
        )
        graph.services = sorted(service_map.values(), key=lambda s: (s["ip"], s["port"]))
        self._apply_node_limit(graph)
        return graph

    def _ensure_host(
        self, graph: NetworkGraph, observed: dict[str, Host], ip: str | None
    ) -> Host | None:
        if not ip:
            return None
        try:
            canonical = normalize_ip(ip)
        except ValueError:
            return None
        host_id = f"host:{canonical}"
        if host_id in graph.hosts:
            host = graph.hosts[host_id]
            if canonical not in host.addresses:
                host.addresses.append(canonical)
            return host
        if canonical in observed:
            return observed[canonical]
        zone, role_source = self.resolver.zone_for(canonical)
        host = Host(
            id=host_id,
            addresses=[canonical],
            zone=zone,
            role_source=role_source,
            confidence="high" if role_source == "profile" else "low",
        )
        observed[canonical] = host
        graph.hosts[host_id] = host
        return host

    def _assign_statuses(
        self,
        graph: NetworkGraph,
        observed: dict[str, Host],
        conn_map: dict[tuple[str, str, str], Connection],
        alert_ips: set[str],
        ioc_ips: dict[str, list[Finding]],
        confirmed_hosts: dict[str, str],
    ) -> None:
        ioc_event_times: dict[str, list[datetime]] = {}
        for finding_list in ioc_ips.values():
            for finding in finding_list:
                for host_id in finding.host_ids:
                    if finding.ioc.last_local_seen is not None:
                        ioc_event_times.setdefault(host_id, []).append(finding.ioc.last_local_seen)
                    existing = graph.hosts.get(host_id)
                    if existing is not None and existing.status != HostStatus.CONFIRMED_COMPROMISE:
                        existing.status = HostStatus.IOC_OBSERVED
                        existing.status_reason = (
                            f"Прямое локальное наблюдение IOC {finding.ioc.id} "
                            f"(уровень риска IOC: {finding.risk.level.value if finding.risk else 'n/a'})"
                        )

        for host in graph.hosts.values():
            if host.id in confirmed_hosts:
                host.status = HostStatus.CONFIRMED_COMPROMISE
                host.status_reason = confirmed_hosts[host.id]
                continue
            if host.status == HostStatus.IOC_OBSERVED:
                continue
            ip = host.addresses[0] if host.addresses else ""
            if ip in ioc_ips:
                host.status = HostStatus.IOC_OBSERVED
                host.status_reason = "Внешний узел — исследуемый IOC"
                continue
            if ip in alert_ips:
                host.status = HostStatus.POTENTIALLY_AFFECTED
                host.status_reason = (
                    "Участник Suricata alert (требуется проверка, не доказательство заражения)"
                )
                continue
            if host.id in ioc_event_times:
                host.status = HostStatus.RELATED_HOST
                host.status_reason = (
                    "Связан с узлом расследования; признаков компрометации недостаточно"
                )
                continue
            if host.role_source == "inventory" or host.zone != "unknown":
                host.status = HostStatus.NO_MATCHES
                host.status_reason = "Совпадений с IOC в обработанном окне нет"
            else:
                host.status = HostStatus.UNKNOWN
                host.status_reason = "Недостаточно телеметрии для оценки статуса"

        nx_graph = nx.DiGraph()
        for host in graph.hosts.values():
            nx_graph.add_node(host.id)
        for conn in conn_map.values():
            nx_graph.add_edge(conn.src_host_id, conn.dst_host_id)
        for src_id in ioc_event_times:
            if src_id not in nx_graph:
                continue
            for _, dst_id in nx_graph.out_edges(src_id):
                dst = graph.hosts.get(dst_id)
                if dst is None or dst.status in {
                    HostStatus.IOC_OBSERVED,
                    HostStatus.CONFIRMED_COMPROMISE,
                    HostStatus.POTENTIALLY_AFFECTED,
                }:
                    continue
                dst.status = HostStatus.RELATED_HOST
                dst.status_reason = (
                    "Наблюдалось последующее взаимодействие (1 hop) с узлом, контактировавшим с IOC; "
                    "не является доказательством lateral movement"
                )

    def _assign_subnets(self, graph: NetworkGraph) -> None:
        for host in graph.hosts.values():
            zone = host.zone
            entry = graph.subnets.setdefault(
                zone,
                {
                    "label": zone
                    if host.role_source != "heuristic_/24"
                    else f"{zone} (предполагаемая группа)",
                    "basis": host.role_source,
                    "host_ids": [],
                },
            )
            entry["host_ids"].append(host.id)

    def _apply_node_limit(self, graph: NetworkGraph) -> None:
        if len(graph.hosts) <= self.max_nodes:
            return
        sorted_hosts = sorted(
            graph.hosts.values(),
            key=lambda h: (
                h.status not in {HostStatus.IOC_OBSERVED, HostStatus.CONFIRMED_COMPROMISE},
                h.id,
            ),
        )
        keep = {h.id for h in sorted_hosts[: self.max_nodes]}
        graph.hidden_nodes = len(graph.hosts) - len(keep)
        graph.truncated = True
        graph.hosts = {hid: h for hid, h in graph.hosts.items() if hid in keep}
        graph.connections = [
            c for c in graph.connections if c.src_host_id in keep and c.dst_host_id in keep
        ]
        for subnet in graph.subnets.values():
            subnet["host_ids"] = [hid for hid in subnet["host_ids"] if hid in keep]
