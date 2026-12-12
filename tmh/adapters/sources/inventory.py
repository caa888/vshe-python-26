from __future__ import annotations

import csv
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tmh.domain.models import Host
from tmh.domain.validation import InvalidIOCError, normalize_ip


@dataclass(frozen=True)
class InventoryLink:
    src_host_id: str
    dst_host_id: str
    link_type: str
    source: str


@dataclass(frozen=True)
class InventoryData:
    hosts: list[Host] = field(default_factory=list)
    links: list[InventoryLink] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def load_inventory(path: Path) -> InventoryData:
    if not path.is_file():
        return InventoryData(errors=[f"Файл инвентаризации не найден: {path}"])
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            return _load_json(path)
        if suffix == ".csv":
            return _load_csv(path)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return InventoryData(errors=[f"Ошибка чтения инвентаризации {path}: {exc}"])
    return InventoryData(errors=[f"Неподдерживаемый формат инвентаризации: {suffix}"])


def _load_json(path: Path) -> InventoryData:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Корень JSON инвентаризации должен быть объектом")
    raw_hosts = payload.get("hosts", [])
    raw_links = payload.get("links", [])
    hosts, errors = _parse_hosts(raw_hosts)
    links: list[InventoryLink] = []
    for item in raw_links:
        if isinstance(item, dict) and item.get("src") and item.get("dst"):
            links.append(
                InventoryLink(
                    src_host_id=str(item["src"]),
                    dst_host_id=str(item["dst"]),
                    link_type=str(item.get("type", "physical")),
                    source=str(item.get("source", "inventory")),
                )
            )
    return InventoryData(hosts=hosts, links=links, errors=errors)


def _load_csv(path: Path) -> InventoryData:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            rows.append(dict(row))
    hosts, errors = _parse_hosts(rows)
    return InventoryData(hosts=hosts, links=[], errors=errors)


def _parse_hosts(raw_hosts: Any) -> tuple[list[Host], list[str]]:
    hosts: dict[str, Host] = {}
    errors: list[str] = []
    if not isinstance(raw_hosts, list):
        return [], ["Поле hosts должно быть списком"]
    for idx, item in enumerate(raw_hosts):
        if not isinstance(item, dict):
            errors.append(f"Запись hosts[{idx}] не является объектом")
            continue
        raw_ip = item.get("ip") or item.get("address")
        if not raw_ip:
            errors.append(f"Запись hosts[{idx}] не содержит IP")
            continue
        try:
            ip = normalize_ip(str(raw_ip))
        except InvalidIOCError as exc:
            errors.append(f"hosts[{idx}]: {exc}")
            continue
        host_id = str(item.get("host_id") or f"host:{ip}")
        roles_raw = item.get("roles") or item.get("role") or []
        if isinstance(roles_raw, str):
            roles = [r.strip() for r in roles_raw.split(";") if r.strip()]
        elif isinstance(roles_raw, list):
            roles = [str(r) for r in roles_raw]
        else:
            roles = []
        zone = str(item.get("zone") or item.get("network") or item.get("cidr") or "inventory")
        if zone == "inventory":
            zone = _cidr24(ip)
        host = hosts.get(host_id)
        if host is None:
            host = Host(
                id=host_id,
                addresses=[ip],
                mac_observations=[str(item["mac"]).lower()] if item.get("mac") else [],
                zone=zone,
                roles=roles,
                role_source="inventory",
                confidence="high",
                hostname=str(item["hostname"]) if item.get("hostname") else None,
                os=str(item["os"]) if item.get("os") else None,
            )
            hosts[host_id] = host
        else:
            if ip not in host.addresses:
                host.addresses.append(ip)
            if item.get("mac") and str(item["mac"]).lower() not in host.mac_observations:
                host.mac_observations.append(str(item["mac"]).lower())
            for role in roles:
                if role not in host.roles:
                    host.roles.append(role)
    return list(hosts.values()), errors


def _cidr24(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return "ipv6-inventory"
