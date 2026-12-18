from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class InfrastructureProfile:
    schema_version: int = 1
    operating_systems: list[str] = field(default_factory=list)
    identity: list[str] = field(default_factory=list)
    network_services: list[str] = field(default_factory=list)
    telemetry: list[str] = field(default_factory=list)
    siem: list[str] = field(default_factory=list)
    mail_gateway: bool = False
    retention_days: dict[str, int] = field(
        default_factory=lambda: {
            "sysmon": 1,
            "auditd": 1,
            "journald": 1,
            "edr": 1,
            "siem": 1,
            "mail": 1,
            "suricata": 1,
            "zeek": 1,
        }
    )
    internal_cidrs: list[str] = field(default_factory=list)
    internal_domains: list[str] = field(default_factory=list)
    local_location: dict[str, Any] | None = None
    timezone: str = "UTC"
    node_roles: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def universal(cls) -> InfrastructureProfile:
        return cls()

    @classmethod
    def load(cls, path: Path) -> InfrastructureProfile:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Профиль инфраструктуры должен быть JSON-объектом")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in known}
        return cls(**filtered)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".profile.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(asdict(self), handle, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
