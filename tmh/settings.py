from __future__ import annotations

import copy
import hashlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from dotenv import load_dotenv

from tmh.domain.risk import RiskThresholds

DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "analysis": {
        "window_minutes": 60,
        "dns_window_seconds": 60,
        "dns_query_threshold": 30,
        "max_indicators": 20,
        "max_input_bytes": 104857600,
        "max_events_per_source": 200000,
    },
    "risk": {"model": "baseline_v1", "medium": 20, "high": 50, "critical": 75},
    "providers": {
        "virustotal": True,
        "urlscan": True,
        "opentip": True,
        "hybrid_analysis": True,
        "otx": True,
        "threatfox": True,
        "vulners": True,
    },
    "http": {
        "connect_timeout_seconds": 5,
        "read_timeout_seconds": 15,
        "max_retries": 1,
        "max_requests_per_run": 100,
        "max_retry_wait_seconds": 30,
        "max_response_bytes": 5242880,
    },
    "enrichment": {
        "cache_ttl_hours": 24,
        "max_depth": 1,
        "max_related_per_ioc": 20,
        "related_pass": False,
        "related_pass_limit": 20,
    },
    "privacy": {
        "outbound_policy": "allowlist",
        "allow_full_urls": False,
        "allow_file_hashes": False,
    },
    "response": {
        "simulate_blocking": True,
        "telegram_enabled": False,
        "notify_all": False,
        "retrospective_days": {"low": 1, "medium": 1, "high": 1, "critical": 1},
    },
    "limits": {"graph_nodes": 500, "gif_frames": 120},
    "output": {"format": "both", "theme": "dark", "log_level": "INFO"},
}


def _parse_bool(raw: str) -> bool:
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Ожидалось булево значение, получено {raw!r}")


ENV_OVERRIDES: dict[str, tuple[str, str, Callable[[str], Any]]] = {
    "TMH_WINDOW_MINUTES": ("analysis", "window_minutes", int),
    "TMH_DNS_WINDOW_SECONDS": ("analysis", "dns_window_seconds", int),
    "TMH_DNS_QUERY_THRESHOLD": ("analysis", "dns_query_threshold", int),
    "TMH_MAX_INDICATORS": ("analysis", "max_indicators", int),
    "TMH_RISK_MODEL": ("risk", "model", str),
    "TMH_RISK_MEDIUM": ("risk", "medium", int),
    "TMH_RISK_HIGH": ("risk", "high", int),
    "TMH_RISK_CRITICAL": ("risk", "critical", int),
    "TMH_MAX_REQUESTS_PER_RUN": ("http", "max_requests_per_run", int),
    "TMH_OUTBOUND_POLICY": ("privacy", "outbound_policy", str),
    "TMH_ALLOW_FILE_HASHES": ("privacy", "allow_file_hashes", _parse_bool),
    "TMH_TELEGRAM_ENABLED": ("response", "telegram_enabled", _parse_bool),
    "TMH_LOG_LEVEL": ("output", "log_level", str),
}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Secrets:
    values: dict[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Secrets:
        if env_file is not None and env_file.is_file():
            load_dotenv(env_file, override=False)
        keys = (
            "VT_API_KEY",
            "URLSCAN_API_KEY",
            "OPENTIP_API_KEY",
            "HYBRID_API_KEY",
            "OTX_API_KEY",
            "THREATFOX_AUTH_KEY",
            "VULNERS_API_KEY",
            "TELEGRAM_BOT_TOKEN",
            "TELEGRAM_CHAT_ID",
        )
        return cls({k: os.environ.get(k, "").strip() for k in keys})

    def get(self, name: str) -> str:
        return self.values.get(name, "")

    def has(self, name: str) -> bool:
        return bool(self.values.get(name))

    def __repr__(self) -> str:
        present = [k for k, v in self.values.items() if v]
        return f"Secrets(configured={present})"


@dataclass(frozen=True)
class Settings:
    data: dict[str, Any]
    digest: str

    @property
    def risk_thresholds(self) -> RiskThresholds:
        r = self.data["risk"]
        return RiskThresholds(medium=r["medium"], high=r["high"], critical=r["critical"])

    def section(self, name: str) -> dict[str, Any]:
        return cast(dict[str, Any], self.data[name])


def load_settings(
    config_path: Path | None = None,
    *,
    cli_overrides: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    dotenv_path: Path | None = None,
) -> Settings:
    merged = copy.deepcopy(DEFAULT_CONFIG)
    if dotenv_path is not None and dotenv_path.is_file():
        load_dotenv(dotenv_path, override=False)
    if config_path is not None:
        if not config_path.is_file():
            raise ConfigError(f"Файл конфигурации не найден: {config_path}")
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Некорректный JSON в {config_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("Корень config.json должен быть объектом")
        _deep_merge(merged, raw)
    environ = env if env is not None else dict(os.environ)
    for env_name, (section, key, caster) in ENV_OVERRIDES.items():
        if env_name in environ and environ[env_name] != "":
            try:
                merged[section][key] = caster(environ[env_name])
            except ValueError as exc:
                raise ConfigError(f"Некорректное значение {env_name}: {exc}") from exc
    if cli_overrides:
        _deep_merge(merged, cli_overrides)
    validate_settings(merged)
    canonical = json.dumps(merged, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return Settings(data=merged, digest=digest)


def validate_settings(data: dict[str, Any]) -> None:
    if data.get("schema_version") != 1:
        raise ConfigError("Поддерживается только schema_version = 1")
    try:
        RiskThresholds(
            medium=int(data["risk"]["medium"]),
            high=int(data["risk"]["high"]),
            critical=int(data["risk"]["critical"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(str(exc)) from exc
    if data["risk"]["model"] not in {"baseline_v1", "multi_v1"}:
        raise ConfigError("risk.model должен быть baseline_v1 или multi_v1")
    analysis = data["analysis"]
    for key in ("window_minutes", "dns_window_seconds", "dns_query_threshold", "max_indicators"):
        if not isinstance(analysis.get(key), int) or analysis[key] <= 0:
            raise ConfigError(f"analysis.{key} должен быть положительным целым числом")
    if data["privacy"]["outbound_policy"] not in {"allowlist", "deny", "open"}:
        raise ConfigError("privacy.outbound_policy должен быть allowlist, deny или open")
    limit = data["enrichment"].get("related_pass_limit", 20)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ConfigError("enrichment.related_pass_limit должен быть целым числом >= 0")
    if data["output"]["format"] not in {"json", "csv", "both"}:
        raise ConfigError("output.format должен быть json, csv или both")
    http = data["http"]
    if http["max_requests_per_run"] < 0 or http["max_retries"] < 0:
        raise ConfigError("http.max_requests_per_run и max_retries не могут быть отрицательными")


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> None:
    for key, value in override.items():
        if key not in base:
            raise ConfigError(f"Неизвестный параметр конфигурации: {key}")
        if isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
