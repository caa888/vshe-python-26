from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any

SCHEMA_VERSION = 1
RISK_MODEL_BASELINE = "baseline_v1"
RISK_MODEL_MULTI = "multi_v1"


class Mode(StrEnum):
    DEMO = "demo"
    LIVE = "live"
    OFFLINE = "offline"


class IOCType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    CVE = "cve"

    @property
    def is_hash(self) -> bool:
        return self in {IOCType.MD5, IOCType.SHA1, IOCType.SHA256}


class IOCOrigin(StrEnum):
    OBSERVED = "observed"
    MANUAL = "manual"
    RELATED = "related"


class EventType(StrEnum):
    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    FLOW = "flow"
    FILEINFO = "fileinfo"
    PACKET = "packet"
    CONN = "conn"
    ARP = "arp"
    DHCP = "dhcp"


class ProviderStatus(StrEnum):
    OK = "ok"
    NOT_FOUND = "not_found"
    UNSUPPORTED = "unsupported"
    DISABLED = "disabled"
    MISSING_KEY = "missing_key"
    POLICY_SKIPPED = "policy_skipped"
    RATE_LIMITED = "rate_limited"
    AUTH_ERROR = "auth_error"
    TIMEOUT = "timeout"
    NETWORK_ERROR = "network_error"
    INVALID_RESPONSE = "invalid_response"
    PROVIDER_ERROR = "provider_error"

    @property
    def is_successful(self) -> bool:
        return self in {ProviderStatus.OK, ProviderStatus.NOT_FOUND}


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    RELATED = "related"
    UNKNOWN = "unknown"


class Directness(StrEnum):
    DIRECT = "direct"
    INDIRECT = "indirect"
    NONE = "none"


class CacheState(StrEnum):
    MISS = "miss"
    HIT = "hit"
    STALE = "stale"
    BYPASS = "bypass"


class TimeKind(StrEnum):
    OBSERVED = "observed"
    FIRST_SEEN = "first_seen"
    LAST_SEEN = "last_seen"
    PUBLISHED = "published"
    ANALYZED = "analyzed"
    RETRIEVED = "retrieved"
    UNKNOWN = "unknown"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssessmentState(StrEnum):
    COMPLETE = "complete"
    PRELIMINARY = "preliminary"
    INSUFFICIENT = "insufficient"


class ActionStatus(StrEnum):
    PLANNED = "planned"
    EXECUTED = "executed"
    SIMULATED = "simulated"
    SKIPPED = "skipped"
    FAILED = "failed"


class ActionType(StrEnum):
    LOG = "log"
    CONSOLE_WARNING = "console_warning"
    NOTIFY = "notify"
    SIMULATE_BLOCK = "simulate_block"
    SIMULATE_QUARANTINE = "simulate_quarantine"
    MANUAL_REVIEW = "manual_review"


class HostStatus(StrEnum):
    IOC_OBSERVED = "ioc_observed"
    POTENTIALLY_AFFECTED = "potentially_affected"
    RELATED_HOST = "related_host"
    CONFIRMED_COMPROMISE = "confirmed_compromise"
    NO_MATCHES = "no_matches"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class IOC:
    id: str
    type: IOCType
    value: str
    origin: IOCOrigin
    first_local_seen: datetime | None = None
    last_local_seen: datetime | None = None
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "value": self.value,
            "origin": self.origin.value,
            "first_local_seen": to_iso(self.first_local_seen),
            "last_local_seen": to_iso(self.last_local_seen),
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class Event:
    id: str
    timestamp: datetime
    source: str
    sensor_id: str
    type: EventType
    evidence_ref: str
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    flow_id: str | None = None
    community_id: str | None = None
    signature: str | None = None
    severity: int | None = None
    dns_query: str | None = None
    dns_type: str | None = None
    dns_id: str | None = None
    http_host: str | None = None
    http_path: str | None = None
    tls_sni: str | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    fields: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": to_iso(self.timestamp),
            "source": self.source,
            "sensor_id": self.sensor_id,
            "type": self.type.value,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "flow_id": self.flow_id,
            "community_id": self.community_id,
            "evidence_ref": self.evidence_ref,
            "signature": self.signature,
            "severity": self.severity,
            "dns_query": self.dns_query,
            "http_host": self.http_host,
            "http_path": self.http_path,
            "tls_sni": self.tls_sni,
            "hashes": dict(self.hashes),
            "fields": _json_safe(self.fields),
        }


@dataclass(frozen=True)
class Evidence:
    id: str
    source: str
    input_sha256: str | None = None
    line_number: int | None = None
    frame_number: int | None = None
    provider_record_id: str | None = None
    observed_at: datetime | None = None
    retrieved_at: datetime | None = None
    link: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "input_sha256": self.input_sha256,
            "line_number": self.line_number,
            "frame_number": self.frame_number,
            "provider_record_id": self.provider_record_id,
            "observed_at": to_iso(self.observed_at),
            "retrieved_at": to_iso(self.retrieved_at),
            "link": self.link,
        }


@dataclass(frozen=True)
class Candidate:
    ioc: IOC
    reason: str
    event_ids: tuple[str, ...]
    internal_ip: str | None = None
    direction: str = "unknown"


@dataclass(frozen=True)
class RelatedIOC:
    ioc: IOC
    relation_type: str
    directness: Directness
    reference: str | None = None
    observed_at: datetime | None = None


@dataclass(frozen=True)
class ProviderResult:
    provider: str
    ioc_id: str
    status: ProviderStatus
    verdict: Verdict = Verdict.UNKNOWN
    directness: Directness = Directness.NONE
    checked_at: datetime | None = None
    data_as_of: datetime | None = None
    evidence_ids: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    cache_state: CacheState = CacheState.BYPASS
    cache_age_seconds: int | None = None
    related: tuple[RelatedIOC, ...] = ()

    @property
    def is_stale(self) -> bool:
        return self.cache_state == CacheState.STALE

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ioc_id": self.ioc_id,
            "status": self.status.value,
            "verdict": self.verdict.value,
            "directness": self.directness.value,
            "checked_at": to_iso(self.checked_at),
            "data_as_of": to_iso(self.data_as_of),
            "evidence_ids": list(self.evidence_ids),
            "details": _json_safe(self.details),
            "error_code": self.error_code,
            "cache_state": self.cache_state.value,
            "cache_age_seconds": self.cache_age_seconds,
            "related": [
                {
                    "ioc": r.ioc.to_dict(),
                    "relation_type": r.relation_type,
                    "directness": r.directness.value,
                    "reference": r.reference,
                    "observed_at": to_iso(r.observed_at),
                }
                for r in self.related
            ],
        }


@dataclass(frozen=True)
class Sighting:
    ioc_id: str
    source: str
    kind: str
    timestamp: datetime | None
    time_kind: TimeKind
    reference: str | None
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_id": self.ioc_id,
            "source": self.source,
            "kind": self.kind,
            "timestamp": to_iso(self.timestamp),
            "time_kind": self.time_kind.value,
            "reference": self.reference,
            "description": self.description,
        }


@dataclass(frozen=True)
class Relationship:
    from_id: str
    to_id: str
    relation_type: str
    source: str
    directness: Directness
    observed_at: datetime | None
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_id": self.from_id,
            "to_id": self.to_id,
            "relation_type": self.relation_type,
            "source": self.source,
            "directness": self.directness.value,
            "observed_at": to_iso(self.observed_at),
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass
class Host:
    id: str
    addresses: list[str] = field(default_factory=list)
    mac_observations: list[str] = field(default_factory=list)
    zone: str = "unknown"
    roles: list[str] = field(default_factory=list)
    role_source: str = "heuristic"
    confidence: str = "low"
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    hostname: str | None = None
    os: str | None = None
    status: HostStatus = HostStatus.UNKNOWN
    status_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "addresses": list(self.addresses),
            "mac_observations": list(self.mac_observations),
            "zone": self.zone,
            "roles": list(self.roles),
            "role_source": self.role_source,
            "confidence": self.confidence,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "hostname": self.hostname,
            "os": self.os,
            "status": self.status.value,
            "status_reason": self.status_reason,
        }


@dataclass
class Connection:
    src_host_id: str
    dst_host_id: str
    protocol: str
    ports: list[int] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    packet_count: int = 0
    flow_count: int = 0
    alert_count: int = 0
    evidence_ids: list[str] = field(default_factory=list)
    origin: str = "observed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_host_id": self.src_host_id,
            "dst_host_id": self.dst_host_id,
            "protocol": self.protocol,
            "ports": sorted(set(self.ports)),
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "packet_count": self.packet_count,
            "flow_count": self.flow_count,
            "alert_count": self.alert_count,
            "evidence_ids": list(self.evidence_ids),
            "origin": self.origin,
        }


@dataclass(frozen=True)
class Contribution:
    source: str
    points: int
    max_points: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Coverage:
    configured: int = 0
    applicable: int = 0
    attempted: int = 0
    successful: int = 0
    informative: int = 0
    scoring_configured: int = 0
    scoring_applicable: int = 0
    scoring_attempted: int = 0
    scoring_successful: int = 0
    scoring_informative: int = 0
    freshness: str = "no_data"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: RiskLevel
    contributions: tuple[Contribution, ...]
    assessment_state: AssessmentState
    coverage: Coverage
    basis: str
    model_version: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level.value,
            "assessment_state": self.assessment_state.value,
            "model_version": self.model_version,
            "contributions": {c.source: c.points for c in self.contributions},
            "contribution_details": [c.to_dict() for c in self.contributions],
            "coverage": self.coverage.to_dict(),
            "basis": self.basis,
        }


@dataclass(frozen=True)
class Recommendation:
    id: str
    ioc_id: str
    target_system: str
    purpose: str
    period_start: datetime | None
    period_end: datetime | None
    required_audit: str
    query_example: str
    expected_fields: str
    interpretation: str
    limitations: str
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ioc_id": self.ioc_id,
            "target_system": self.target_system,
            "purpose": self.purpose,
            "period_start": to_iso(self.period_start),
            "period_end": to_iso(self.period_end),
            "required_audit": self.required_audit,
            "query_example": self.query_example,
            "expected_fields": self.expected_fields,
            "interpretation": self.interpretation,
            "limitations": self.limitations,
            "references": list(self.references),
        }


@dataclass(frozen=True)
class ActionResult:
    type: ActionType
    planned_at: datetime
    completed_at: datetime | None
    status: ActionStatus
    error_code: str | None = None
    simulated: bool = False
    reason: str = ""
    notification_status: str = "not_requested"

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.value,
            "planned_at": to_iso(self.planned_at),
            "completed_at": to_iso(self.completed_at),
            "status": self.status.value,
            "error_code": self.error_code,
            "simulated": self.simulated,
            "reason": self.reason,
            "notification_status": self.notification_status,
        }


@dataclass
class Finding:
    ioc: IOC
    event_ids: list[str] = field(default_factory=list)
    host_ids: list[str] = field(default_factory=list)
    provider_results: list[ProviderResult] = field(default_factory=list)
    sightings: list[Sighting] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    risk: RiskAssessment | None = None
    recommendations: list[Recommendation] = field(default_factory=list)
    actions: list[ActionResult] = field(default_factory=list)
    alert_count: int = 0
    anomaly_count: int = 0
    max_severity: int | None = None

    @property
    def suspicious_observations(self) -> int:
        return self.alert_count + self.anomaly_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc": self.ioc.to_dict(),
            "event_ids": list(self.event_ids),
            "host_ids": list(self.host_ids),
            "alert_count": self.alert_count,
            "anomaly_count": self.anomaly_count,
            "severity": self.max_severity,
            "providers": [p.to_dict() for p in self.provider_results],
            "sightings": [s.to_dict() for s in self.sightings],
            "relationships": [r.to_dict() for r in self.relationships],
            "risk": self.risk.to_dict() if self.risk else None,
            "recommendations": [r.to_dict() for r in self.recommendations],
            "actions": [a.to_dict() for a in self.actions],
        }


def to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return to_iso(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        return None
    return value
