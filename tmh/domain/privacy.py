from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from tmh.domain.models import IOC, IOCOrigin, IOCType, Mode, ProviderStatus
from tmh.domain.validation import (
    InvalidIOCError,
    make_ioc_id,
    normalize_domain,
    normalize_ioc,
    normalize_ip,
)

BLOCKED_DOMAIN_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".intranet",
    ".invalid",
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    status: ProviderStatus
    reason: str
    outbound_ioc: IOC | None = None
    coarser_match: bool = False


@dataclass(frozen=True)
class OutboundPolicy:
    policy: str = "allowlist"
    allow_full_urls: bool = False
    allow_file_hashes: bool = False
    allow_manual_file: bool = False
    has_allowlist: bool = False
    allowed_exact: frozenset[str] = frozenset()
    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    allowed_domains: frozenset[str] = frozenset()
    manual_exact: frozenset[str] = frozenset()
    manual_file_exact: frozenset[str] = frozenset()
    internal_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    internal_domains: frozenset[str] = frozenset()

    @classmethod
    def from_entries(
        cls,
        entries: list[str],
        *,
        policy: str = "allowlist",
        allow_full_urls: bool = False,
        allow_file_hashes: bool = False,
        allow_manual_file: bool = False,
        manual_iocs: list[IOC] | None = None,
        manual_file_iocs: list[IOC] | None = None,
        internal_cidrs: list[str] | None = None,
        internal_domains: list[str] | None = None,
    ) -> OutboundPolicy:
        exact: set[str] = set()
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        domains: set[str] = set()
        for raw in entries:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "/" in line and not line.lower().startswith(("http://", "https://")):
                try:
                    networks.append(ipaddress.ip_network(line, strict=False))
                    continue
                except ValueError:
                    pass
            try:
                kind, value = normalize_ioc(line)
            except ValueError:
                continue
            if kind == IOCType.DOMAIN:
                domains.add(value)
            exact.add(make_ioc_id(kind, value))
        internal_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in internal_cidrs or []:
            try:
                internal_nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue
        internal_dom = frozenset(
            d for d in (normalize_domain(x) for x in (internal_domains or [])) if d
        )
        return cls(
            policy=policy,
            allow_full_urls=allow_full_urls,
            allow_file_hashes=allow_file_hashes,
            allow_manual_file=allow_manual_file,
            has_allowlist=bool(exact or networks or domains),
            allowed_exact=frozenset(exact),
            allowed_networks=tuple(networks),
            allowed_domains=frozenset(domains),
            manual_exact=frozenset(i.id for i in (manual_iocs or [])),
            manual_file_exact=frozenset(i.id for i in (manual_file_iocs or [])),
            internal_networks=tuple(internal_nets),
            internal_domains=internal_dom,
        )

    def check(self, ioc: IOC, mode: Mode) -> PolicyDecision:
        if mode in {Mode.DEMO, Mode.OFFLINE}:
            return PolicyDecision(
                allowed=False,
                status=ProviderStatus.POLICY_SKIPPED,
                reason=f"Режим {mode.value} не выполняет внешних запросов",
            )
        if ioc.type in {IOCType.IP, IOCType.DOMAIN, IOCType.URL}:
            host = ioc.value
            if ioc.type == IOCType.URL:
                from tmh.domain.validation import normalize_url

                _, host = normalize_url(ioc.value)
            if is_private_or_reserved_host(host, self.internal_networks, self.internal_domains):
                return PolicyDecision(
                    allowed=False,
                    status=ProviderStatus.POLICY_SKIPPED,
                    reason="Частный, служебный или внутренний адрес исключён из внешней передачи",
                )
        if ioc.type.is_hash and not self.allow_file_hashes:
            return PolicyDecision(
                allowed=False,
                status=ProviderStatus.POLICY_SKIPPED,
                reason="Передача хешей файлов запрещена (privacy.allow_file_hashes=false / нет --allow-file-hashes)",
            )
        if self.policy == "open":
            return PolicyDecision(allowed=True, status=ProviderStatus.OK, reason="Политика open")
        if self.policy == "deny":
            return PolicyDecision(
                allowed=False,
                status=ProviderStatus.POLICY_SKIPPED,
                reason="Политика outbound_policy=deny запрещает все внешние запросы",
            )

        if ioc.type == IOCType.URL and not self.allow_full_urls:
            from tmh.domain.validation import normalize_url

            _, host = normalize_url(ioc.value)
            host_ioc = IOC(
                id=make_ioc_id(IOCType.DOMAIN, host),
                type=IOCType.DOMAIN,
                value=host,
                origin=ioc.origin,
            )
            if is_private_or_reserved_host(host, self.internal_networks, self.internal_domains):
                return PolicyDecision(
                    allowed=False,
                    status=ProviderStatus.POLICY_SKIPPED,
                    reason="Хост URL является внутренним/служебным",
                )
            if not self._is_authorized(host_ioc):
                return PolicyDecision(
                    allowed=False,
                    status=ProviderStatus.POLICY_SKIPPED,
                    reason="Хост URL отсутствует в источнике разрешения (SEC-02, allow_full_urls=false)",
                )
            return PolicyDecision(
                allowed=True,
                status=ProviderStatus.OK,
                reason="Выполняется только lookup хоста (allow_full_urls=false)",
                outbound_ioc=host_ioc,
                coarser_match=True,
            )

        if not self._is_authorized(ioc):
            return PolicyDecision(
                allowed=False,
                status=ProviderStatus.POLICY_SKIPPED,
                reason=(
                    "IOC не разрешён: пересечение с --allowlist сужает набор"
                    if self.has_allowlist
                    else "IOC отсутствует в источнике разрешения (--allowlist / --ioc / --allow-manual-file)"
                ),
            )
        return PolicyDecision(
            allowed=True,
            status=ProviderStatus.OK,
            reason="Разрешено политикой SEC-02",
        )

    def _is_authorized(self, ioc: IOC) -> bool:
        if self.has_allowlist:
            return self._is_allowlisted(ioc)
        if ioc.origin == IOCOrigin.MANUAL:
            if ioc.id in self.manual_exact:
                return True
            return self.allow_manual_file and ioc.id in self.manual_file_exact
        return False

    def _is_allowlisted(self, ioc: IOC) -> bool:
        if ioc.id in self.allowed_exact:
            return True
        if ioc.type == IOCType.IP:
            addr = ipaddress.ip_address(ioc.value)
            return any(addr in net for net in self.allowed_networks)
        if ioc.type == IOCType.DOMAIN:
            return ioc.value in self.allowed_domains
        return False

    def is_scoring_type_allowed(self, kind: IOCType) -> bool:
        if kind.is_hash and not self.allow_file_hashes:
            return False
        return not (kind == IOCType.URL and not self.allow_full_urls)


def is_private_or_reserved_host(
    host: str,
    internal_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    internal_domains: frozenset[str] = frozenset(),
) -> bool:
    try:
        addr = ipaddress.ip_address(normalize_ip(host))
    except ValueError:
        domain = host.rstrip(".").lower()
        if "." not in domain:
            return True
        if domain.endswith(BLOCKED_DOMAIN_SUFFIXES):
            return True
        return any(domain == d or domain.endswith(f".{d}") for d in internal_domains)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or not addr.is_global
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr in ipaddress.ip_network("fc00::/7"):
        return True
    return any(addr in net for net in internal_networks)


@dataclass
class AllowlistLoader:
    warnings: list[str] = field(default_factory=list)

    def load_file(self, path: str) -> list[str]:
        p = Path(path)
        if not p.is_file():
            raise InvalidIOCError(f"Файл allowlist не найден: {path}")
        return p.read_text(encoding="utf-8").splitlines()
