from __future__ import annotations

import ipaddress
import math
import re
from datetime import UTC, datetime
from urllib.parse import urlsplit

import idna

from tmh.domain.models import IOCType

MAX_IOC_LENGTH = 2048
HASH_LENGTHS = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$", re.IGNORECASE)
CVE_RE = re.compile(r"(?i)^(?:CVE-)?(\d{4})-(\d{4,7})$")
CVE_SEARCH_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")


class InvalidIOCError(ValueError):
    pass


def make_ioc_id(kind: IOCType, value: str) -> str:
    return f"{kind.value}:{value}"


def normalize_ip(raw: str) -> str:
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise InvalidIOCError(f"Некорректный IP-адрес: {raw!r}") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def normalize_domain(raw: str) -> str:
    candidate = raw.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253:
        raise InvalidIOCError(f"Некорректная длина домена: {raw!r}")
    try:
        ascii_domain = idna.encode(candidate, uts46=True, std3_rules=False).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise InvalidIOCError(f"Ошибка IDNA для домена {raw!r}: {exc}") from exc
    if len(ascii_domain) > 253:
        raise InvalidIOCError(f"Домен слишком длинный: {raw!r}")
    labels = ascii_domain.split(".")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ascii_domain) or labels[-1].isdigit():
        raise InvalidIOCError(f"Некорректный IPv4-адрес или числовая зона верхнего уровня: {raw!r}")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise InvalidIOCError(f"Некорректная метка домена {label!r} в {raw!r}")
    return ascii_domain


def normalize_hash(raw: str) -> tuple[IOCType, str]:
    candidate = raw.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", candidate):
        raise InvalidIOCError("Хеш должен содержать только шестнадцатеричные символы")
    kind = HASH_LENGTHS.get(len(candidate))
    if kind is None:
        raise InvalidIOCError(f"Неподдерживаемая длина хеша: {len(candidate)}")
    return kind, candidate


def normalize_url(raw: str) -> tuple[str, str]:
    candidate = raw.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise InvalidIOCError("URL содержит управляющие символы")
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise InvalidIOCError(f"Некорректный URL: {raw!r}") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidIOCError(f"Поддерживаются только HTTP(S) URL: {raw!r}")
    if not parts.netloc or "@" in parts.netloc:
        raise InvalidIOCError("URL без хоста или с userinfo не допускается")
    host_raw = parts.hostname
    if not host_raw:
        raise InvalidIOCError("Не удалось извлечь хост из URL")
    try:
        host = normalize_ip(host_raw)
    except InvalidIOCError:
        host = normalize_domain(host_raw)
    netloc = host if port is None else f"{host}:{port}"
    path = parts.path or "/"
    normalized = f"{scheme}://{netloc}{path}"
    if parts.query:
        normalized = f"{normalized}?{parts.query}"
    return normalized, host


def normalize_cve(raw: str) -> str:
    candidate = raw.strip()
    if candidate.lower().startswith("cve:"):
        candidate = candidate[4:].strip()
    match = CVE_RE.match(candidate)
    if not match:
        raise InvalidIOCError(f"Некорректный идентификатор CVE: {raw!r}")
    return f"CVE-{match.group(1)}-{match.group(2)}"


def extract_cve_ids(text: str) -> list[str]:
    if not isinstance(text, str) or "cve" not in text.lower():
        return []
    seen: dict[str, None] = {}
    for match in CVE_SEARCH_RE.finditer(text):
        seen[match.group(0).upper()] = None
    return list(seen)


def normalize_ioc(raw: str) -> tuple[IOCType, str]:
    if not isinstance(raw, str):
        raise InvalidIOCError("IOC должен быть строкой")
    candidate = raw.strip()
    if not candidate:
        raise InvalidIOCError("Пустой IOC")
    if len(candidate) > MAX_IOC_LENGTH:
        raise InvalidIOCError(f"IOC превышает {MAX_IOC_LENGTH} символов")
    lowered = candidate.lower()
    if lowered.startswith(("http://", "https://")):
        url, _ = normalize_url(candidate)
        return IOCType.URL, url
    if lowered.startswith(("cve:", "cve-")):
        return IOCType.CVE, normalize_cve(candidate)
    if re.fullmatch(r"(?i)[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", candidate):
        return normalize_hash(candidate)
    try:
        return IOCType.IP, normalize_ip(candidate)
    except InvalidIOCError:
        pass
    try:
        return IOCType.DOMAIN, normalize_domain(candidate)
    except InvalidIOCError as exc:
        raise InvalidIOCError(f"Не удалось классифицировать IOC {raw!r}: {exc}") from exc


def defang(value: str) -> str:
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def escape_csv_formula(value: object) -> object:
    if not isinstance(value, str):
        return value
    stripped = value.lstrip(" ")
    if value.startswith(FORMULA_PREFIXES) or stripped.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def parse_timestamp(raw: object) -> datetime | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        if not math.isfinite(raw) or raw < 0:
            return None
        try:
            return datetime.fromtimestamp(float(raw), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return parse_timestamp(float(text))
    normalized = text
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    match = re.search(r"([+-]\d{2})(\d{2})$", normalized)
    if match and "T" in normalized:
        normalized = f"{normalized[: match.start()]}{match.group(1)}:{match.group(2)}"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
