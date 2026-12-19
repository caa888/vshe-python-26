from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import requests

from tmh.adapters.cache import FileCache
from tmh.adapters.http import EgressBlockedError, RequestsHttpTransport, ResponseTooLargeError
from tmh.application.ports import HttpResponse
from tmh.domain.models import (
    IOC,
    CacheState,
    Directness,
    IOCType,
    ProviderResult,
    ProviderStatus,
    RelatedIOC,
    Verdict,
)


@dataclass(frozen=True)
class ProviderCapabilities:
    supported_types: frozenset[IOCType]
    min_interval_seconds: float = 0.0
    daily_limit: int | None = None
    supports_deep: bool = False
    notes: str = ""


@dataclass
class RequestBudget:
    max_requests: int = 100
    max_retry_wait_seconds: float = 30.0
    used: int = 0
    stopped_providers: set[str] = field(default_factory=set)
    last_request_at: dict[str, float] = field(default_factory=dict)
    daily_counts: dict[str, int] = field(default_factory=dict)
    truncated_notes: list[str] = field(default_factory=list)
    monotonic: Callable[[], float] = time.monotonic

    def can_request(self, provider: str, daily_limit: int | None = None) -> tuple[bool, str]:
        if provider in self.stopped_providers:
            return False, "провайдер остановлен до конца запуска из-за лимита/квоты"
        if self.used >= self.max_requests:
            return False, f"достигнут общий лимит {self.max_requests} HTTP-запросов за запуск"
        if daily_limit is not None and self.daily_counts.get(provider, 0) >= daily_limit:
            self.stopped_providers.add(provider)
            self.truncated_notes.append(
                f"{provider}: достигнут суточный лимит {daily_limit} запросов, провайдер остановлен"
            )
            return False, f"достигнут суточный лимит {daily_limit} для {provider}"
        return True, ""

    def record(self, provider: str) -> None:
        self.used += 1
        self.daily_counts[provider] = self.daily_counts.get(provider, 0) + 1
        self.last_request_at[provider] = self.monotonic()

    def wait_time(self, provider: str, min_interval: float) -> float:
        if min_interval <= 0 or provider not in self.last_request_at:
            return 0.0
        elapsed = self.monotonic() - self.last_request_at[provider]
        return max(0.0, min_interval - elapsed)


class BaseProvider:
    name: str = "base"
    scoring: bool = True
    api_key_env: str = ""
    capabilities: ProviderCapabilities = ProviderCapabilities(supported_types=frozenset())

    def __init__(
        self,
        *,
        api_key: str = "",
        enabled: bool = True,
        transport: RequestsHttpTransport | None = None,
        cache: FileCache | None = None,
        budget: RequestBudget | None = None,
        max_retries: int = 1,
        max_retry_wait_seconds: float = 30.0,
        clock: Callable[[], datetime] | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self.api_key = api_key
        self.enabled = enabled
        self.transport = transport
        self.cache = cache
        self.budget = budget or RequestBudget()
        if monotonic is not None:
            self.budget.monotonic = monotonic
        self.max_retries = max(0, max_retries)
        self.max_retry_wait_seconds = max_retry_wait_seconds
        self.clock = clock or (lambda: datetime.now(UTC))
        self.sleeper = sleeper
        self.logger = logging.getLogger(f"tmh.providers.{self.name}")

    def supports(self, kind: IOCType) -> bool:
        return kind in self.capabilities.supported_types

    def validate_ioc(self, ioc: IOC) -> ProviderResult | None:
        return None

    def lookup(
        self,
        ioc: IOC,
        *,
        deep: bool = False,
        max_related: int = 20,
    ) -> ProviderResult:
        now = self.clock()
        if not self.enabled:
            return self._result(ioc, ProviderStatus.DISABLED, checked_at=now, error_code="disabled")
        if not self.supports(ioc.type):
            return self._result(
                ioc,
                ProviderStatus.UNSUPPORTED,
                checked_at=now,
                error_code="unsupported_ioc_type",
            )
        invalid = self.validate_ioc(ioc)
        if invalid is not None:
            return invalid
        if not self.api_key:
            return self._result(
                ioc, ProviderStatus.MISSING_KEY, checked_at=now, error_code="missing_api_key"
            )
        if self.transport is None:
            return self._result(
                ioc, ProviderStatus.PROVIDER_ERROR, checked_at=now, error_code="no_transport"
            )

        cache_key = FileCache.make_key(self.name, ioc.type.value, ioc.value, "base")
        stale_result: ProviderResult | None = None
        if self.cache is not None:
            cached, state, age = self.cache.load(self.name, cache_key, now=now)
            if cached is not None and state == CacheState.HIT:
                result = _result_from_dict(cached)
                return _with_query(
                    ProviderResult(
                        provider=result.provider,
                        ioc_id=result.ioc_id,
                        status=result.status,
                        verdict=result.verdict,
                        directness=result.directness,
                        checked_at=result.checked_at,
                        data_as_of=result.data_as_of,
                        evidence_ids=result.evidence_ids,
                        details=result.details,
                        error_code=result.error_code,
                        cache_state=CacheState.HIT,
                        cache_age_seconds=age,
                        related=result.related,
                    ),
                    cache="hit",
                    api="not_called",
                )
            if cached is not None and state == CacheState.STALE:
                stale_result = _result_from_dict(cached)

        allowed, _ = self.budget.can_request(self.name, self.capabilities.daily_limit)
        if not allowed:
            if stale_result is not None:
                return _with_query(
                    self._as_stale(stale_result, now), cache="stale", api="not_called"
                )
            return self._result(
                ioc, ProviderStatus.RATE_LIMITED, checked_at=now, error_code="budget_exceeded"
            )

        try:
            result = self._fetch(ioc, deep=deep, max_related=max_related)
        except EgressBlockedError:
            return self._result(
                ioc, ProviderStatus.POLICY_SKIPPED, checked_at=now, error_code="egress_blocked"
            )
        except ResponseTooLargeError:
            return self._result(
                ioc,
                ProviderStatus.INVALID_RESPONSE,
                checked_at=now,
                error_code="response_too_large",
            )
        except requests.exceptions.Timeout:
            if stale_result is not None:
                return _with_query(self._as_stale(stale_result, now), cache="stale", api="failed")
            return self._result(ioc, ProviderStatus.TIMEOUT, checked_at=now, error_code="timeout")
        except requests.exceptions.RequestException:
            if stale_result is not None:
                return _with_query(self._as_stale(stale_result, now), cache="stale", api="failed")
            return self._result(
                ioc, ProviderStatus.NETWORK_ERROR, checked_at=now, error_code="network_error"
            )

        previous = tuple(rel.ioc.id for rel in stale_result.related) if stale_result else ()
        cache_step = "bypass" if self.cache is None else "stale" if stale_result else "miss"
        result = _with_query(result, cache=cache_step, api="called", previous=previous)
        if (
            self.cache is not None
            and result.status.is_successful
            and not result.details.get("partial_errors")
        ):
            self.cache.save(self.name, cache_key, result.to_dict(), now=now)
        return result

    def _fetch(self, ioc: IOC, *, deep: bool, max_related: int) -> ProviderResult:
        raise NotImplementedError

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        ioc: IOC,
        optional_context: bool = False,
    ) -> tuple[dict[str, Any] | list[Any] | None, ProviderResult | None]:
        assert self.transport is not None
        attempts = 0
        while True:
            attempts += 1
            allowed, reason = self.budget.can_request(self.name, self.capabilities.daily_limit)
            if not allowed:
                return None, self._result(
                    ioc, ProviderStatus.RATE_LIMITED, checked_at=self.clock(), error_code=reason
                )
            wait = self.budget.wait_time(self.name, self.capabilities.min_interval_seconds)
            if wait > 0:
                self.sleeper(wait)
            self.budget.record(self.name)
            try:
                response: HttpResponse = self.transport.request(
                    method, url, headers=headers, json_body=json_body, params=params
                )
            except (requests.exceptions.Timeout, requests.exceptions.RequestException):
                if attempts <= self.max_retries:
                    continue
                raise

            if response.status_code == 404:
                return None, self._result(ioc, ProviderStatus.NOT_FOUND, checked_at=self.clock())
            if response.status_code in {401, 403}:
                body_hint = response.body[:500].decode("utf-8", errors="replace").lower()
                if optional_context and (
                    "premium" in body_hint or "permission" in body_hint or "plan" in body_hint
                ):
                    return None, self._result(
                        ioc,
                        ProviderStatus.UNSUPPORTED,
                        checked_at=self.clock(),
                        error_code="plan_restricted",
                    )
                if "quota" in body_hint or "rate limit" in body_hint:
                    self.budget.stopped_providers.add(self.name)
                    return None, self._result(
                        ioc,
                        ProviderStatus.RATE_LIMITED,
                        checked_at=self.clock(),
                        error_code="quota_exceeded_403",
                    )
                return None, self._result(
                    ioc,
                    ProviderStatus.AUTH_ERROR,
                    checked_at=self.clock(),
                    error_code=f"http_{response.status_code}",
                )
            if response.status_code == 400:
                body_hint = response.body[:500].decode("utf-8", errors="replace").lower()
                if "api key" in body_hint or "apikey" in body_hint:
                    return None, self._result(
                        ioc,
                        ProviderStatus.AUTH_ERROR,
                        checked_at=self.clock(),
                        error_code="invalid_api_key_format",
                    )
                return None, self._result(
                    ioc,
                    ProviderStatus.PROVIDER_ERROR,
                    checked_at=self.clock(),
                    error_code="http_400",
                )
            if response.status_code == 414:
                return None, self._result(
                    ioc,
                    ProviderStatus.UNSUPPORTED,
                    checked_at=self.clock(),
                    error_code="uri_too_long_414",
                )
            if response.status_code == 429:
                retry_after = _extract_retry_after(response.headers)
                wait_seconds = _safe_float(retry_after)
                if (
                    wait_seconds is None
                    or wait_seconds > self.max_retry_wait_seconds
                    or attempts > self.max_retries
                ):
                    self.budget.stopped_providers.add(self.name)
                    self.budget.truncated_notes.append(
                        f"{self.name}: остановлен по 429 до следующего запуска "
                        f"(ожидание {retry_after or 'неизвестно'} с > {self.max_retry_wait_seconds} с или исчерпаны повторы)"
                    )
                    return None, self._result(
                        ioc,
                        ProviderStatus.RATE_LIMITED,
                        checked_at=self.clock(),
                        error_code="http_429",
                        details={"retry_after_seconds": retry_after},
                    )
                self.sleeper(max(0.0, wait_seconds))
                continue
            if 500 <= response.status_code < 600:
                if attempts <= self.max_retries:
                    continue
                return None, self._result(
                    ioc,
                    ProviderStatus.PROVIDER_ERROR,
                    checked_at=self.clock(),
                    error_code="http_5xx",
                )
            if 300 <= response.status_code < 400:
                return None, self._result(
                    ioc,
                    ProviderStatus.POLICY_SKIPPED,
                    checked_at=self.clock(),
                    error_code="redirect_blocked",
                )
            if response.status_code != 200:
                return None, self._result(
                    ioc,
                    ProviderStatus.PROVIDER_ERROR,
                    checked_at=self.clock(),
                    error_code=f"http_{response.status_code}",
                )
            try:
                data = response.json()
            except (ValueError, UnicodeDecodeError):
                return None, self._result(
                    ioc,
                    ProviderStatus.INVALID_RESPONSE,
                    checked_at=self.clock(),
                    error_code="invalid_json",
                )
            if not isinstance(data, (dict, list)):
                return None, self._result(
                    ioc,
                    ProviderStatus.INVALID_RESPONSE,
                    checked_at=self.clock(),
                    error_code="unexpected_json_type",
                )
            return data, None

    def _result(
        self,
        ioc: IOC,
        status: ProviderStatus,
        *,
        checked_at: datetime,
        verdict: Verdict = Verdict.UNKNOWN,
        directness: Directness = Directness.NONE,
        details: dict[str, Any] | None = None,
        error_code: str | None = None,
        evidence_ids: tuple[str, ...] = (),
        related: tuple[RelatedIOC, ...] = (),
        data_as_of: datetime | None = None,
    ) -> ProviderResult:
        return ProviderResult(
            provider=self.name,
            ioc_id=ioc.id,
            status=status,
            verdict=verdict,
            directness=directness,
            checked_at=checked_at,
            data_as_of=data_as_of,
            evidence_ids=evidence_ids,
            details=details or {},
            error_code=error_code,
            cache_state=CacheState.MISS if self.cache else CacheState.BYPASS,
            related=related,
        )

    def _as_stale(self, stale: ProviderResult, now: datetime) -> ProviderResult:
        age = int((now - (stale.checked_at or now)).total_seconds())
        return ProviderResult(
            provider=stale.provider,
            ioc_id=stale.ioc_id,
            status=stale.status,
            verdict=stale.verdict,
            directness=stale.directness,
            checked_at=stale.checked_at,
            data_as_of=stale.data_as_of,
            evidence_ids=stale.evidence_ids,
            details=stale.details,
            error_code=stale.error_code,
            cache_state=CacheState.STALE,
            cache_age_seconds=age,
            related=stale.related,
        )


def _extract_retry_after(headers: dict[str, str]) -> str | None:
    lowered = {k.lower(): v for k, v in headers.items()}
    for key in ("retry-after", "x-rate-limit-reset", "x-ratelimit-reset"):
        if key in lowered:
            return lowered[key]
    return None


def _safe_float(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _result_from_dict(data: dict[str, Any]) -> ProviderResult:
    from tmh.domain.models import IOCOrigin
    from tmh.domain.validation import parse_timestamp

    related = tuple(
        RelatedIOC(
            ioc=IOC(
                id=r["ioc"]["id"],
                type=IOCType(r["ioc"]["type"]),
                value=r["ioc"]["value"],
                origin=IOCOrigin(r["ioc"]["origin"]),
            ),
            relation_type=r["relation_type"],
            directness=Directness(r["directness"]),
            reference=r.get("reference"),
            observed_at=parse_timestamp(r.get("observed_at")),
        )
        for r in data.get("related", [])
    )
    return ProviderResult(
        provider=data["provider"],
        ioc_id=data["ioc_id"],
        status=ProviderStatus(data["status"]),
        verdict=Verdict(data.get("verdict", "unknown")),
        directness=Directness(data.get("directness", "none")),
        checked_at=parse_timestamp(data.get("checked_at")),
        data_as_of=parse_timestamp(data.get("data_as_of")),
        evidence_ids=tuple(data.get("evidence_ids", [])),
        details=data.get("details", {}),
        error_code=data.get("error_code"),
        cache_state=CacheState(data.get("cache_state", "miss")),
        related=related,
    )


def _with_query(
    result: ProviderResult,
    *,
    cache: str,
    api: str,
    previous: tuple[str, ...] = (),
) -> ProviderResult:
    fresh = {rel.ioc.id for rel in result.related}
    details = dict(result.details)
    details["query"] = {
        "step_1_cache": cache,
        "step_2_api": api,
        "step_3_overlap_with_previous": sorted(set(previous) & fresh),
    }
    return replace(result, details=details)


def safe_json_dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, default=str)
