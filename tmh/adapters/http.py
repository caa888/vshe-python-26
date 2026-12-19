from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from tmh.application.ports import HttpResponse

ALLOWED_API_HOSTS = frozenset(
    {
        "www.virustotal.com",
        "urlscan.io",
        "opentip.kaspersky.com",
        "www.hybrid-analysis.com",
        "hybrid-analysis.com",
        "otx.alienvault.com",
        "threatfox-api.abuse.ch",
        "vulners.com",
        "api.telegram.org",
    }
)


class EgressBlockedError(RuntimeError):
    pass


class ResponseTooLargeError(RuntimeError):
    pass


class SecretRedactor(logging.Filter):
    def __init__(self, secrets: list[str] | None = None) -> None:
        super().__init__()
        self._secrets = [s for s in (secrets or []) if s and len(s) >= 4]

    def add_secret(self, secret: str) -> None:
        if secret and len(secret) >= 4 and secret not in self._secrets:
            self._secrets.append(secret)

    def redact(self, text: str) -> str:
        redacted = text
        for secret in self._secrets:
            redacted = redacted.replace(secret, "***REDACTED***")
        return redacted

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redact(str(record.msg))
        if record.args:
            record.args = tuple(self.redact(a) if isinstance(a, str) else a for a in record.args)
        return True


class RequestsHttpTransport:
    def __init__(
        self,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 15.0,
        max_response_bytes: int = 5 * 1024 * 1024,
        allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
        session: requests.Session | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_response_bytes = max_response_bytes
        self.allowed_hosts = allowed_hosts
        self.session = session or requests.Session()
        self.redactor = redactor or SecretRedactor()
        self.logger = logging.getLogger(__name__)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> HttpResponse:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in self.allowed_hosts:
            raise EgressBlockedError(
                f"Запрещённый адрес назначения: {parts.scheme}://{parts.hostname}"
            )
        start = time.monotonic()
        try:
            with self.session.request(
                method=method,
                url=url,
                headers=headers,
                json=json_body,
                params=params,
                timeout=(self.connect_timeout, self.read_timeout),
                allow_redirects=False,
                stream=True,
                verify=True,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise EgressBlockedError(
                        f"HTTP redirect ({response.status_code}) заблокирован политикой SEC-03"
                    )
                chunks: list[bytes] = []
                received = 0
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    received += len(chunk)
                    if received > self.max_response_bytes:
                        raise ResponseTooLargeError(
                            f"Ответ превышает лимит {self.max_response_bytes} байт"
                        )
                    chunks.append(chunk)
                elapsed = time.monotonic() - start
                safe_headers = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower()
                    in {
                        "content-type",
                        "retry-after",
                        "x-ratelimit-limit",
                        "x-ratelimit-remaining",
                        "date",
                    }
                }
                return HttpResponse(
                    status_code=response.status_code,
                    headers=safe_headers,
                    body=b"".join(chunks),
                    elapsed_seconds=elapsed,
                )
        except requests.exceptions.Timeout:
            self.logger.warning("http_timeout host=%s", parts.hostname)
            raise
        except requests.exceptions.SSLError:
            self.logger.error("http_tls_error host=%s", parts.hostname)
            raise
        except requests.exceptions.RequestException as exc:
            self.logger.warning(
                "http_network_error host=%s error=%s", parts.hostname, type(exc).__name__
            )
            raise
