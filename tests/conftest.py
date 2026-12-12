from __future__ import annotations

import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from tmh.application.ports import HttpResponse


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Сетевые вызовы запрещены в автоматических тестах")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)


@pytest.fixture
def frozen_now() -> datetime:
    return datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def eve_sample(tmp_path: Path) -> Path:
    content = "\n".join(
        [
            '{"timestamp":"2026-12-12T10:00:00+0000","event_type":"alert","flow_id":101,"community_id":"c1","src_ip":"192.168.8.11","src_port":51000,"dest_ip":"8.8.8.8","dest_port":443,"proto":"TCP","alert":{"signature":"Test alert","severity":1,"signature_id":1}}',
            '{"timestamp":"2026-12-12T10:01:00Z","event_type":"dns","flow_id":102,"src_ip":"192.168.8.11","dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","dns":{"type":"query","id":10,"rrname":"Example.COM."}}',
            "not a json line",
            '{"timestamp":"bad","event_type":"alert"}',
        ]
    )
    path = tmp_path / "eve.json"
    path.write_text(content + "\n", encoding="utf-8")
    return path


class MockTransport:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.queue: list[HttpResponse | Exception] = []

    def push(
        self,
        status: int = 200,
        body: Any = None,
        *,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        import json

        payload = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
        self.queue.append(
            HttpResponse(
                status_code=status, headers=headers or {}, body=payload, elapsed_seconds=0.01
            )
        )

    def push_error(self, exc: Exception) -> None:
        self.queue.append(exc)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> HttpResponse:
        self.calls.append(
            {"method": method, "url": url, "headers": headers, "json": json_body, "params": params}
        )
        if not self.queue:
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def mock_transport() -> MockTransport:
    return MockTransport()
