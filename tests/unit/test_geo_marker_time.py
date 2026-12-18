from __future__ import annotations

from datetime import UTC, datetime

from tmh.application.pipeline import _build_geo
from tmh.domain.models import IOC, Finding, IOCOrigin, IOCType, Mode
from tmh.network.topology import NetworkGraph


class _Location:
    latitude = 10.0
    longitude = 20.0

    def to_dict(self) -> dict[str, object]:
        return {"ip": "203.0.113.10", "country": "ZZ", "latitude": 10.0, "longitude": 20.0}


class _Resolver:
    def lookup(self, ip: str) -> _Location:
        assert ip == "203.0.113.10"
        return _Location()


def test_geo_marker_keeps_local_observation_time() -> None:
    seen = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    finding = Finding(
        ioc=IOC(
            "ip:203.0.113.10",
            IOCType.IP,
            "203.0.113.10",
            IOCOrigin.OBSERVED,
            first_local_seen=seen,
            last_local_seen=seen,
        )
    )
    markers, _arcs, missing = _build_geo([finding], NetworkGraph(), None, _Resolver(), Mode.OFFLINE)
    assert missing == []
    assert markers[0]["last_seen"] == seen.isoformat()
    assert markers[0]["origin"] == "observed"
