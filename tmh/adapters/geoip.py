from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import geoip2.database
import geoip2.errors

from tmh.domain.models import Mode

SYNTHETIC_DEMO_GEO: dict[str, dict[str, Any]] = {
    "203.0.113.10": {
        "country": "ZZ",
        "country_name": "DEMO Synthetic Location",
        "city": "Demo City A",
        "latitude": 52.52,
        "longitude": 13.405,
        "asn": 64500,
        "organization": "DEMO Documentation Net 1",
        "accuracy_radius": 1000,
    },
    "198.51.100.20": {
        "country": "ZZ",
        "country_name": "DEMO Synthetic Location",
        "city": "Demo City B",
        "latitude": 35.6895,
        "longitude": 139.6917,
        "asn": 64501,
        "organization": "DEMO Documentation Net 2",
        "accuracy_radius": 1000,
    },
    "198.51.100.44": {
        "country": "ZZ",
        "country_name": "DEMO Synthetic Location",
        "city": "Demo City C",
        "latitude": -33.8688,
        "longitude": 151.2093,
        "asn": 64502,
        "organization": "DEMO Documentation Net 3",
        "accuracy_radius": 1000,
    },
}


@dataclass(frozen=True)
class GeoLocation:
    ip: str
    country: str | None
    country_name: str | None
    city: str | None
    latitude: float | None
    longitude: float | None
    asn: int | None
    organization: str | None
    accuracy_radius: int | None
    provider: str
    database_version: str | None = None
    synthetic_demo: bool = False
    is_country_centroid: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "country": self.country,
            "country_name": self.country_name,
            "city": self.city,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "asn": self.asn,
            "organization": self.organization,
            "accuracy_radius": self.accuracy_radius,
            "provider": self.provider,
            "database_version": self.database_version,
            "synthetic_demo": self.synthetic_demo,
            "is_country_centroid": self.is_country_centroid,
        }


class GeoIPResolver:
    def __init__(
        self,
        *,
        city_db: Path | None = None,
        country_db: Path | None = None,
        asn_db: Path | None = None,
        mode: Mode = Mode.OFFLINE,
    ) -> None:
        self.mode = mode
        self.city_reader = self._open(city_db)
        self.country_reader = self._open(country_db)
        self.asn_reader = self._open(asn_db)

    @staticmethod
    def _open(path: Path | None) -> geoip2.database.Reader | None:
        if path is None or not path.is_file():
            return None
        try:
            return geoip2.database.Reader(str(path))
        except (OSError, ValueError):
            return None

    @property
    def available(self) -> bool:
        return any((self.city_reader, self.country_reader, self.asn_reader))

    def close(self) -> None:
        for reader in (self.city_reader, self.country_reader, self.asn_reader):
            if reader is not None:
                reader.close()

    def lookup(self, ip: str) -> GeoLocation | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if self.mode == Mode.DEMO and ip in SYNTHETIC_DEMO_GEO:
            entry = SYNTHETIC_DEMO_GEO[ip]
            return GeoLocation(
                ip=ip,
                country=entry["country"],
                country_name=entry["country_name"],
                city=entry["city"],
                latitude=entry["latitude"],
                longitude=entry["longitude"],
                asn=entry["asn"],
                organization=entry["organization"],
                accuracy_radius=entry["accuracy_radius"],
                provider="synthetic_demo_fixture",
                database_version="demo-1.0",
                synthetic_demo=True,
            )
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return None
        if not self.available:
            return None
        country_code = None
        country_name = None
        city_name = None
        lat = None
        lon = None
        accuracy = None
        db_version = None
        if self.city_reader is not None:
            try:
                city_resp = self.city_reader.city(ip)
                country_code = city_resp.country.iso_code
                country_name = city_resp.country.name
                city_name = city_resp.city.name
                lat = city_resp.location.latitude
                lon = city_resp.location.longitude
                accuracy = city_resp.location.accuracy_radius
                db_version = f"maxminddb-{self.city_reader.metadata().binary_format_major_version}.{self.city_reader.metadata().binary_format_minor_version}"
            except geoip2.errors.AddressNotFoundError:
                pass
        elif self.country_reader is not None:
            try:
                country_resp = self.country_reader.country(ip)
                country_code = country_resp.country.iso_code
                country_name = country_resp.country.name
                db_version = f"maxminddb-{self.country_reader.metadata().binary_format_major_version}.{self.country_reader.metadata().binary_format_minor_version}"
            except geoip2.errors.AddressNotFoundError:
                pass
        asn = None
        org = None
        if self.asn_reader is not None:
            try:
                asn_resp = self.asn_reader.asn(ip)
                asn = asn_resp.autonomous_system_number
                org = asn_resp.autonomous_system_organization
            except geoip2.errors.AddressNotFoundError:
                pass
        if country_code is None and asn is None:
            return None
        return GeoLocation(
            ip=ip,
            country=country_code,
            country_name=country_name,
            city=city_name,
            latitude=lat,
            longitude=lon,
            asn=asn,
            organization=org,
            accuracy_radius=accuracy,
            provider="maxmind_geolite2",
            database_version=db_version,
        )
