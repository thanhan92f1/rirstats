"""The record type shared by the parser, the dataset and the outputs."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from rirstats.netutil import (
    IPV4_BITS,
    IPV6_BITS,
    IPNetwork,
    format_asn_range,
    range_to_cidrs,
)

RESOURCE_TYPES = ("ipv4", "ipv6", "asn")
DELEGATED_STATUSES = frozenset({"allocated", "assigned"})
KNOWN_STATUSES = frozenset({"allocated", "assigned", "available", "reserved"})

# Registry names as they appear in the files, plus friendly aliases.
REGISTRIES = ("afrinic", "apnic", "arin", "lacnic", "ripencc")
REGISTRY_ALIASES = {"ripe": "ripencc", "ripe-ncc": "ripencc", "ripe_ncc": "ripencc"}


def normalise_registry(name: str) -> str:
    key = name.strip().lower()
    return REGISTRY_ALIASES.get(key, key)


def iso_date(raw: str) -> str:
    """``20240131`` -> ``2024-01-31``; empty, ``00000000`` or junk -> ``""``."""
    if len(raw) == 8 and raw.isdigit() and raw != "00000000":
        return f"{raw[:4]}-{raw[4:6]}-{raw[6:]}"
    return ""


@dataclass(frozen=True, slots=True)
class Record:
    """One resource line of a delegated(-extended) file.

    ``first`` and ``last`` are the inclusive integer bounds of the resource: the
    address range for IPv4/IPv6 and the AS number range for ASNs.
    """

    registry: str
    cc: str
    rtype: str
    start: str
    value: int
    date: str
    status: str
    opaque_id: str
    first: int
    last: int
    extensions: tuple[str, ...] = ()
    source: str = field(default="", compare=False)
    line: int = field(default=0, compare=False)

    @property
    def size(self) -> int:
        """Number of addresses (IPv4/IPv6) or AS numbers covered."""
        return self.last - self.first + 1

    @property
    def is_delegated(self) -> bool:
        return self.status in DELEGATED_STATUSES

    @property
    def is_ip(self) -> bool:
        return self.rtype in ("ipv4", "ipv6")

    def networks(self) -> list[IPNetwork]:
        """CIDR blocks of an IPv4/IPv6 record (IPv4 counts are split minimally)."""
        if self.rtype == "ipv4":
            return [
                ipaddress.IPv4Network((n, p))
                for n, p in range_to_cidrs(self.first, self.last, IPV4_BITS)
            ]
        if self.rtype == "ipv6":
            return [
                ipaddress.IPv6Network((n, p))
                for n, p in range_to_cidrs(self.first, self.last, IPV6_BITS)
            ]
        raise ValueError("ASN records have no networks")

    def describe(self) -> str:
        """Human-readable resource: CIDR list for IP, ``AS1-AS2`` for ASNs."""
        if self.rtype == "asn":
            return format_asn_range(self.first, self.last)
        return ",".join(str(n) for n in self.networks())

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "registry": self.registry,
            "cc": self.cc,
            "type": self.rtype,
            "start": self.start,
            "value": self.value,
            "date": iso_date(self.date),
            "status": self.status,
            "opaque_id": self.opaque_id,
        }
        if self.rtype == "asn":
            out["asn_first"] = self.first
            out["asn_last"] = self.last
        else:
            out["prefixes"] = [str(n) for n in self.networks()]
        if self.extensions:
            out["extensions"] = list(self.extensions)
        if self.source:
            out["source"] = self.source
        return out
