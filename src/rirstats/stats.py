"""Aggregate counts per registry or per country."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from rirstats.model import Record

_SLASH24 = 1 << 8
_SLASH32_V6 = 1 << 96


@dataclass
class Totals:
    key: str
    ipv4_records: int = 0
    ipv4_addresses: int = 0
    ipv6_records: int = 0
    ipv6_addresses: int = 0
    asn_records: int = 0
    asn_count: int = 0

    def add(self, rec: Record) -> None:
        if rec.rtype == "ipv4":
            self.ipv4_records += 1
            self.ipv4_addresses += rec.size
        elif rec.rtype == "ipv6":
            self.ipv6_records += 1
            self.ipv6_addresses += rec.size
        else:
            self.asn_records += 1
            self.asn_count += rec.size

    @property
    def ipv4_slash24(self) -> float:
        """IPv4 space as a number of /24 blocks."""
        return self.ipv4_addresses / _SLASH24

    @property
    def ipv6_slash32(self) -> float:
        """IPv6 space as a number of /32 blocks (a /29 counts as 8, a /48 as 1/65536)."""
        return self.ipv6_addresses / _SLASH32_V6

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "ipv4_records": self.ipv4_records,
            "ipv4_addresses": self.ipv4_addresses,
            "ipv4_slash24": self.ipv4_slash24,
            "ipv6_records": self.ipv6_records,
            "ipv6_slash32": self.ipv6_slash32,
            "asn_records": self.asn_records,
            "asn_count": self.asn_count,
        }


SORT_KEYS = ("name", "ipv4", "ipv6", "asn")


def compute(records: Iterable[Record], by: str = "registry") -> tuple[list[Totals], Totals]:
    """Group records by ``registry`` or ``country``; returns (groups, grand total)."""
    if by not in ("registry", "country"):
        raise ValueError(f"cannot group by {by!r}")
    groups: dict[str, Totals] = {}
    total = Totals("TOTAL")
    for rec in records:
        key = rec.registry if by == "registry" else (rec.cc or "-")
        groups.setdefault(key, Totals(key)).add(rec)
        total.add(rec)
    return sorted(groups.values(), key=lambda t: t.key), total


def sort_totals(rows: list[Totals], key: str) -> list[Totals]:
    if key == "name":
        return sorted(rows, key=lambda t: t.key)
    if key == "ipv4":
        return sorted(rows, key=lambda t: (-t.ipv4_addresses, t.key))
    if key == "ipv6":
        return sorted(rows, key=lambda t: (-t.ipv6_addresses, t.key))
    if key == "asn":
        return sorted(rows, key=lambda t: (-t.asn_count, t.key))
    raise ValueError(f"unknown sort key {key!r}")
