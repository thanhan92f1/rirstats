"""Integer-based helpers for address ranges, CIDR blocks and ASN ranges."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from typing import TypeAlias

IPNetwork: TypeAlias = ipaddress.IPv4Network | ipaddress.IPv6Network

IPV4_BITS = 32
IPV6_BITS = 128
ASN_MAX = (1 << 32) - 1


def range_to_cidrs(first: int, last: int, bits: int) -> list[tuple[int, int]]:
    """Split the inclusive integer range ``first..last`` into the minimal list of
    CIDR blocks, returned as ``(network_int, prefix_length)`` pairs in order.

    ``bits`` is the address width (32 for IPv4, 128 for IPv6).  At each step the
    largest block that is both aligned on ``first`` and does not run past
    ``last`` is emitted, which yields the minimal decomposition.
    """
    if bits <= 0:
        raise ValueError("bits must be positive")
    if first < 0 or last >= 1 << bits:
        raise ValueError("range outside the address space")
    if first > last:
        raise ValueError("range start is after its end")
    out: list[tuple[int, int]] = []
    while first <= last:
        align = bits if first == 0 else (first & -first).bit_length() - 1
        fit = (last - first + 1).bit_length() - 1
        size = min(align, fit)
        out.append((first, bits - size))
        first += 1 << size
    return out


def ipv4_count_to_networks(start: int, count: int) -> list[ipaddress.IPv4Network]:
    """Convert an IPv4 ``start`` (as an integer) plus an address ``count`` - which
    is not necessarily a power of two - into a minimal list of networks."""
    if count <= 0:
        raise ValueError("count must be positive")
    return [
        ipaddress.IPv4Network((net, plen))
        for net, plen in range_to_cidrs(start, start + count - 1, IPV4_BITS)
    ]


def collapse(networks: Iterable[IPNetwork]) -> list[IPNetwork]:
    """Aggregate networks of one or both families into the smallest sorted list."""
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for net in networks:
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    out: list[IPNetwork] = []
    out.extend(ipaddress.collapse_addresses(v4))
    out.extend(ipaddress.collapse_addresses(v6))
    return out


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent inclusive integer ranges."""
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if lo > hi:
            raise ValueError(f"invalid range {lo}-{hi}")
        if merged and lo <= merged[-1][1] + 1:
            if hi > merged[-1][1]:
                merged[-1] = (merged[-1][0], hi)
        else:
            merged.append((lo, hi))
    return merged


def format_asn_range(first: int, last: int) -> str:
    """Render an ASN range as ``AS64496`` or ``AS64496-AS64511``."""
    return f"AS{first}" if first == last else f"AS{first}-AS{last}"


def parse_asn(text: str) -> int:
    """Parse ``AS64496``, ``as64496`` or ``64496`` (also asdot ``1.10``)."""
    s = text.strip()
    if s[:2].upper() == "AS":
        s = s[2:]
    if "." in s:
        hi, _, lo = s.partition(".")
        if not (hi.isdigit() and lo.isdigit()):
            raise ValueError(f"not an AS number: {text!r}")
        high, low = int(hi), int(lo)
        if high > 0xFFFF or low > 0xFFFF:
            raise ValueError(f"not an AS number: {text!r}")
        return (high << 16) | low
    if not s.isdigit():
        raise ValueError(f"not an AS number: {text!r}")
    value = int(s)
    if value > ASN_MAX:
        raise ValueError(f"AS number out of range: {text!r}")
    return value


def sort_networks(networks: Sequence[IPNetwork]) -> list[IPNetwork]:
    """Sort IPv4 before IPv6, then by address and prefix length."""
    return sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
