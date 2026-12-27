from __future__ import annotations

import ipaddress
import itertools
import random

import pytest

from rirstats.netutil import (
    collapse,
    format_asn_range,
    ipv4_count_to_networks,
    merge_ranges,
    parse_asn,
    range_to_cidrs,
    sort_networks,
)


def _v4(cidrs: list[tuple[int, int]]) -> list[str]:
    return [str(ipaddress.IPv4Network(c)) for c in cidrs]


def test_power_of_two_count_is_one_block() -> None:
    start = int(ipaddress.IPv4Address("192.0.2.0"))
    assert _v4(range_to_cidrs(start, start + 255, 32)) == ["192.0.2.0/24"]


def test_non_power_of_two_count_splits_minimally() -> None:
    nets = ipv4_count_to_networks(int(ipaddress.IPv4Address("192.0.2.128")), 96)
    assert [str(n) for n in nets] == ["192.0.2.128/26", "192.0.2.192/27"]


def test_unaligned_start() -> None:
    start = int(ipaddress.IPv4Address("198.51.100.1"))
    assert _v4(range_to_cidrs(start, start + 6, 32)) == [
        "198.51.100.1/32",
        "198.51.100.2/31",
        "198.51.100.4/31",
        "198.51.100.6/32",
    ]


def test_single_address_and_whole_space() -> None:
    assert range_to_cidrs(5, 5, 32) == [(5, 32)]
    assert range_to_cidrs(0, (1 << 32) - 1, 32) == [(0, 0)]
    assert range_to_cidrs(0, (1 << 128) - 1, 128) == [(0, 0)]


@pytest.mark.parametrize(
    ("first", "last", "bits"),
    [(5, 4, 32), (-1, 3, 32), (0, 1 << 32, 32), (0, 0, 0)],
)
def test_invalid_ranges(first: int, last: int, bits: int) -> None:
    with pytest.raises(ValueError, match="range|bits"):
        range_to_cidrs(first, last, bits)


def test_count_must_be_positive() -> None:
    with pytest.raises(ValueError, match="positive"):
        ipv4_count_to_networks(0, 0)


def _check_property(first: int, last: int, bits: int) -> None:
    cidrs = range_to_cidrs(first, last, bits)
    # contiguous, aligned, exactly covering first..last
    cursor = first
    for net, plen in cidrs:
        size = 1 << (bits - plen)
        assert net == cursor
        assert net % size == 0
        cursor += size
    assert cursor == last + 1
    # minimal: same length as the standard library's decomposition
    if bits == 32:
        ref = [
            (int(n.network_address), n.prefixlen)
            for n in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
            )
        ]
    else:
        ref = [
            (int(n.network_address), n.prefixlen)
            for n in ipaddress.summarize_address_range(
                ipaddress.IPv6Address(first), ipaddress.IPv6Address(last)
            )
        ]
    assert ref == cidrs


def test_property_random_ipv4_ranges() -> None:
    rng = random.Random(20261228)
    for _ in range(2000):
        first = rng.randrange(0, 1 << 32)
        count = rng.choice([rng.randrange(1, 300), rng.randrange(1, 1 << 20)])
        last = min(first + count - 1, (1 << 32) - 1)
        _check_property(first, last, 32)


def test_property_random_ipv6_ranges() -> None:
    rng = random.Random(3849)
    for _ in range(500):
        first = rng.randrange(0, 1 << 128)
        last = min(first + rng.randrange(1, 1 << 80), (1 << 128) - 1)
        _check_property(first, last, 128)


def test_property_typical_rir_counts() -> None:
    # Counts seen in IPv4 files: sums of power-of-two blocks on /24 boundaries.
    base = int(ipaddress.IPv4Address("192.0.2.0"))
    for count in (256, 512, 768, 1024, 1280, 1536, 2304, 3072, 5120, 7168):
        _check_property(base, base + count - 1, 32)


def test_collapse_mixed_families() -> None:
    nets = [
        ipaddress.ip_network("192.0.2.128/25"),
        ipaddress.ip_network("2001:db8:1000::/36"),
        ipaddress.ip_network("192.0.2.0/25"),
        ipaddress.ip_network("2001:db8::/36"),
    ]
    assert [str(n) for n in collapse(nets)] == ["192.0.2.0/24", "2001:db8::/35"]


def test_sort_networks() -> None:
    nets = [
        ipaddress.ip_network("2001:db8::/32"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("192.0.2.0/24"),
    ]
    assert [str(n) for n in sort_networks(nets)] == [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "2001:db8::/32",
    ]


def test_merge_ranges() -> None:
    assert merge_ranges([(10, 12), (1, 3), (4, 5), (11, 20), (30, 30)]) == [
        (1, 5),
        (10, 20),
        (30, 30),
    ]
    assert merge_ranges([]) == []
    with pytest.raises(ValueError, match="invalid"):
        merge_ranges([(3, 1)])


def test_merge_ranges_property() -> None:
    rng = random.Random(5398)
    for _ in range(200):
        ranges = []
        for _ in range(rng.randrange(1, 15)):
            lo = rng.randrange(0, 200)
            ranges.append((lo, lo + rng.randrange(0, 10)))
        merged = merge_ranges(ranges)
        covered = {v for lo, hi in ranges for v in range(lo, hi + 1)}
        assert {v for lo, hi in merged for v in range(lo, hi + 1)} == covered
        for (_, hi), (lo, _) in itertools.pairwise(merged):
            assert lo > hi + 1


def test_asn_helpers() -> None:
    assert format_asn_range(64496, 64496) == "AS64496"
    assert format_asn_range(64496, 64511) == "AS64496-AS64511"
    assert parse_asn("AS64496") == 64496
    assert parse_asn("as65536") == 65536
    assert parse_asn("64500") == 64500
    assert parse_asn("1.0") == 65536
    for bad in ("ASx", "1.x", "70000.1", "4294967296", ""):
        with pytest.raises(ValueError, match="AS number"):
            parse_asn(bad)
