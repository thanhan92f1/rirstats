from __future__ import annotations

from pathlib import Path

import pytest

from rirstats.dataset import Dataset, expand_inputs, records_to_asn_ranges, records_to_networks
from rirstats.parser import parse_lines


def test_load_directory(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    assert {h.registry for h in ds.headers} == {"apnic", "arin", "ripencc"}
    assert len(ds.records) == 9 + 5 + 3
    assert ds.problems == []


def test_expand_inputs_skips_sidecar_files(tmp_path: Path, snap1: Path) -> None:
    src = snap1 / "delegated-arin-extended-latest"
    (tmp_path / "delegated-arin-extended-latest").write_bytes(src.read_bytes())
    (tmp_path / "delegated-arin-extended-latest.md5").write_text("x")
    (tmp_path / "delegated-arin-extended-latest.meta.json").write_text("{}")
    (tmp_path / "notes.txt").write_text("x")
    assert [p.name for p in expand_inputs([tmp_path])] == ["delegated-arin-extended-latest"]
    with pytest.raises(FileNotFoundError):
        expand_inputs([tmp_path / "missing"])


def test_file_without_header_is_reported(tmp_path: Path) -> None:
    f = tmp_path / "junk.txt"
    f.write_text("<html>not a stats file</html>\n")
    ds = Dataset.load([f])
    assert ds.headers == []
    assert any("no version line" in p for p in ds.problems)


def test_filter(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    vn4 = list(ds.filter(types=["ipv4"], ccs=["vn"], statuses=["allocated", "assigned"]))
    assert [r.start for r in vn4] == ["192.0.2.0", "192.0.2.64", "192.0.2.128"]
    arin = list(ds.filter(registries=["arin"]))
    assert len(arin) == 3
    ripe = list(ds.filter(registries=["ripe"], types=["ipv6"]))
    assert [r.status for r in ripe] == ["allocated", "reserved"]


def test_networks_and_aggregation(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    vn4 = list(ds.filter(types=["ipv4"], ccs=["VN"], statuses=["allocated", "assigned"]))
    assert [str(n) for n in records_to_networks(vn4)] == [
        "192.0.2.0/26",
        "192.0.2.64/26",
        "192.0.2.128/26",
        "192.0.2.192/27",
    ]
    assert [str(n) for n in records_to_networks(vn4, aggregate=True)] == [
        "192.0.2.0/25",
        "192.0.2.128/26",
        "192.0.2.192/27",
    ]
    vn6 = list(ds.filter(types=["ipv6"], ccs=["VN"]))
    assert [str(n) for n in records_to_networks(vn6, aggregate=True)] == ["2001:db8::/35"]
    asn = list(ds.filter(types=["asn"], ccs=["VN"]))
    assert records_to_asn_ranges(asn) == [(64496, 64499), (64500, 64501)]
    assert records_to_asn_ranges(asn, aggregate=True) == [(64496, 64501)]


@pytest.mark.parametrize(
    ("query", "registry", "status", "opaque_id"),
    [
        ("192.0.2.0", "apnic", "allocated", "A9100001"),
        ("192.0.2.200", "apnic", "assigned", "A9100002"),
        ("192.0.2.255", "apnic", "allocated", "A9100003"),
        ("203.0.113.5", "apnic", "available", ""),
        ("203.0.113.200", "arin", "allocated", "f00dcafe01"),
        ("198.51.100.255", "ripencc", "assigned", "ripe-org-0002"),
        ("2001:db8:9000::1", "ripencc", "allocated", "ripe-org-0001"),
        ("2001:db8:2abc::", "ripencc", "reserved", ""),
        ("2001:db8:7fff:ffff:ffff:ffff:ffff:ffff", "arin", "allocated", "f00dcafe02"),
    ],
)
def test_lookup_ip(snap1: Path, query: str, registry: str, status: str, opaque_id: str) -> None:
    ds = Dataset.load([snap1])
    (rec,) = ds.lookup_ip(query)
    assert (rec.registry, rec.status, rec.opaque_id) == (registry, status, opaque_id)


def test_lookup_misses(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    assert ds.lookup_ip("198.18.0.1") == []
    assert ds.lookup_ip("3fff::1") == []
    assert ds.lookup_ip("0.0.0.0") == []
    assert ds.lookup_asn(64495) == []
    assert ds.lookup_asn(65544) == []


def test_lookup_asn(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    assert ds.lookup_asn(64499)[0].opaque_id == "A9100001"
    assert ds.lookup_asn(65543)[0].registry == "ripencc"
    assert ds.lookup_asn(64511)[0].registry == "arin"


def test_lookup_with_overlapping_records() -> None:
    # Overlaps should not occur in real files, but lookups must stay correct.
    parsed = parse_lines(
        [
            "x|AA|ipv4|192.0.2.0|256|20200101|allocated|big",
            "x|BB|ipv4|192.0.2.16|16|20200101|assigned|small",
            "x|CC|ipv4|192.0.2.40|8|20200101|assigned|other",
        ]
    )
    ds = Dataset(parsed.records)
    assert [r.opaque_id for r in ds.lookup_ip("192.0.2.20")] == ["small", "big"]
    assert [r.opaque_id for r in ds.lookup_ip("192.0.2.100")] == ["big"]
    assert [r.opaque_id for r in ds.lookup_ip("192.0.2.44")] == ["other", "big"]


def test_by_opaque_id(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    recs = ds.by_opaque_id("a9100001")
    assert [(r.rtype, r.start) for r in recs] == [
        ("asn", "64496"),
        ("ipv4", "192.0.2.0"),
        ("ipv4", "192.0.2.64"),
        ("ipv6", "2001:db8::"),
    ]
    assert ds.by_opaque_id("  ") == []
    assert ds.by_opaque_id("nobody") == []
