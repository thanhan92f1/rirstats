from __future__ import annotations

from pathlib import Path

import pytest

from rirstats import stats
from rirstats.dataset import Dataset
from rirstats.diff import describe_change, diff


def test_diff_snapshots(snap1: Path, snap2: Path) -> None:
    changes = diff(Dataset.load([snap1]).records, Dataset.load([snap2]).records)
    summary = [(c.kind, c.record.rtype, c.record.start) for c in changes]
    assert summary == [
        ("returned", "asn", "64500"),
        ("transferred", "asn", "64510"),
        ("delegated", "asn", "65544"),
        ("transferred", "ipv4", "192.0.2.224"),
        ("delegated", "ipv4", "203.0.113.0"),
        ("changed", "ipv6", "2001:db8:8000::"),
    ]
    inter_rir = changes[1]
    assert inter_rir.fields == ("registry", "cc", "opaque_id", "date")
    assert inter_rir.old is not None
    assert inter_rir.old.registry == "arin"
    assert inter_rir.new is not None
    assert inter_rir.new.registry == "ripencc"
    assert changes[3].fields == ("cc", "opaque_id", "date")
    assert changes[5].fields == ("status",)


def test_diff_identical_is_empty(snap1: Path) -> None:
    recs = Dataset.load([snap1]).records
    assert diff(recs, recs) == []


def test_describe_change(snap1: Path, snap2: Path) -> None:
    changes = diff(Dataset.load([snap1]).records, Dataset.load([snap2]).records)
    lines = [describe_change(c) for c in changes]
    assert lines[0] == "- returned    asn  AS64500-AS64501  apnic VN assigned A9100002"
    assert lines[2] == (
        "+ delegated   asn  AS65544-AS65547  ripencc NL assigned 2026-12-18 ripe-org-0002"
    )
    assert lines[3].startswith("~ transferred ipv4 192.0.2.224/27  cc JP -> VN, ")
    assert "date 2016-01-01 -> 2026-12-05" in lines[3]
    assert lines[5] == "* changed     ipv6 2001:db8:8000::/33  status allocated -> assigned"


def test_diff_to_dict(snap1: Path, snap2: Path) -> None:
    changes = diff(Dataset.load([snap1]).records, Dataset.load([snap2]).records)
    d = changes[4].to_dict()
    assert d["kind"] == "delegated"
    assert d["old"] is None
    assert d["new"]["cc"] == "VN"
    assert d["resource"] == "203.0.113.0/25"


def test_stats_by_registry(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    groups, total = stats.compute(ds.filter(statuses=["allocated", "assigned"]))
    by = {g.key: g for g in groups}
    assert list(by) == ["apnic", "arin", "ripencc"]
    assert (by["apnic"].ipv4_records, by["apnic"].ipv4_addresses) == (4, 256)
    assert by["apnic"].ipv6_slash32 == 0.125
    assert (by["apnic"].asn_records, by["apnic"].asn_count) == (2, 6)
    assert by["arin"].ipv6_slash32 == 0.25
    assert by["ripencc"].ipv6_slash32 == 0.5
    assert total.ipv4_addresses == 640
    assert total.ipv4_slash24 == 2.5
    assert total.ipv6_slash32 == 0.875
    assert total.asn_count == 16
    assert total.to_dict()["ipv6_records"] == 4


def test_stats_by_country_and_sorting(snap1: Path) -> None:
    ds = Dataset.load([snap1])
    groups, _ = stats.compute(ds.filter(statuses=["allocated", "assigned"]), by="country")
    assert [g.key for g in groups] == ["CA", "DE", "JP", "NL", "US", "VN"]
    assert [g.key for g in stats.sort_totals(groups, "ipv4")][:2] == ["VN", "DE"]
    assert stats.sort_totals(groups, "ipv6")[0].key == "DE"
    assert stats.sort_totals(groups, "asn")[0].key == "DE"
    assert stats.sort_totals(groups, "name")[0].key == "CA"
    with pytest.raises(ValueError, match="sort"):
        stats.sort_totals(groups, "size")
    with pytest.raises(ValueError, match="group"):
        stats.compute([], by="asn")
