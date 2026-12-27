from __future__ import annotations

import bz2
import gzip
from pathlib import Path

import pytest

from rirstats.model import iso_date, normalise_registry
from rirstats.parser import ParseError, parse_file, parse_lines, parse_record


def _fields(line: str) -> list[str]:
    return line.split("|")


def test_parse_fixture_header_summaries_records(snap1: Path) -> None:
    parsed = parse_file(snap1 / "delegated-apnic-extended-latest")
    assert parsed.problems == []
    assert parsed.header is not None
    assert parsed.header.version == "2.3"
    assert parsed.header.registry == "apnic"
    assert parsed.header.serial == "20261201"
    assert parsed.header.records == 9
    assert parsed.header.start_date == "19830613"
    assert parsed.header.end_date == "20261130"
    assert parsed.header.utc_offset == "+1000"
    assert [(s.rtype, s.count) for s in parsed.summaries] == [
        ("asn", 2),
        ("ipv4", 5),
        ("ipv6", 2),
    ]
    assert len(parsed.records) == 9
    assert sum(s.count for s in parsed.summaries) == len(parsed.records)


def test_record_fields() -> None:
    rec = parse_record(_fields("apnic|vn|ipv4|192.0.2.128|96|20150310|ASSIGNED|A9100002"))
    assert rec.registry == "apnic"
    assert rec.cc == "VN"
    assert rec.rtype == "ipv4"
    assert rec.status == "assigned"
    assert rec.opaque_id == "A9100002"
    assert rec.size == 96
    assert rec.is_delegated
    assert [str(n) for n in rec.networks()] == ["192.0.2.128/26", "192.0.2.192/27"]
    assert rec.describe() == "192.0.2.128/26,192.0.2.192/27"
    d = rec.to_dict()
    assert d["date"] == "2015-03-10"
    assert d["prefixes"] == ["192.0.2.128/26", "192.0.2.192/27"]


def test_ipv6_and_asn_records() -> None:
    v6 = parse_record(_fields("ripencc|DE|ipv6|2001:db8:8000::|33|20190402|allocated|x"))
    assert [str(n) for n in v6.networks()] == ["2001:db8:8000::/33"]
    assert v6.size == 1 << 95
    asn = parse_record(_fields("arin|US|asn|64510|2|20050101|assigned|y|ext1|ext2"))
    assert (asn.first, asn.last) == (64510, 64511)
    assert asn.extensions == ("ext1", "ext2")
    assert asn.describe() == "AS64510-AS64511"
    assert asn.to_dict()["asn_last"] == 64511
    assert asn.to_dict()["extensions"] == ["ext1", "ext2"]
    with pytest.raises(ValueError, match="no networks"):
        asn.networks()


def test_plain_delegated_format_without_opaque_id() -> None:
    parsed = parse_lines(
        [
            "2|lacnic|20261201|1|19870101|20261130|-0300",
            "lacnic|*|ipv4|*|1|summary",
            "lacnic|BR|ipv4|198.51.100.0|256|20000101|allocated",
        ]
    )
    assert parsed.problems == []
    (rec,) = parsed.records
    assert rec.opaque_id == ""
    assert rec.extensions == ()


def test_available_and_reserved_records() -> None:
    parsed = parse_lines(
        [
            "apnic||ipv4|203.0.113.0|128||available|",
            "ripencc|ZZ|ipv6|2001:db8:2000::|35|00000000|reserved|",
        ]
    )
    assert [r.status for r in parsed.records] == ["available", "reserved"]
    assert not parsed.records[0].is_delegated
    assert parsed.records[0].cc == ""
    assert iso_date(parsed.records[1].date) == ""


def test_comments_blank_lines_and_crlf() -> None:
    parsed = parse_lines(
        [
            "# comment\r\n",
            "\r\n",
            "2.3|apnic|1|1|2|3|+1000\r\n",
            "apnic|VN|asn|64496|1|20100105|allocated|A\r\n",
        ]
    )
    assert parsed.header is not None
    assert parsed.records[0].opaque_id == "A"


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("apnic|VN|ipv4|192.0.2.0", "at least 7 fields"),
        ("apnic|VN|ipv5|192.0.2.0|256|20100101|allocated|A", "unknown resource type"),
        ("apnic|VN|ipv4|192.0.2.0|256|20100101|borrowed|A", "unknown status"),
        ("apnic|VN|ipv4|192.0.2.0|many|20100101|allocated|A", "not a number"),
        ("apnic|VN|ipv4|192.0.2.300|256|20100101|allocated|A", "bad IPv4 start"),
        ("apnic|VN|ipv4|192.0.2.0|0|20100101|allocated|A", "must be positive"),
        ("apnic|VN|ipv4|255.255.255.0|512|20100101|allocated|A", "runs past"),
        ("apnic|VN|ipv6|2001:db8::1|32|20100101|allocated|A", "bad IPv6 prefix"),
        ("apnic|VN|ipv6|2001:db8::|129|20100101|allocated|A", "prefix length"),
        ("apnic|VN|asn|AS1|1|20100101|allocated|A", "bad AS number"),
        ("apnic|VN|asn|1|0|20100101|allocated|A", "must be positive"),
        ("apnic|VN|asn|4294967295|2|20100101|allocated|A", "runs past"),
    ],
)
def test_bad_records_are_reported(line: str, reason: str) -> None:
    parsed = parse_lines(["2.3|apnic|1|1|2|3|+1000", line], source="t")
    assert parsed.records == []
    assert len(parsed.problems) == 1
    assert parsed.problems[0].startswith("t:2: ")
    assert reason in parsed.problems[0]
    with pytest.raises(ParseError, match=reason):
        parse_lines(["2.3|apnic|1|1|2|3|+1000", line], source="t", strict=True)


def test_short_version_line_is_a_problem() -> None:
    parsed = parse_lines(["2.3|apnic|1"])
    assert parsed.header is None
    assert "short version line" in parsed.problems[0]


def test_compressed_files(tmp_path: Path, snap1: Path) -> None:
    raw = (snap1 / "delegated-arin-extended-latest").read_bytes()
    gz = tmp_path / "delegated-arin-extended-20261201.gz"
    gz.write_bytes(gzip.compress(raw))
    bz = tmp_path / "delegated-arin-extended-20261201.bz2"
    bz.write_bytes(bz2.compress(raw))
    for path in (gz, bz):
        parsed = parse_file(path)
        assert len(parsed.records) == 3
        assert parsed.source == path.name


def test_registry_aliases() -> None:
    assert normalise_registry("RIPE") == "ripencc"
    assert normalise_registry("apnic") == "apnic"
