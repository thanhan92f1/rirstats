from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from rirstats import fetch
from rirstats.cli import main
from tests.test_fetch import DATA, URL, FakeServer, md5_line


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), out=out)
    return code, out.getvalue()


def test_country_text(snap1: Path) -> None:
    code, out = run("country", "VN", "-d", str(snap1))
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split() == ["prefix", "registry", "cc", "status", "date", "opaque_id"]
    assert [ln.split()[0] for ln in lines[1:]] == [
        "192.0.2.0/26",
        "192.0.2.64/26",
        "192.0.2.128/26",
        "192.0.2.192/27",
    ]
    assert "2015-03-10" in lines[3]


def test_country_aggregate_plain_and_v6(snap1: Path) -> None:
    assert run("country", "VN", "--aggregate", "-d", str(snap1)) == (
        0,
        "192.0.2.0/25\n192.0.2.128/26\n192.0.2.192/27\n",
    )
    assert run("country", "vn", "-t", "ipv6", "-a", "-d", str(snap1)) == (0, "2001:db8::/35\n")


def test_country_multiple_ccs_with_two_snapshots(snap1: Path, snap2: Path) -> None:
    code, out = run("country", "VN", "-a", "-f", "plain", "-d", str(snap2))
    assert (code, out) == (0, "192.0.2.0/24\n203.0.113.0/25\n")
    code, out = run("country", "VN,JP", "-a", "-f", "json", "-d", str(snap1))
    data = json.loads(out)
    assert data["query"]["cc"] == ["VN", "JP"]
    assert data["resources"] == ["192.0.2.0/25", "192.0.2.128/25"]


def test_country_firewall_formats(snap1: Path) -> None:
    code, out = run("country", "VN", "-f", "nft", "-d", str(snap1))
    assert code == 0
    assert out.startswith("set rirstats_vn_v4 {\n\ttype ipv4_addr\n")
    assert "\t\t192.0.2.0/25,\n" in out  # always aggregated
    code, out = run("country", "VN", "-t", "ipv6", "-f", "ipset", "-d", str(snap1))
    assert out.splitlines() == [
        "create rirstats_vn_v6 hash:net family inet6 maxelem 65536 -exist",
        "add rirstats_vn_v6 2001:db8::/35 -exist",
    ]
    code, out = run(
        "country", "VN", "-f", "bird", "--set-name", "vn-space", "-d", str(snap1)
    )
    assert out.startswith("define vn_space = [\n  192.0.2.0/25,\n")


def test_country_asn(snap1: Path) -> None:
    assert run("country", "VN", "-t", "asn", "-a", "-d", str(snap1)) == (0, "AS64496-AS64501\n")
    code, out = run("country", "VN", "-t", "asn", "-d", str(snap1))
    assert [ln.split()[0] for ln in out.splitlines()] == [
        "asn",
        "AS64496-AS64499",
        "AS64500-AS64501",
    ]
    code, out = run("country", "VN", "-t", "asn", "-f", "bird", "-d", str(snap1))
    assert out == "define rirstats_vn_asn = [\n  64496..64501\n];\n"
    code, out = run("country", "VN", "-t", "asn", "-f", "json", "-d", str(snap1))
    assert [r["asn_first"] for r in json.loads(out)["resources"]] == [64496, 64500]


def test_country_asn_nft_is_an_error(snap1: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _ = run("country", "VN", "-t", "asn", "-f", "nft", "-d", str(snap1))
    assert code == 2
    assert "not available for ASNs" in capsys.readouterr().err


def test_country_csv_and_status(snap1: Path) -> None:
    code, out = run("country", "DE,NL", "-f", "csv", "-d", str(snap1))
    rows = list(csv.DictReader(io.StringIO(out)))
    assert [r["prefix"] for r in rows] == [
        "198.51.100.0/25",
        "198.51.100.128/26",
        "198.51.100.192/26",
    ]
    assert rows[2]["opaque_id"] == "ripe-org-0002"
    code, out = run("country", "ZZ", "-t", "ipv6", "--status", "reserved", "-d", str(snap1))
    assert code == 0
    assert "2001:db8:2000::/35" in out
    code, out = run("country", "ZZ", "-t", "ipv6", "-d", str(snap1))
    assert code == 1


def test_country_no_match(snap1: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run("country", "FR", "-f", "json", "-d", str(snap1))
    assert code == 1
    assert json.loads(out)["resources"] == []
    assert "no ipv4 resources for FR" in capsys.readouterr().err


def test_bad_status_is_a_usage_error(snap1: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        run("country", "VN", "--status", "borrowed", "-d", str(snap1))
    assert exc.value.code == 2


def test_lookup_text(snap1: Path) -> None:
    code, out = run("lookup", "192.0.2.200", "AS64499", "2001:db8:9::1", "-d", str(snap1))
    assert code == 0
    blocks = out.split("\n\n")
    assert len(blocks) == 3
    assert blocks[0].splitlines()[0] == "192.0.2.200"
    assert "  opaque-id  A9100002" in blocks[0]
    assert (
        "  block      192.0.2.128/26,192.0.2.192/27 (start 192.0.2.128, 96 addresses)"
        in blocks[0]
    )
    assert "  block      AS64496-AS64499 (4 ASNs)" in blocks[1]
    assert "  cc         DE" in blocks[2]
    assert "delegated-ripencc-extended-latest:" in blocks[2]


def test_lookup_not_found_and_registry_filter(snap1: Path) -> None:
    code, out = run("lookup", "198.18.0.1", "-d", str(snap1))
    assert (code, out) == (1, "198.18.0.1: not found\n")
    code, out = run("lookup", "192.0.2.1", "--registry", "arin", "-d", str(snap1))
    assert code == 1


def test_lookup_json_csv_and_prefix(snap1: Path) -> None:
    code, out = run("lookup", "192.0.2.0/25", "AS65540", "-f", "json", "-d", str(snap1))
    data = json.loads(out)
    assert data[0]["matches"][0]["opaque_id"] == "A9100001"
    assert data[1]["matches"][0]["registry"] == "ripencc"
    code, out = run("lookup", "203.0.113.9", "-f", "csv", "-d", str(snap1))
    rows = list(csv.DictReader(io.StringIO(out)))
    assert rows[0]["status"] == "available"
    assert rows[0]["resource"] == "203.0.113.0/25"


@pytest.mark.parametrize("query", ["not-an-ip", "192.0.2.300", "300.1.1.1/8", "ASx"])
def test_lookup_bad_query(snap1: Path, query: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, _ = run("lookup", query, "-d", str(snap1))
    assert code == 2
    assert "not an IP address" in capsys.readouterr().err


def test_org(snap1: Path) -> None:
    code, out = run("org", "A9100001", "-d", str(snap1))
    assert code == 0
    assert "AS64496-AS64499" in out
    assert out.rstrip().endswith(
        "4 records: 128 IPv4 addresses (0.5 x /24), 0.0625 x IPv6 /32, 4 ASNs"
    )
    code, out = run("org", "a9100001", "-f", "plain", "-a", "-d", str(snap1))
    assert out == "AS64496-AS64499\n192.0.2.0/25\n2001:db8::/36\n"
    code, out = run("org", "A9100001", "-t", "ipv4", "-f", "csv", "-d", str(snap1))
    assert len(list(csv.DictReader(io.StringIO(out)))) == 2
    code, out = run("org", "ripe-org-0001", "-f", "json", "--registry", "ripe", "-d", str(snap1))
    assert len(json.loads(out)["resources"]) == 3
    code, out = run("org", "A9100002", "--status", "allocated", "-d", str(snap1))
    assert code == 1


def test_org_missing(snap1: Path) -> None:
    code, out = run("org", "nobody", "-f", "json", "-d", str(snap1))
    assert code == 1
    assert json.loads(out)["resources"] == []


def test_stats(snap1: Path) -> None:
    code, out = run("stats", "-d", str(snap1))
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split()[0] == "registry"
    assert [ln.split()[0] for ln in lines[1:]] == ["apnic", "arin", "ripencc", "TOTAL"]
    assert lines[-1].split() == ["TOTAL", "7", "640", "2.5", "4", "0.875", "4", "16"]
    code, out = run("stats", "--by", "country", "--sort", "ipv4", "--top", "2", "-f", "csv",
                    "-d", str(snap1))
    rows = list(csv.DictReader(io.StringIO(out)))
    assert [r["country"] for r in rows] == ["VN", "DE", "TOTAL"]
    code, out = run("stats", "--cc", "VN", "--status", "all", "-f", "json", "-d", str(snap1))
    data = json.loads(out)
    assert data["total"]["ipv4_addresses"] == 224
    assert data["groups"][0]["key"] == "apnic"


def test_diff(snap1: Path, snap2: Path) -> None:
    code, out = run("diff", str(snap1), str(snap2))
    assert code == 0
    lines = out.splitlines()
    assert lines[-1] == "summary: 2 delegated, 1 returned, 2 transferred, 1 changed"
    assert lines[0].startswith("- returned")
    code, out = run("diff", str(snap1), str(snap2), "-f", "json", "--kind", "transferred")
    data = json.loads(out)
    assert data["summary"]["transferred"] == 2
    assert [c["start"] for c in data["changes"]] == ["64510", "192.0.2.224"]
    code, out = run("diff", str(snap1), str(snap2), "-f", "csv", "--cc", "JP")
    rows = list(csv.DictReader(io.StringIO(out)))
    assert len(rows) == 1
    assert (rows[0]["old_cc"], rows[0]["new_cc"]) == ("JP", "VN")
    code, out = run("diff", str(snap1), str(snap2), "-t", "asn", "--registry", "apnic")
    assert out.splitlines()[-1] == "summary: 0 delegated, 1 returned, 0 transferred, 0 changed"


def test_no_data(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _ = run("stats", "--cache-dir", str(tmp_path / "none"))
    assert code == 2
    assert "run 'rirstats fetch'" in capsys.readouterr().err
    code, _ = run("stats", "--cache-dir", str(tmp_path))
    assert code == 2
    assert "no statistics files" in capsys.readouterr().err
    code, _ = run("stats", "-d", str(tmp_path / "missing"))
    assert code == 2


def test_malformed_lines_warn_or_fail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "delegated-test"
    f.write_text(
        "2|apnic|1|2|1|2|+0000\n"
        "apnic|VN|ipv4|192.0.2.0|256|20200101|allocated|A\n"
        "apnic|VN|ipv4|bogus|256|20200101|allocated|A\n"
    )
    code, out = run("country", "VN", "-a", "-d", str(f))
    assert (code, out) == (0, "192.0.2.0/24\n")
    assert "skipped 1 malformed line" in capsys.readouterr().err
    code, _ = run("country", "VN", "--strict", "-d", str(f))
    assert code == 2
    assert "bad IPv4 start" in capsys.readouterr().err


def test_default_cache_dir_is_used(
    tmp_path: Path, snap1: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for src in snap1.iterdir():
        (tmp_path / src.name).write_bytes(src.read_bytes())
    monkeypatch.setenv("RIRSTATS_CACHE", str(tmp_path))
    assert run("country", "DE", "-t", "asn", "-a")[1] == "AS65536-AS65543\n"


def test_fetch_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    server = FakeServer({URL: DATA, URL + ".md5": md5_line(DATA)})
    monkeypatch.setattr(fetch, "_default_opener", server)
    code, out = run("fetch", "apnic", "--cache-dir", str(tmp_path), "--url", f"apnic={URL}")
    assert code == 0
    assert out.splitlines()[0].split() == ["apnic", "downloaded", str(len(DATA)), "bytes", "md5",
                                            "verified"]
    assert run("country", "VN", "-a", "--cache-dir", str(tmp_path)) == (0, "192.0.2.0/24\n")

    code, _ = run("fetch", "ripe", "--cache-dir", str(tmp_path), "--url", f"ripe={URL}x")
    assert code == 2
    assert "HTTP 404" in capsys.readouterr().err
    code, _ = run("fetch", "iana", "--cache-dir", str(tmp_path))
    assert code == 2
    code, _ = run("fetch", "apnic", "--cache-dir", str(tmp_path), "--url", "apnic")
    assert code == 2
    assert "REGISTRY=URL" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith("rirstats 0.1.0")
