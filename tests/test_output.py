from __future__ import annotations

import ipaddress

import pytest

from rirstats.output import (
    csv_table,
    json_dump,
    render_asn_ranges,
    render_networks,
    set_name,
    text_table,
)

V4 = [ipaddress.ip_network("192.0.2.0/25"), ipaddress.ip_network("198.51.100.0/24")]
V6 = [ipaddress.ip_network("2001:db8::/35")]


def test_plain() -> None:
    assert render_networks(V4, "plain", "x") == "192.0.2.0/25\n198.51.100.0/24\n"
    assert render_networks([], "plain", "x") == ""


def test_nft_set() -> None:
    assert render_networks(V4, "nft", "rirstats_vn_v4") == (
        "set rirstats_vn_v4 {\n"
        "\ttype ipv4_addr\n"
        "\tflags interval\n"
        "\telements = {\n"
        "\t\t192.0.2.0/25,\n"
        "\t\t198.51.100.0/24,\n"
        "\t}\n"
        "}\n"
    )
    out = render_networks(V6, "nft", "s6")
    assert "\ttype ipv6_addr\n" in out
    assert "2001:db8::/35," in out
    assert "elements" not in render_networks([], "nft", "empty")


def test_ipset_restore() -> None:
    assert render_networks(V4, "ipset", "rirstats_vn_v4") == (
        "create rirstats_vn_v4 hash:net family inet maxelem 65536 -exist\n"
        "add rirstats_vn_v4 192.0.2.0/25 -exist\n"
        "add rirstats_vn_v4 198.51.100.0/24 -exist\n"
    )
    out = render_networks(V6, "ipset", "a" * 40)
    assert out.startswith("create " + "a" * 31 + " hash:net family inet6 ")


def test_ipset_maxelem_grows() -> None:
    nets = [ipaddress.IPv4Network((i << 8, 24)) for i in range(70000)]
    first = render_networks(nets, "ipset", "big").splitlines()[0]
    assert "maxelem 131072" in first


def test_bird_prefix_set() -> None:
    assert render_networks(V4 + V6, "bird", "vn_prefixes") == (
        "define vn_prefixes = [\n  192.0.2.0/25,\n  198.51.100.0/24,\n  2001:db8::/35\n];\n"
    )
    with pytest.raises(ValueError, match="empty"):
        render_networks([], "bird", "x")


def test_mixed_families_rejected_for_single_family_sets() -> None:
    for fmt in ("nft", "ipset"):
        with pytest.raises(ValueError, match="one address family"):
            render_networks(V4 + V6, fmt, "x")
    with pytest.raises(ValueError, match="unknown list format"):
        render_networks(V4, "pf", "x")


def test_asn_formats() -> None:
    ranges = [(64496, 64501), (65536, 65536)]
    assert render_asn_ranges(ranges, "plain", "x") == "AS64496-AS64501\nAS65536\n"
    assert render_asn_ranges(ranges, "bird", "vn_asns") == (
        "define vn_asns = [\n  64496..64501,\n  65536\n];\n"
    )
    with pytest.raises(ValueError, match="not available for ASNs"):
        render_asn_ranges(ranges, "nft", "x")
    with pytest.raises(ValueError, match="empty"):
        render_asn_ranges([], "bird", "x")


def test_set_name() -> None:
    assert set_name("rirstats_VN_v4") == "rirstats_vn_v4"
    assert set_name("my-set.name") == "my_set_name"
    assert set_name("4you") == "s_4you"
    assert set_name("---") == "rirstats"


def test_tables() -> None:
    rows: list[list[object]] = [["a", 1], ["bbb", 22]]
    assert text_table(["name", "n"], rows) == "name   n\na      1\nbbb   22\n"
    assert csv_table(["name", "n"], [["x,y", None]]) == 'name,n\n"x,y",\n'
    assert json_dump({"a": 1}) == '{\n  "a": 1\n}\n'
