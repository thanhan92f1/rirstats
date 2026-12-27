"""Renderers: text tables, CSV, JSON and firewall/router list formats."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Sequence
from typing import Any

from rirstats.netutil import IPNetwork, format_asn_range

TABLE_FORMATS = ("text", "csv", "json")
LIST_FORMATS = ("plain", "nft", "ipset", "bird")

_NAME_RE = re.compile(r"[^A-Za-z0-9_]+")
IPSET_NAME_MAX = 31


def set_name(text: str) -> str:
    """Turn arbitrary text into an identifier valid for nft, ipset and BIRD."""
    name = _NAME_RE.sub("_", text).strip("_").lower() or "rirstats"
    if not name[0].isalpha():
        name = "s_" + name
    return name


def text_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    """Left-aligned, space-separated columns; numbers are right-aligned."""
    cells = [[str(h) for h in headers], *(["" if v is None else str(v) for v in r] for r in rows)]
    widths = [max(len(row[i]) for row in cells) for i in range(len(headers))]
    numeric = [
        bool(rows) and all(isinstance(r[i], int | float) for r in rows)
        for i in range(len(headers))
    ]
    lines = []
    for row in cells:
        parts = [
            cell.rjust(widths[i]) if numeric[i] else cell.ljust(widths[i])
            for i, cell in enumerate(row)
        ]
        lines.append("  ".join(parts).rstrip())
    return "\n".join(lines) + "\n"


def csv_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow(["" if v is None else v for v in row])
    return buf.getvalue()


def json_dump(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=False) + "\n"


def render_networks(networks: Sequence[IPNetwork], fmt: str, name: str) -> str:
    """Render one address family's prefixes for a firewall or router.

    ``plain`` is one CIDR per line; ``nft`` is an nftables named set block to
    paste or include inside a table; ``ipset`` is input for ``ipset restore``;
    ``bird`` is a BIRD prefix-set constant.
    """
    versions = {n.version for n in networks}
    if len(versions) > 1 and fmt in ("nft", "ipset"):
        raise ValueError(f"{fmt} sets hold one address family; select --type ipv4 or ipv6")
    v6 = versions == {6}
    prefixes = [str(n) for n in networks]
    if fmt == "plain":
        return "".join(p + "\n" for p in prefixes)
    if fmt == "nft":
        lines = [
            f"set {name} {{",
            f"\ttype {'ipv6_addr' if v6 else 'ipv4_addr'}",
            "\tflags interval",
        ]
        if prefixes:
            lines.append("\telements = {")
            lines.extend(f"\t\t{p}," for p in prefixes)
            lines.append("\t}")
        lines.append("}")
        return "\n".join(lines) + "\n"
    if fmt == "ipset":
        ipset = name[:IPSET_NAME_MAX]
        maxelem = 65536
        while maxelem < len(prefixes):
            maxelem *= 2
        family = "inet6" if v6 else "inet"
        lines = [f"create {ipset} hash:net family {family} maxelem {maxelem} -exist"]
        lines.extend(f"add {ipset} {p} -exist" for p in prefixes)
        return "\n".join(lines) + "\n"
    if fmt == "bird":
        if not prefixes:
            raise ValueError("BIRD does not accept an empty prefix set")
        body = ",\n".join(f"  {p}" for p in prefixes)
        return f"define {name} = [\n{body}\n];\n"
    raise ValueError(f"unknown list format {fmt!r}")


def render_asn_ranges(ranges: Sequence[tuple[int, int]], fmt: str, name: str) -> str:
    """Render AS number ranges: ``plain`` (one per line) or ``bird`` (int set)."""
    if fmt == "plain":
        return "".join(format_asn_range(a, b) + "\n" for a, b in ranges)
    if fmt == "bird":
        if not ranges:
            raise ValueError("BIRD does not accept an empty set")
        items = [str(a) if a == b else f"{a}..{b}" for a, b in ranges]
        body = ",\n".join(f"  {i}" for i in items)
        return f"define {name} = [\n{body}\n];\n"
    raise ValueError(f"format {fmt!r} is not available for ASNs (use plain, bird, text, csv, json)")
