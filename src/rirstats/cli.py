"""Command-line interface: ``rirstats <command> ...``."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO, TypeAlias

from rirstats import diff as diffmod
from rirstats import fetch as fetchmod
from rirstats import stats as statsmod
from rirstats._version import __version__
from rirstats.dataset import Dataset, records_to_asn_ranges, records_to_networks
from rirstats.model import (
    DELEGATED_STATUSES,
    KNOWN_STATUSES,
    REGISTRIES,
    Record,
    iso_date,
    normalise_registry,
)
from rirstats.netutil import format_asn_range, parse_asn
from rirstats.output import (
    LIST_FORMATS,
    TABLE_FORMATS,
    csv_table,
    json_dump,
    render_asn_ranges,
    render_networks,
    set_name,
    text_table,
)
from rirstats.parser import ParseError

EXIT_OK = 0
EXIT_NO_MATCH = 1
EXIT_ERROR = 2


class CliError(Exception):
    """A user-facing error: printed without a traceback, exit status 2."""


def _csv_list(text: str) -> list[str]:
    return [p.strip() for p in text.split(",") if p.strip()]


def _statuses(text: str) -> list[str]:
    values = [s.lower() for s in _csv_list(text)]
    if values == ["all"]:
        return sorted(KNOWN_STATUSES)
    bad = [s for s in values if s not in KNOWN_STATUSES]
    if bad:
        raise argparse.ArgumentTypeError(
            f"unknown status {', '.join(bad)} (choose from {', '.join(sorted(KNOWN_STATUSES))})"
        )
    return values


def _registries(text: str) -> list[str]:
    values = [normalise_registry(r) for r in _csv_list(text)]
    bad = [r for r in values if r not in REGISTRIES]
    if bad:
        raise argparse.ArgumentTypeError(
            f"unknown registry {', '.join(bad)} (choose from {', '.join(REGISTRIES)})"
        )
    return values


def _data_parent() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("data selection")
    g.add_argument(
        "-d",
        "--data",
        action="append",
        metavar="PATH",
        help="statistics file or directory of delegated-* files (repeatable; "
        "default: the fetch cache)",
    )
    g.add_argument(
        "--cache-dir", type=Path, help="cache directory (default: $RIRSTATS_CACHE or user cache)"
    )
    g.add_argument(
        "--registry", type=_registries, metavar="LIST", help="only these registries (comma list)"
    )
    g.add_argument("--strict", action="store_true", help="fail on malformed lines")
    return p


def _load(args: argparse.Namespace, paths: Sequence[str] | None = None) -> Dataset:
    inputs: list[Path]
    if paths:
        inputs = [Path(p) for p in paths]
    elif args.data:
        inputs = [Path(p) for p in args.data]
    else:
        cache = args.cache_dir or fetchmod.default_cache_dir()
        if not cache.is_dir():
            raise CliError(
                f"no data: {cache} does not exist; run 'rirstats fetch' or pass --data PATH"
            )
        inputs = [cache]
    try:
        ds = Dataset.load(inputs, strict=args.strict)
    except (OSError, ParseError) as exc:
        raise CliError(str(exc)) from exc
    if not ds.headers and not ds.records:
        raise CliError("no statistics files found in " + ", ".join(str(i) for i in inputs))
    if ds.problems:
        print(
            f"rirstats: warning: skipped {len(ds.problems)} malformed line(s); "
            f"first: {ds.problems[0]}",
            file=sys.stderr,
        )
    return ds


def _emit(out: TextIO, text: str) -> None:
    out.write(text)


# --------------------------------------------------------------------- fetch


def cmd_fetch(args: argparse.Namespace, out: TextIO) -> int:
    cache = args.cache_dir or fetchmod.default_cache_dir()
    registries = [normalise_registry(r) for r in args.registries] or list(REGISTRIES)
    unknown = [r for r in registries if r not in REGISTRIES]
    if unknown:
        raise CliError(f"unknown registry: {', '.join(unknown)}")
    urls: dict[str, str] = {}
    for item in args.url or []:
        reg, sep, url = item.partition("=")
        if not sep or not url:
            raise CliError(f"--url expects REGISTRY=URL, got {item!r}")
        urls[normalise_registry(reg)] = url
    results = fetchmod.fetch_all(
        registries,
        cache,
        urls=urls,
        timeout=args.timeout,
        verify_md5=not args.no_md5,
        force=args.force,
    )
    failed = 0
    for r in results:
        if r.status == "error":
            failed += 1
            print(f"{r.registry:<8} error         {r.message}", file=sys.stderr)
        else:
            md5 = f"md5 {r.md5}" if r.md5 else ""
            _emit(out, f"{r.registry:<8} {r.status:<13} {r.size:>10} bytes  {md5}".rstrip() + "\n")
    _emit(out, f"cache: {cache}\n")
    return EXIT_ERROR if failed else EXIT_OK


# ------------------------------------------------------------------- country


def _country_rows(records: Sequence[Record]) -> list[list[object]]:
    rows: list[list[object]] = []
    for rec in records:
        resources = (
            [format_asn_range(rec.first, rec.last)]
            if rec.rtype == "asn"
            else [str(n) for n in rec.networks()]
        )
        for res in resources:
            rows.append(
                [res, rec.registry, rec.cc, rec.status, iso_date(rec.date), rec.opaque_id]
            )
    return rows


def cmd_country(args: argparse.Namespace, out: TextIO) -> int:
    ds = _load(args)
    ccs = [c.upper() for c in _csv_list(args.cc)]
    statuses = args.status or sorted(DELEGATED_STATUSES)
    records = sorted(
        ds.filter(types=[args.type], ccs=ccs, statuses=statuses, registries=args.registry),
        key=lambda r: r.first,
    )
    fmt = args.format
    suffix = {"ipv4": "v4", "ipv6": "v6", "asn": "asn"}[args.type]
    name = set_name(args.set_name or "_".join(["rirstats", *ccs, suffix]))
    query = {"cc": ccs, "type": args.type, "status": statuses, "aggregate": args.aggregate}

    if not records:
        print(f"rirstats: no {args.type} resources for {','.join(ccs)}", file=sys.stderr)
        if fmt == "json":
            _emit(out, json_dump({"query": query, "resources": []}))
        return EXIT_NO_MATCH

    aggregate = args.aggregate or fmt in ("nft", "ipset", "bird")
    try:
        if args.type == "asn":
            ranges = records_to_asn_ranges(records, aggregate=True)
            if fmt in LIST_FORMATS:
                _emit(out, render_asn_ranges(ranges, fmt, name))
            elif aggregate:
                items = [format_asn_range(a, b) for a, b in ranges]
                _emit_simple(out, fmt, "asn", items, query)
            else:
                _emit_records(out, fmt, "asn", records, query)
            return EXIT_OK
        if fmt in LIST_FORMATS:
            _emit(out, render_networks(records_to_networks(records, aggregate), fmt, name))
        elif aggregate:
            items = [str(n) for n in records_to_networks(records, aggregate=True)]
            _emit_simple(out, fmt, "prefix", items, query)
        else:
            _emit_records(out, fmt, "prefix", records, query)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    return EXIT_OK


def _emit_simple(
    out: TextIO, fmt: str, column: str, items: Sequence[str], query: dict[str, object]
) -> None:
    if fmt == "json":
        _emit(out, json_dump({"query": query, "resources": list(items)}))
    elif fmt == "csv":
        _emit(out, csv_table([column], [[i] for i in items]))
    else:
        _emit(out, "".join(i + "\n" for i in items))


def _emit_records(
    out: TextIO, fmt: str, column: str, records: Sequence[Record], query: dict[str, object]
) -> None:
    if fmt == "json":
        _emit(out, json_dump({"query": query, "resources": [r.to_dict() for r in records]}))
        return
    headers = [column, "registry", "cc", "status", "date", "opaque_id"]
    rows = _country_rows(records)
    _emit(out, csv_table(headers, rows) if fmt == "csv" else text_table(headers, rows))


# -------------------------------------------------------------------- lookup


QueryValue: TypeAlias = int | ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_query(text: str) -> tuple[str, QueryValue]:
    s = text.strip()
    if "/" in s:
        try:
            return "ip", ipaddress.ip_network(s, strict=False).network_address
        except ValueError as exc:
            raise CliError(f"not an IP address, prefix or AS number: {text!r}") from exc
    if ":" in s or s.count(".") == 3:
        try:
            return "ip", ipaddress.ip_address(s)
        except ValueError as exc:
            raise CliError(f"not an IP address, prefix or AS number: {text!r}") from exc
    try:
        return "asn", parse_asn(s)
    except ValueError as exc:
        raise CliError(f"not an IP address, prefix or AS number: {text!r}") from exc


def _record_detail(rec: Record) -> list[tuple[str, str]]:
    if rec.rtype == "asn":
        block = f"{rec.describe()} ({rec.size} ASN{'s' if rec.size != 1 else ''})"
    elif rec.rtype == "ipv4":
        block = f"{rec.describe()} (start {rec.start}, {rec.size} addresses)"
    else:
        block = rec.describe()
    return [
        ("registry", rec.registry),
        ("cc", rec.cc or "-"),
        ("type", rec.rtype),
        ("block", block),
        ("status", rec.status),
        ("date", iso_date(rec.date) or "-"),
        ("opaque-id", rec.opaque_id or "-"),
        ("source", f"{rec.source}:{rec.line}" if rec.source else "-"),
    ]


def cmd_lookup(args: argparse.Namespace, out: TextIO) -> int:
    queries: list[tuple[str, str, QueryValue]] = []
    for q in args.query:
        kind, value = _parse_query(q)
        queries.append((q, kind, value))
    ds = _load(args)
    regs = set(args.registry) if args.registry else None
    results: list[tuple[str, list[Record]]] = []
    for text, kind, value in queries:
        if kind == "asn":
            assert isinstance(value, int)
            found = ds.lookup_asn(value)
        else:
            assert not isinstance(value, int)
            found = ds.lookup_ip(value)
        if regs is not None:
            found = [r for r in found if r.registry in regs]
        results.append((text, found))

    fmt = args.format
    if fmt == "json":
        _emit(
            out,
            json_dump(
                [{"query": q, "matches": [r.to_dict() for r in found]} for q, found in results]
            ),
        )
    elif fmt == "csv":
        rows = [
            [q, r.registry, r.cc, r.rtype, r.describe(), r.status, iso_date(r.date), r.opaque_id]
            for q, found in results
            for r in found
        ]
        headers = ["query", "registry", "cc", "type", "resource", "status", "date", "opaque_id"]
        _emit(out, csv_table(headers, rows))
    else:
        chunks = []
        for q, found in results:
            if not found:
                chunks.append(f"{q}: not found\n")
                continue
            for rec in found:
                lines = [q, *(f"  {k:<10} {v}" for k, v in _record_detail(rec))]
                chunks.append("\n".join(lines) + "\n")
        _emit(out, "\n".join(chunks))
    return EXIT_OK if all(found for _, found in results) else EXIT_NO_MATCH


# ----------------------------------------------------------------------- org


def cmd_org(args: argparse.Namespace, out: TextIO) -> int:
    ds = _load(args)
    records = ds.by_opaque_id(args.opaque_id)
    if args.type:
        records = [r for r in records if r.rtype in args.type]
    if args.registry:
        records = [r for r in records if r.registry in args.registry]
    if args.status:
        records = [r for r in records if r.status in args.status]
    fmt = args.format
    if not records:
        print(f"rirstats: no resources with opaque-id {args.opaque_id!r}", file=sys.stderr)
        if fmt == "json":
            _emit(out, json_dump({"opaque_id": args.opaque_id, "resources": []}))
        return EXIT_NO_MATCH
    if fmt == "json":
        _emit(
            out,
            json_dump({"opaque_id": args.opaque_id, "resources": [r.to_dict() for r in records]}),
        )
        return EXIT_OK
    if fmt == "plain":
        items = [
            format_asn_range(a, b) for a, b in records_to_asn_ranges(records, args.aggregate)
        ] + [str(n) for n in records_to_networks(records, args.aggregate)]
        _emit(out, "".join(i + "\n" for i in items))
        return EXIT_OK
    headers = ["type", "resource", "registry", "cc", "status", "date"]
    rows: list[list[object]] = [
        [r.rtype, r.describe(), r.registry, r.cc, r.status, iso_date(r.date)] for r in records
    ]
    if fmt == "csv":
        _emit(out, csv_table(headers, rows))
        return EXIT_OK
    _, t = statsmod.compute(records, by="registry")
    text = text_table(headers, rows)
    summary = []
    if t.ipv4_records:
        summary.append(f"{t.ipv4_addresses} IPv4 addresses ({t.ipv4_slash24:g} x /24)")
    if t.ipv6_records:
        summary.append(f"{t.ipv6_slash32:g} x IPv6 /32")
    if t.asn_records:
        summary.append(f"{t.asn_count} ASN{'s' if t.asn_count != 1 else ''}")
    _emit(out, text + "\n" + f"{len(records)} records: " + ", ".join(summary) + "\n")
    return EXIT_OK


# --------------------------------------------------------------------- stats


def cmd_stats(args: argparse.Namespace, out: TextIO) -> int:
    ds = _load(args)
    statuses = args.status or sorted(DELEGATED_STATUSES)
    ccs = [c.upper() for c in _csv_list(args.cc)] if args.cc else None
    records = ds.filter(statuses=statuses, registries=args.registry, ccs=ccs)
    groups, total = statsmod.compute(records, by=args.by)
    groups = statsmod.sort_totals(groups, args.sort)
    if args.top:
        groups = groups[: args.top]
    fmt = args.format
    if fmt == "json":
        _emit(
            out,
            json_dump(
                {
                    "by": args.by,
                    "status": statuses,
                    "groups": [g.to_dict() for g in groups],
                    "total": total.to_dict(),
                }
            ),
        )
        return EXIT_OK
    headers = [
        args.by,
        "ipv4_records",
        "ipv4_addresses",
        "ipv4_slash24",
        "ipv6_records",
        "ipv6_slash32",
        "asn_records",
        "asn_count",
    ]

    def row(t: statsmod.Totals) -> list[object]:
        return [
            t.key,
            t.ipv4_records,
            t.ipv4_addresses,
            round(t.ipv4_slash24, 2),
            t.ipv6_records,
            round(t.ipv6_slash32, 4),
            t.asn_records,
            t.asn_count,
        ]

    rows = [*(row(g) for g in groups), row(total)]
    _emit(out, csv_table(headers, rows) if fmt == "csv" else text_table(headers, rows))
    return EXIT_OK


# ---------------------------------------------------------------------- diff


def cmd_diff(args: argparse.Namespace, out: TextIO) -> int:
    old = _load(args, [args.old])
    new = _load(args, [args.new])

    def select(ds: Dataset) -> list[Record]:
        return list(
            ds.filter(
                types=args.type or None,
                registries=args.registry,
            )
        )

    changes = diffmod.diff(select(old), select(new))
    if args.cc:
        ccs = {c.upper() for c in _csv_list(args.cc)}
        changes = [
            c
            for c in changes
            if (c.old is not None and c.old.cc in ccs) or (c.new is not None and c.new.cc in ccs)
        ]
    if args.kind:
        changes = [c for c in changes if c.kind in args.kind]
    fmt = args.format
    counts = {k: sum(1 for c in changes if c.kind == k) for k in diffmod.KINDS}
    if fmt == "json":
        _emit(out, json_dump({"summary": counts, "changes": [c.to_dict() for c in changes]}))
    elif fmt == "csv":
        headers = [
            "kind",
            "type",
            "start",
            "resource",
            "fields",
            "old_registry",
            "new_registry",
            "old_cc",
            "new_cc",
            "old_status",
            "new_status",
            "old_value",
            "new_value",
            "old_date",
            "new_date",
            "old_opaque_id",
            "new_opaque_id",
        ]
        rows: list[list[object]] = []
        for c in changes:
            o, n, rec = c.old, c.new, c.record
            rows.append(
                [
                    c.kind,
                    rec.rtype,
                    rec.start,
                    rec.describe(),
                    ";".join(c.fields),
                    o.registry if o else "",
                    n.registry if n else "",
                    o.cc if o else "",
                    n.cc if n else "",
                    o.status if o else "",
                    n.status if n else "",
                    o.value if o else "",
                    n.value if n else "",
                    iso_date(o.date) if o else "",
                    iso_date(n.date) if n else "",
                    o.opaque_id if o else "",
                    n.opaque_id if n else "",
                ]
            )
        _emit(out, csv_table(headers, rows))
    else:
        lines = [diffmod.describe_change(c) for c in changes]
        summary = ", ".join(f"{v} {k}" for k, v in counts.items())
        _emit(out, "".join(line + "\n" for line in lines) + f"summary: {summary}\n")
    return EXIT_OK


# -------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rirstats",
        description="Download, parse and query the RIRs' delegated-extended statistics files "
        "(AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True
    data = _data_parent()

    p = sub.add_parser("fetch", help="download the latest files into the cache (uses the network)")
    p.add_argument(
        "registries",
        nargs="*",
        metavar="REGISTRY",
        help=f"registries to fetch (default: all of {', '.join(REGISTRIES)}; 'ripe' also works)",
    )
    p.add_argument("--cache-dir", type=Path, help="cache directory")
    p.add_argument("--url", action="append", metavar="REGISTRY=URL", help="use another mirror")
    p.add_argument("--force", action="store_true", help="ignore If-Modified-Since")
    p.add_argument("--no-md5", action="store_true", help="do not verify the published .md5")
    p.add_argument("--timeout", type=float, default=60.0, help="seconds (default 60)")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("country", parents=[data], help="prefixes or ASNs registered to countries")
    p.add_argument("cc", help="ISO 3166 country code(s), comma separated (e.g. VN or VN,LA)")
    p.add_argument("-t", "--type", choices=("ipv4", "ipv6", "asn"), default="ipv4")
    p.add_argument(
        "--status",
        type=_statuses,
        metavar="LIST",
        help="statuses to include (default allocated,assigned; 'all' for everything)",
    )
    p.add_argument("-a", "--aggregate", action="store_true", help="merge adjacent blocks")
    p.add_argument(
        "-f",
        "--format",
        choices=TABLE_FORMATS + LIST_FORMATS,
        default="text",
        help="output format; nft, ipset and bird are always aggregated",
    )
    p.add_argument(
        "--set-name", help="set name for nft/ipset/bird (default rirstats_<cc>_<v4|v6>)"
    )
    p.set_defaults(func=cmd_country)

    p = sub.add_parser("lookup", parents=[data], help="who holds an IP address, prefix or ASN")
    p.add_argument("query", nargs="+", help="IP address, prefix (network address) or AS number")
    p.add_argument("-f", "--format", choices=TABLE_FORMATS, default="text")
    p.set_defaults(func=cmd_lookup)

    p = sub.add_parser("org", parents=[data], help="all resources sharing an opaque-id")
    p.add_argument("opaque_id")
    p.add_argument("-t", "--type", type=_csv_list, metavar="LIST", help="ipv4,ipv6,asn")
    p.add_argument("--status", type=_statuses, metavar="LIST", help="statuses to include")
    p.add_argument("-a", "--aggregate", action="store_true", help="merge blocks (plain format)")
    p.add_argument("-f", "--format", choices=(*TABLE_FORMATS, "plain"), default="text")
    p.set_defaults(func=cmd_org)

    p = sub.add_parser("stats", parents=[data], help="counts and address space per RIR or country")
    p.add_argument("--by", choices=("registry", "country"), default="registry")
    p.add_argument("--cc", metavar="LIST", help="only these countries")
    p.add_argument(
        "--status",
        type=_statuses,
        metavar="LIST",
        help="statuses to count (default allocated,assigned; 'all' for everything)",
    )
    p.add_argument("--sort", choices=statsmod.SORT_KEYS, default="name")
    p.add_argument("--top", type=int, metavar="N", help="show only the first N groups")
    p.add_argument("-f", "--format", choices=TABLE_FORMATS, default="text")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("diff", parents=[data], help="changes between two snapshots")
    p.add_argument("old", help="old snapshot: file or directory")
    p.add_argument("new", help="new snapshot: file or directory")
    p.add_argument("-t", "--type", type=_csv_list, metavar="LIST", help="ipv4,ipv6,asn")
    p.add_argument("--cc", metavar="LIST", help="only changes involving these countries")
    p.add_argument(
        "--kind",
        type=_csv_list,
        metavar="LIST",
        help=f"only these kinds ({','.join(diffmod.KINDS)})",
    )
    p.add_argument("-f", "--format", choices=TABLE_FORMATS, default="text")
    p.set_defaults(func=cmd_diff)
    return parser


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    stream = out if out is not None else sys.stdout
    try:
        code: int = args.func(args, stream)
    except CliError as exc:
        print(f"rirstats: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_OK
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
