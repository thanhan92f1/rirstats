"""Parser for the RIR "delegated" and "delegated-extended" statistics format.

A file consists of optional ``#`` comment lines, one version line::

    version|registry|serial|records|startdate|enddate|UTCoffset

then summary lines::

    registry|*|type|*|count|summary

then one line per resource::

    registry|cc|type|start|value|date|status[|opaque-id[|extensions...]]

The plain "delegated" files stop after ``status``; the extended files add the
opaque-id that ties together all resources held by one organisation.
"""

from __future__ import annotations

import bz2
import gzip
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from rirstats.model import KNOWN_STATUSES, RESOURCE_TYPES, Record
from rirstats.netutil import ASN_MAX

_VERSION_RE = re.compile(r"^\d+(\.\d+)*$")
_IPV4_MAX = (1 << 32) - 1


class ParseError(ValueError):
    """A malformed line, raised in strict mode (``source:line: message``)."""


@dataclass(frozen=True)
class Header:
    version: str
    registry: str
    serial: str
    records: int
    start_date: str
    end_date: str
    utc_offset: str
    source: str = ""


@dataclass(frozen=True)
class Summary:
    registry: str
    rtype: str
    count: int
    source: str = ""


@dataclass
class ParsedFile:
    source: str
    header: Header | None = None
    summaries: list[Summary] = field(default_factory=list)
    records: list[Record] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _to_int(text: str, default: int = 0) -> int:
    t = text.strip()
    return int(t) if t.isdigit() else default


def parse_record(fields: list[str], source: str = "", line: int = 0) -> Record:
    """Build a :class:`Record` from the split fields of one resource line.

    Raises :class:`ValueError` with a short reason when the line is invalid.
    """
    if len(fields) < 7:
        raise ValueError(f"expected at least 7 fields, got {len(fields)}")
    registry, cc, rtype, start, value_s, date, status = (f.strip() for f in fields[:7])
    opaque_id = fields[7].strip() if len(fields) > 7 else ""
    extensions = tuple(f.strip() for f in fields[8:])
    rtype = rtype.lower()
    status = status.lower()
    if rtype not in RESOURCE_TYPES:
        raise ValueError(f"unknown resource type {rtype!r}")
    if status not in KNOWN_STATUSES:
        raise ValueError(f"unknown status {status!r}")
    if not value_s.isdigit():
        raise ValueError(f"value is not a number: {value_s!r}")
    value = int(value_s)

    if rtype == "ipv4":
        try:
            first = int(ipaddress.IPv4Address(start))
        except ValueError as exc:
            raise ValueError(f"bad IPv4 start {start!r}") from exc
        if value <= 0:
            raise ValueError("IPv4 address count must be positive")
        last = first + value - 1
        if last > _IPV4_MAX:
            raise ValueError(f"{start} + {value} runs past 255.255.255.255")
    elif rtype == "ipv6":
        if value > 128:
            raise ValueError(f"bad IPv6 prefix length {value}")
        try:
            net = ipaddress.IPv6Network(f"{start}/{value}")
        except ValueError as exc:
            raise ValueError(f"bad IPv6 prefix {start}/{value}: {exc}") from exc
        first = int(net.network_address)
        last = int(net.broadcast_address)
    else:
        if not start.isdigit():
            raise ValueError(f"bad AS number {start!r}")
        first = int(start)
        if value <= 0:
            raise ValueError("ASN count must be positive")
        last = first + value - 1
        if last > ASN_MAX:
            raise ValueError(f"AS{start} + {value} runs past AS{ASN_MAX}")

    return Record(
        registry=registry.lower(),
        cc=cc.upper(),
        rtype=rtype,
        start=start,
        value=value,
        date=date,
        status=status,
        opaque_id=opaque_id,
        first=first,
        last=last,
        extensions=extensions,
        source=source,
        line=line,
    )


def parse_lines(lines: Iterable[str], source: str = "<input>", strict: bool = False) -> ParsedFile:
    """Parse the lines of one statistics file.

    Malformed lines are recorded in :attr:`ParsedFile.problems` and skipped, or
    raise :class:`ParseError` when ``strict`` is true.
    """
    result = ParsedFile(source=source)

    def problem(lineno: int, msg: str) -> None:
        text = f"{source}:{lineno}: {msg}"
        if strict:
            raise ParseError(text)
        result.problems.append(text)

    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("|")
        if result.header is None and not result.records and _VERSION_RE.match(fields[0]):
            if len(fields) < 7:
                problem(lineno, "short version line")
                continue
            result.header = Header(
                version=fields[0],
                registry=fields[1].strip().lower(),
                serial=fields[2].strip(),
                records=_to_int(fields[3]),
                start_date=fields[4].strip(),
                end_date=fields[5].strip(),
                utc_offset=fields[6].strip(),
                source=source,
            )
            continue
        if len(fields) >= 6 and fields[1] == "*" and fields[5].strip().lower() == "summary":
            result.summaries.append(
                Summary(
                    registry=fields[0].strip().lower(),
                    rtype=fields[2].strip().lower(),
                    count=_to_int(fields[4]),
                    source=source,
                )
            )
            continue
        try:
            result.records.append(parse_record(fields, source=source, line=lineno))
        except ValueError as exc:
            problem(lineno, str(exc))
    return result


def parse_file(path: str | Path, strict: bool = False) -> ParsedFile:
    """Parse a file on disk; ``.gz`` and ``.bz2`` files are decompressed."""
    p = Path(path)
    name = p.name
    if name.endswith(".gz"):
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            return parse_lines(fh, source=name, strict=strict)
    if name.endswith(".bz2"):
        with bz2.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            return parse_lines(fh, source=name, strict=strict)
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, source=name, strict=strict)
