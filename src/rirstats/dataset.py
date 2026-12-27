"""A set of parsed files with filtering, lookup and aggregation helpers."""

from __future__ import annotations

import ipaddress
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from rirstats.model import Record, normalise_registry
from rirstats.netutil import IPNetwork, collapse, merge_ranges
from rirstats.parser import Header, Summary, parse_file

# File names written by ``rirstats fetch`` and published by the RIRs.
DATA_SUFFIXES_SKIPPED = (".md5", ".asc", ".sha256", ".meta.json", ".tmp", ".part")


def is_data_file(path: Path) -> bool:
    name = path.name
    return (
        path.is_file()
        and name.startswith("delegated-")
        and not any(name.endswith(s) for s in DATA_SUFFIXES_SKIPPED)
    )


def expand_inputs(paths: Iterable[str | Path]) -> list[Path]:
    """Expand directories into the ``delegated-*`` files they contain."""
    out: list[Path] = []
    for item in paths:
        p = Path(item)
        if p.is_dir():
            out.extend(sorted(c for c in p.iterdir() if is_data_file(c)))
        elif p.is_file():
            out.append(p)
        else:
            raise FileNotFoundError(f"no such file or directory: {p}")
    return out


@dataclass
class _Index:
    records: list[Record]
    starts: list[int]
    max_end: list[int]

    @classmethod
    def build(cls, records: Iterable[Record]) -> _Index:
        recs = sorted(records, key=lambda r: (r.first, r.last))
        starts = [r.first for r in recs]
        max_end: list[int] = []
        top = -1
        for r in recs:
            top = max(top, r.last)
            max_end.append(top)
        return cls(recs, starts, max_end)

    def containing(self, value: int) -> list[Record]:
        # Records whose start is <= value are recs[:i]; walk back while the
        # running maximum end still reaches value (handles overlaps correctly).
        j = bisect_right(self.starts, value) - 1
        found: list[Record] = []
        while j >= 0 and self.max_end[j] >= value:
            rec = self.records[j]
            if rec.last >= value:
                found.append(rec)
            j -= 1
        found.sort(key=lambda r: r.size)
        return found


class Dataset:
    """Records from one or more statistics files."""

    def __init__(
        self,
        records: Sequence[Record],
        headers: Sequence[Header] = (),
        summaries: Sequence[Summary] = (),
        problems: Sequence[str] = (),
    ) -> None:
        self.records: list[Record] = list(records)
        self.headers: list[Header] = list(headers)
        self.summaries: list[Summary] = list(summaries)
        self.problems: list[str] = list(problems)
        self._indexes: dict[str, _Index] = {}

    @classmethod
    def load(cls, paths: Iterable[str | Path], strict: bool = False) -> Dataset:
        records: list[Record] = []
        headers: list[Header] = []
        summaries: list[Summary] = []
        problems: list[str] = []
        for path in expand_inputs(paths):
            parsed = parse_file(path, strict=strict)
            if parsed.header is None:
                problems.append(f"{parsed.source}: no version line (is this a stats file?)")
            else:
                headers.append(parsed.header)
            records.extend(parsed.records)
            summaries.extend(parsed.summaries)
            problems.extend(parsed.problems)
        return cls(records, headers, summaries, problems)

    def filter(
        self,
        *,
        types: Iterable[str] | None = None,
        ccs: Iterable[str] | None = None,
        statuses: Iterable[str] | None = None,
        registries: Iterable[str] | None = None,
    ) -> Iterator[Record]:
        type_set = {t.lower() for t in types} if types is not None else None
        cc_set = {c.upper() for c in ccs} if ccs is not None else None
        status_set = {s.lower() for s in statuses} if statuses is not None else None
        reg_set = {normalise_registry(r) for r in registries} if registries is not None else None
        for rec in self.records:
            if type_set is not None and rec.rtype not in type_set:
                continue
            if cc_set is not None and rec.cc not in cc_set:
                continue
            if status_set is not None and rec.status not in status_set:
                continue
            if reg_set is not None and rec.registry not in reg_set:
                continue
            yield rec

    def _index(self, rtype: str) -> _Index:
        idx = self._indexes.get(rtype)
        if idx is None:
            idx = _Index.build(r for r in self.records if r.rtype == rtype)
            self._indexes[rtype] = idx
        return idx

    def lookup_ip(
        self, address: str | ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> list[Record]:
        """Records containing an address, smallest first."""
        addr = ipaddress.ip_address(address) if isinstance(address, str) else address
        rtype = "ipv4" if addr.version == 4 else "ipv6"
        return self._index(rtype).containing(int(addr))

    def lookup_asn(self, asn: int) -> list[Record]:
        """Records containing an AS number, smallest first."""
        return self._index("asn").containing(asn)

    def by_opaque_id(self, opaque_id: str) -> list[Record]:
        """All records sharing an opaque-id (case-insensitive), sorted by type and start."""
        key = opaque_id.strip().lower()
        if not key:
            return []
        order = {"asn": 0, "ipv4": 1, "ipv6": 2}
        found = [r for r in self.records if r.opaque_id.lower() == key]
        found.sort(key=lambda r: (order.get(r.rtype, 9), r.first))
        return found


def records_to_networks(records: Iterable[Record], aggregate: bool = False) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for rec in records:
        if rec.is_ip:
            nets.extend(rec.networks())
    if aggregate:
        return collapse(nets)
    return sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def records_to_asn_ranges(
    records: Iterable[Record], aggregate: bool = False
) -> list[tuple[int, int]]:
    ranges = [(r.first, r.last) for r in records if r.rtype == "asn"]
    if aggregate:
        return merge_ranges(ranges)
    return sorted(ranges)
