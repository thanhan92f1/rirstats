"""Compare two snapshots of delegated resources.

Only delegated records (status ``allocated`` or ``assigned``) take part.  They
are matched on ``(type, first address/ASN)`` across all registries, so a block
that moves from one RIR to another is reported as a transfer rather than as a
return plus a new delegation.

Change kinds:

``delegated``
    delegated in the new snapshot but not in the old one;
``returned``
    delegated in the old snapshot but not in the new one (returned, revoked,
    or now listed as available/reserved);
``transferred``
    delegated in both, but the registry, country or opaque-id changed;
``changed``
    delegated in both with the same holder, but the size, date or status
    (allocated/assigned) changed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from rirstats.model import Record, iso_date

KINDS = ("delegated", "returned", "transferred", "changed")
_HOLDER_FIELDS = ("registry", "cc", "opaque_id")
_OTHER_FIELDS = ("value", "date", "status")


@dataclass(frozen=True)
class Change:
    kind: str
    old: Record | None
    new: Record | None
    fields: tuple[str, ...] = field(default=())

    @property
    def record(self) -> Record:
        rec = self.new if self.new is not None else self.old
        assert rec is not None
        return rec

    def to_dict(self) -> dict[str, Any]:
        rec = self.record

        def side(r: Record | None) -> dict[str, Any] | None:
            if r is None:
                return None
            return {
                "registry": r.registry,
                "cc": r.cc,
                "value": r.value,
                "date": iso_date(r.date),
                "status": r.status,
                "opaque_id": r.opaque_id,
                "resource": r.describe(),
            }

        return {
            "kind": self.kind,
            "type": rec.rtype,
            "start": rec.start,
            "resource": rec.describe(),
            "fields": list(self.fields),
            "old": side(self.old),
            "new": side(self.new),
        }


def _key(rec: Record) -> tuple[str, int]:
    return (rec.rtype, rec.first)


def _delegated(records: Iterable[Record]) -> dict[tuple[str, int], Record]:
    return {_key(r): r for r in records if r.is_delegated}


def diff(old: Iterable[Record], new: Iterable[Record]) -> list[Change]:
    """Return the changes between two record collections, sorted by resource."""
    before = _delegated(old)
    after = _delegated(new)
    changes: list[Change] = []
    for key in before.keys() | after.keys():
        o = before.get(key)
        n = after.get(key)
        if o is None and n is not None:
            changes.append(Change("delegated", None, n))
        elif n is None and o is not None:
            changes.append(Change("returned", o, None))
        elif o is not None and n is not None:
            holder = tuple(f for f in _HOLDER_FIELDS if getattr(o, f) != getattr(n, f))
            other = tuple(f for f in _OTHER_FIELDS if getattr(o, f) != getattr(n, f))
            if holder:
                changes.append(Change("transferred", o, n, holder + other))
            elif other:
                changes.append(Change("changed", o, n, other))
    order = {"asn": 0, "ipv4": 1, "ipv6": 2}
    changes.sort(key=lambda c: (order.get(c.record.rtype, 9), c.record.first, c.kind))
    return changes


def describe_change(change: Change) -> str:
    """One line of text for a change."""
    o, n = change.old, change.new
    rec = change.record
    head = f"{change.kind:<11} {rec.rtype:<4} {rec.describe()}"
    if change.kind == "delegated" and n is not None:
        return (
            f"+ {head}  {n.registry} {n.cc or '-'} {n.status} "
            f"{iso_date(n.date) or '-'} {n.opaque_id or '-'}"
        )
    if change.kind == "returned" and o is not None:
        return f"- {head}  {o.registry} {o.cc or '-'} {o.status} {o.opaque_id or '-'}"
    assert o is not None
    assert n is not None
    parts = []
    for f in change.fields:
        before = getattr(o, f)
        after = getattr(n, f)
        if f == "date":
            before, after = iso_date(before) or "-", iso_date(after) or "-"
        parts.append(f"{f.replace('_', '-')} {before or '-'} -> {after or '-'}")
    mark = "~" if change.kind == "transferred" else "*"
    return f"{mark} {head}  " + ", ".join(parts)
