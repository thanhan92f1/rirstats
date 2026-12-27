"""Download the latest delegated-extended files into a local cache.

This module is the only part of rirstats that uses the network, and only when
the ``fetch`` command runs.  Downloads are conditional (``If-Modified-Since``),
the published ``.md5`` checksum is verified when the registry provides one, and
files are replaced atomically so a failed download never clobbers good data.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rirstats._version import __version__
from rirstats.parser import parse_lines

SOURCES: dict[str, str] = {
    "afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    "apnic": "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
    "arin": "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
}

USER_AGENT = f"rirstats/{__version__} (+https://github.com/thanhan92f1/rirstats)"
_MD5_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32})(?![0-9a-fA-F])")

# (request, timeout) -> a context-managed response with .read() and .headers
Opener = Callable[[urllib.request.Request, float], Any]


class FetchError(RuntimeError):
    """A download or verification failure for one registry."""


@dataclass
class FetchResult:
    registry: str
    url: str
    path: Path
    status: str  # downloaded | not-modified | error
    md5: str = ""  # verified | unavailable | skipped
    size: int = 0
    message: str = ""


def default_cache_dir() -> Path:
    """``$RIRSTATS_CACHE``, else the platform's per-user cache directory."""
    env = os.environ.get("RIRSTATS_CACHE")
    if env:
        return Path(env)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "rirstats" / "cache"
    xdg = os.environ.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".cache") / "rirstats"


def cache_file_name(registry: str) -> str:
    return f"delegated-{registry}-extended-latest"


def parse_md5(text: str) -> str | None:
    """Extract the hex digest from ``.md5`` files in BSD (``MD5 (f) = x``),
    GNU (``x  f``) or bare formats."""
    m = _MD5_RE.search(text)
    return m.group(1).lower() if m else None


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)


def _check_url(url: str) -> None:
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchError(f"{url}: only http and https URLs are supported")


def _read_meta(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _get(
    url: str, opener: Opener, timeout: float, headers: Mapping[str, str]
) -> tuple[bytes, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
    with opener(req, timeout) as resp:
        body: bytes = resp.read()
        last_modified = resp.headers.get("Last-Modified") or ""
    return body, str(last_modified)


def _fetch_md5(url: str, opener: Opener, timeout: float) -> str | None:
    try:
        body, _ = _get(url, opener, timeout, {})
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 404, 410):
            return None
        raise FetchError(f"{url}: HTTP {exc.code}") from exc
    except OSError as exc:
        raise FetchError(f"{url}: {exc}") from exc
    return parse_md5(body.decode("ascii", errors="replace"))


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def fetch_one(
    registry: str,
    url: str,
    cache_dir: Path,
    *,
    opener: Opener | None = None,
    timeout: float = 60.0,
    verify_md5: bool = True,
    force: bool = False,
) -> FetchResult:
    """Download one registry's file into ``cache_dir``; raises :class:`FetchError`."""
    _check_url(url)
    open_fn = opener or _default_opener
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / cache_file_name(registry)
    meta_path = target.with_name(target.name + ".meta.json")
    meta = _read_meta(meta_path)

    headers: dict[str, str] = {}
    if not force and target.is_file() and meta.get("last_modified"):
        headers["If-Modified-Since"] = str(meta["last_modified"])
    try:
        body, last_modified = _get(url, open_fn, timeout, headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return FetchResult(registry, url, target, "not-modified", size=target.stat().st_size)
        raise FetchError(f"{url}: HTTP {exc.code}") from exc
    except OSError as exc:
        raise FetchError(f"{url}: {exc}") from exc

    parsed = parse_lines(body.decode("utf-8", errors="replace").splitlines(), source=url)
    if parsed.header is None or not parsed.records:
        raise FetchError(f"{url}: response does not look like a delegated statistics file")

    md5_state = "skipped"
    if verify_md5:
        expected = _fetch_md5(url + ".md5", open_fn, timeout)
        if expected is None:
            md5_state = "unavailable"
        else:
            actual = hashlib.md5(body, usedforsecurity=False).hexdigest()
            if actual != expected:
                raise FetchError(
                    f"{url}: MD5 mismatch (published {expected}, got {actual}); "
                    "the mirror may be mid-update, try again later"
                )
            md5_state = "verified"

    _atomic_write(target, body)
    new_meta = {
        "url": url,
        "last_modified": last_modified,
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "md5": md5_state,
        "sha256": hashlib.sha256(body).hexdigest(),
        "size": len(body),
    }
    _atomic_write(meta_path, (json.dumps(new_meta, indent=2) + "\n").encode("utf-8"))
    return FetchResult(registry, url, target, "downloaded", md5_state, len(body))


def fetch_all(
    registries: Iterable[str],
    cache_dir: Path,
    *,
    urls: Mapping[str, str] | None = None,
    opener: Opener | None = None,
    timeout: float = 60.0,
    verify_md5: bool = True,
    force: bool = False,
) -> list[FetchResult]:
    """Fetch several registries; failures are reported per registry, not raised."""
    overrides = dict(urls or {})
    results: list[FetchResult] = []
    for reg in registries:
        url = overrides.get(reg) or SOURCES.get(reg)
        target = cache_dir / cache_file_name(reg)
        if not url:
            results.append(FetchResult(reg, "", target, "error", message="unknown registry"))
            continue
        try:
            results.append(
                fetch_one(
                    reg,
                    url,
                    cache_dir,
                    opener=opener,
                    timeout=timeout,
                    verify_md5=verify_md5,
                    force=force,
                )
            )
        except FetchError as exc:
            results.append(FetchResult(reg, url, target, "error", message=str(exc)))
    return results
