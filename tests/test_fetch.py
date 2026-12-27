from __future__ import annotations

import email.message
import hashlib
import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from rirstats import fetch

DATA = (
    b"2.3|apnic|20261201|1|19830613|20261130|+1000\n"
    b"apnic|*|ipv4|*|1|summary\n"
    b"apnic|VN|ipv4|192.0.2.0|256|20100105|allocated|A9100001\n"
)
URL = "https://stats.example.net/apnic/delegated-apnic-extended-latest"


class FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        super().__init__(body)
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg


class FakeServer:
    """Maps URLs to a body, an HTTP status code or an exception."""

    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes
        self.requests: list[urllib.request.Request] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> FakeResponse:
        self.requests.append(req)
        route = self.routes.get(req.full_url, 404)
        if isinstance(route, BaseException):
            raise route
        if isinstance(route, int):
            raise urllib.error.HTTPError(
                req.full_url, route, "status", email.message.Message(), None
            )
        body: bytes
        headers: dict[str, str]
        if isinstance(route, tuple):
            body, headers = route
        else:
            body, headers = route, {}
        return FakeResponse(body, headers)


def md5_line(body: bytes, name: str = "delegated-apnic-extended-latest") -> bytes:
    return f"MD5 ({name}) = {hashlib.md5(body).hexdigest()}\n".encode()


def test_download_verifies_md5_and_writes_meta(tmp_path: Path) -> None:
    server = FakeServer(
        {
            URL: (DATA, {"Last-Modified": "Mon, 30 Nov 2026 23:00:00 GMT"}),
            URL + ".md5": md5_line(DATA),
        }
    )
    res = fetch.fetch_one("apnic", URL, tmp_path, opener=server)
    assert res.status == "downloaded"
    assert res.md5 == "verified"
    assert res.size == len(DATA)
    target = tmp_path / "delegated-apnic-extended-latest"
    assert target.read_bytes() == DATA
    meta = json.loads((tmp_path / "delegated-apnic-extended-latest.meta.json").read_text())
    assert meta["last_modified"] == "Mon, 30 Nov 2026 23:00:00 GMT"
    assert meta["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert str(server.requests[0].get_header("User-agent")).startswith("rirstats/")
    assert server.requests[0].get_header("If-modified-since") is None
    assert list(tmp_path.glob("*.tmp")) == []


def test_second_fetch_is_conditional(tmp_path: Path) -> None:
    server = FakeServer(
        {
            URL: (DATA, {"Last-Modified": "Mon, 30 Nov 2026 23:00:00 GMT"}),
            URL + ".md5": md5_line(DATA),
        }
    )
    fetch.fetch_one("apnic", URL, tmp_path, opener=server)
    server.routes[URL] = 304
    res = fetch.fetch_one("apnic", URL, tmp_path, opener=server)
    assert res.status == "not-modified"
    assert server.requests[-1].get_header("If-modified-since") == "Mon, 30 Nov 2026 23:00:00 GMT"
    # --force drops the condition
    server.routes[URL] = (DATA, {})
    res = fetch.fetch_one("apnic", URL, tmp_path, opener=server, force=True)
    assert res.status == "downloaded"
    assert server.requests[-2].get_header("If-modified-since") is None


def test_md5_mismatch_keeps_old_file(tmp_path: Path) -> None:
    target = tmp_path / "delegated-apnic-extended-latest"
    target.write_bytes(b"old")
    server = FakeServer({URL: DATA, URL + ".md5": b"0" * 32 + b"  delegated\n"})
    with pytest.raises(fetch.FetchError, match="MD5 mismatch"):
        fetch.fetch_one("apnic", URL, tmp_path, opener=server)
    assert target.read_bytes() == b"old"


def test_missing_md5_and_no_md5(tmp_path: Path) -> None:
    server = FakeServer({URL: DATA})
    assert fetch.fetch_one("apnic", URL, tmp_path, opener=server).md5 == "unavailable"
    res = fetch.fetch_one("apnic", URL, tmp_path, opener=server, verify_md5=False, force=True)
    assert res.md5 == "skipped"


def test_md5_server_error_is_fatal(tmp_path: Path) -> None:
    server = FakeServer({URL: DATA, URL + ".md5": 500})
    with pytest.raises(fetch.FetchError, match="HTTP 500"):
        fetch.fetch_one("apnic", URL, tmp_path, opener=server)
    server.routes[URL + ".md5"] = urllib.error.URLError("timed out")
    with pytest.raises(fetch.FetchError, match="timed out"):
        fetch.fetch_one("apnic", URL, tmp_path, opener=server)


def test_errors(tmp_path: Path) -> None:
    with pytest.raises(fetch.FetchError, match="HTTP 503"):
        fetch.fetch_one("apnic", URL, tmp_path, opener=FakeServer({URL: 503}))
    with pytest.raises(fetch.FetchError, match="refused"):
        fetch.fetch_one(
            "apnic", URL, tmp_path, opener=FakeServer({URL: ConnectionRefusedError("refused")})
        )
    with pytest.raises(fetch.FetchError, match="does not look like"):
        fetch.fetch_one("apnic", URL, tmp_path, opener=FakeServer({URL: b"<html>maintenance"}))
    with pytest.raises(fetch.FetchError, match="only http"):
        fetch.fetch_one("apnic", "file:///etc/passwd", tmp_path, opener=FakeServer({}))
    assert not (tmp_path / "delegated-apnic-extended-latest").exists()


def test_fetch_all_reports_per_registry(tmp_path: Path) -> None:
    other = "https://stats.example.net/arin/delegated-arin-extended-latest"
    server = FakeServer({URL: DATA, other: 404})
    results = fetch.fetch_all(
        ["apnic", "arin", "nowhere"],
        tmp_path,
        urls={"apnic": URL, "arin": other},
        opener=server,
    )
    assert [r.status for r in results] == ["downloaded", "error", "error"]
    assert "HTTP 404" in results[1].message
    assert results[2].message == "unknown registry"


@pytest.mark.parametrize(
    "text",
    [
        "MD5 (delegated-apnic-extended-latest) = 0123456789ABCDEF0123456789abcdef\n",
        "0123456789abcdef0123456789abcdef  delegated-apnic-extended-latest\n",
        "0123456789abcdef0123456789abcdef",
    ],
)
def test_parse_md5(text: str) -> None:
    assert fetch.parse_md5(text) == "0123456789abcdef0123456789abcdef"


def test_parse_md5_rejects_junk() -> None:
    assert fetch.parse_md5("no digest here") is None
    assert fetch.parse_md5("0" * 64) is None


def test_default_cache_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("RIRSTATS_CACHE", str(tmp_path / "c"))
    assert fetch.default_cache_dir() == tmp_path / "c"
    monkeypatch.delenv("RIRSTATS_CACHE")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    path = fetch.default_cache_dir()
    assert path in (tmp_path / "xdg" / "rirstats", tmp_path / "local" / "rirstats" / "cache")


def test_sources_cover_all_registries() -> None:
    assert sorted(fetch.SOURCES) == ["afrinic", "apnic", "arin", "lacnic", "ripencc"]
    for reg, url in fetch.SOURCES.items():
        assert url.startswith("https://")
        assert url.endswith(f"delegated-{reg}-extended-latest")
