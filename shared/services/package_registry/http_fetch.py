"""Bounded HTTP GET fetcher.

Matches the `Fetcher` protocol `(url, max_bytes) -> bytes`. Follows at
most 3 redirects, refuses non-200, streams with a byte ceiling, times out
hard at 30 s. Used by `PreviewService` to pull registry payloads.

Exceptions bubble as a single `FetchFailed`; the caller maps to an HTTP
status code.
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request


class FetchFailed(RuntimeError):
    """Non-2xx response, oversize, or network error."""


_MAX_REDIRECTS = 3
_TIMEOUT_SECONDS = 30


def http_fetch(url: str, max_bytes: int) -> bytes:
    opener = urllib.request.build_opener(_BoundedRedirectHandler())
    req = urllib.request.Request(url)
    try:
        response = opener.open(req, timeout=_TIMEOUT_SECONDS)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise FetchFailed(f"HTTP {exc.code}") from exc
    except Exception as exc:  # noqa: BLE001
        raise FetchFailed(str(exc)) from exc
    try:
        if response.status != 200:
            raise FetchFailed(f"HTTP {response.status}")
        declared = int(response.headers.get("Content-Length", "0") or 0)
        if declared and declared > max_bytes:
            raise FetchFailed(f"Content-Length {declared} > {max_bytes}")
        buf = bytearray()
        chunk_size = 64 * 1024
        while True:
            chunk = response.read(chunk_size)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise FetchFailed(f"body exceeded {max_bytes} bytes")
        return bytes(buf)
    finally:
        response.close()


class _BoundedRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = _MAX_REDIRECTS
