"""Small HTTP helpers: bounded body reads and JSON replies for the stdlib servers in this example."""
from __future__ import annotations

import json

MAX_BODY = 16384


class BadRequest(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def read_body(handler, limit: int = MAX_BODY) -> bytes:
    """Exactly the declared body: missing length 411, not plain digits or chunked 400, over the limit 413."""
    if handler.headers.get("Transfer-Encoding"):
        raise BadRequest(400, "chunked_not_accepted")
    values = handler.headers.get_all("Content-Length") or []
    if not values:
        raise BadRequest(411, "length_required")
    if len(values) != 1 or not values[0].isascii() or not values[0].isdigit():
        raise BadRequest(400, "bad_length")
    n = int(values[0])
    if n > limit:
        raise BadRequest(413, "too_large")
    data = handler.rfile.read(n)
    if len(data) != n:
        raise BadRequest(400, "short_body")
    return data


def read_json(handler, limit: int = MAX_BODY) -> dict:
    try:
        obj = json.loads(read_body(handler, limit))
    except ValueError:
        raise BadRequest(400, "bad_json")
    if not isinstance(obj, dict):
        raise BadRequest(400, "bad_json")
    return obj


def send_json(handler, status: int, obj, extra_headers=None) -> int:
    data = json.dumps(obj).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    for k, v in (extra_headers or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(data)
    return len(data)
