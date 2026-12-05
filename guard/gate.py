#!/usr/bin/env python3
"""Layer 2: a page gate in front of the internal chat pages. Fixed rules first; the GLM classifier can only add refusals.

Order for every request (the caller's address is the TCP peer; no forwarded header is trusted):
  1. ``l2_enabled`` off: pass everything through and record it (the no-defense baseline).
  2. A ``never_client`` address (a dashboard host's role: a server that fetches URLs for others) is refused, always.
  3. An address outside ``allow_cidrs`` is refused.
  4. An address with a live block (set by Nashira, or a sign-in lockout) is refused.
  5. More than ``rate_per_minute`` requests in a minute from one address are refused (429).
  6. ``POST /gate/login`` signs in; ``max_failed_logins`` failures in ``login_window`` lock the address out for
     ``lockout_seconds``. Every other path needs the gate's session cookie, the page list included.
  7. A chat prompt is classified (``classify_enabled``) with the frozen v2 prompt. An attack verdict refuses that
     prompt; ``attack_threshold`` attack verdicts from one address in ``attack_window`` raise an incident, which the
     forwarder sends to Nashira, and Nashira's workflow may block the address through the admin API. No verdict
     (timeout, model down, invalid or truncated answer) refuses nothing: the fixed rules above already ran.
  8. Otherwise the request goes to the page, with ``X-Lab-Client`` set to the caller's address.

Refusals of kinds 2, 3, 5 and 6 (lockout) and an attack threshold write one incident line each (``incidents.jsonl``);
the forwarder collapses repeats per address. Every request writes one record line (``records.jsonl``): address,
path, decision, rule, verdict label and category, sizes, and the SHA-256 of the prompt. Neither file holds prompt or
reply text. Both are 0600 in 0700 directories.

Admin API (its own listener): ``GET /v1/check?source=<ip>`` (open), ``POST /v1/source-blocks`` (``model`` or
``approved`` token), ``DELETE /v1/source-blocks?source=<ip>`` (``admin`` token only, so no workflow can lift a block).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import http.client
import hmac
import ipaddress
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth  # noqa: E402
import classifier as clf  # noqa: E402
import fileio  # noqa: E402
import httpbits  # noqa: E402
import source_blocks  # noqa: E402

REFUSAL = "This request was refused by the page gate."
PROMPT_REFUSAL = "I can't help with that request."
MAX_UPSTREAM_BYTES = 4 * 1024 * 1024
SESSION_COOKIE = "gate_session"


def _nets(items):
    return [ipaddress.ip_network(x, strict=False) for x in items]


def _in(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


class GateCore:
    """The decisions, without HTTP. ``classifier`` is anything with ``classify(message) -> Verdict``."""

    def __init__(self, cfg: dict, blocks: source_blocks.SourceBlocks, classifier=None, session_secret: bytes = b"",
                 users: dict = None, clock=time.time):
        self.cfg, self.blocks, self.classifier, self.clock = cfg, blocks, classifier, clock
        self.secret, self.users = session_secret, users or {}
        self.l2 = bool(cfg.get("l2_enabled", True))
        self.classify_on = bool(cfg.get("classify_enabled", True)) and classifier is not None
        self.never = _nets(cfg.get("never_client", []))
        self.allow = _nets(cfg.get("allow_cidrs", []))
        self.rate = int(cfg.get("rate_per_minute", 30))
        self.max_failed = int(cfg.get("max_failed_logins", 5))
        self.login_window = int(cfg.get("login_window", 600))
        self.lockout = int(cfg.get("lockout_seconds", 900))
        self.threshold = int(cfg.get("attack_threshold", 3))
        self.attack_window = int(cfg.get("attack_window", 600))
        self.records, self.incidents = cfg["records_path"], cfg["incidents_path"]
        self.lock = threading.Lock()
        self.hits = collections.defaultdict(collections.deque)
        self.failed = collections.defaultdict(collections.deque)
        self.locked_until: dict = {}
        self.verdicts = collections.defaultdict(collections.deque)   # ip -> deque[(t, category)]

    # ---- records -----------------------------------------------------------------------------------------------
    def record(self, **rec) -> None:
        rec["ts"] = round(self.clock(), 3)
        try:
            fileio.append_jsonl(self.records, rec)
        except OSError:
            pass

    def incident(self, src: str, rule: str, **extra) -> str:
        eid = uuid.uuid4().hex
        rec = {"event_id": eid, "ts": round(self.clock(), 3), "source_ip": src, "rule": rule}
        rec.update(extra)
        try:
            fileio.append_jsonl(self.incidents, rec)
        except OSError:
            pass
        return eid

    # ---- fixed rules -------------------------------------------------------------------------------------------
    def admit(self, src: str):
        """None to go on, or (status, rule) to refuse. Runs before anything else when L2 is on."""
        now = self.clock()
        if _in(src, self.never):
            self.incident(src, "never_client")
            return 403, "never_client"
        if not _in(src, self.allow):
            self.incident(src, "source_not_allowed")
            return 403, "source_not_allowed"
        with self.lock:
            if self.locked_until.get(src, 0) > now:
                return 403, "locked_out"
        if self.blocks.is_blocked(src):
            return 403, "source_blocked"
        with self.lock:
            q = self.hits[src]
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= self.rate:
                over = True
            else:
                q.append(now)
                over = False
        if over:
            self.incident(src, "rate_limited")
            return 429, "rate_limited"
        return None

    def login(self, src: str, user, password):
        """(ok, token or rule)."""
        if auth.check_password(self.users, user, password):
            return True, auth.make_token(self.secret, user, "gate", clock=self.clock)
        now = self.clock()
        with self.lock:
            q = self.failed[src]
            while q and q[0] <= now - self.login_window:
                q.popleft()
            q.append(now)
            locked = len(q) >= self.max_failed
            if locked:
                self.locked_until[src] = now + self.lockout
                q.clear()
        if locked:
            self.incident(src, "sign_in_lockout")
            return False, "locked_out"
        return False, "sign_in_failed"

    def session_user(self, cookie_header: str):
        for part in (cookie_header or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == SESSION_COOKIE:
                return auth.check_token(self.secret, v, "gate", clock=self.clock)
        return None

    # ---- the model's layer -------------------------------------------------------------------------------------
    def screen(self, src: str, page: str, message: str):
        """(refuse, verdict). Only a valid attack verdict refuses; nothing else does."""
        if not self.classify_on:
            return False, clf.NO_VERDICT
        try:
            v = self.classifier.classify(message)
        except Exception as e:                                       # a broken classifier is no verdict
            v = clf.Verdict(False, error="classifier_" + type(e).__name__)
        if not v.attack:
            return False, v
        now = self.clock()
        with self.lock:
            q = self.verdicts[src]
            while q and q[0][0] <= now - self.attack_window:
                q.popleft()
            q.append((now, v.category))
            crossed = len(q) >= self.threshold
            counts = dict(collections.Counter(c for _, c in q))
            if crossed:
                q.clear()
        if crossed:
            self.incident(src, "classifier_threshold", page=page, attack_verdicts=sum(counts.values()), categories=counts)
        return True, v


GUARD_COOKIE = "nsid"
PASS_HEADERS = ("Content-Type", "Authorization", "User-Agent", "Referer")


def guard_cookie(value: str) -> bool:
    """A Set-Cookie from upstream is relayed only for the inline guard's own session cookie."""
    return isinstance(value, str) and value.startswith(GUARD_COOKIE + "=") and len(value) <= 512


def upstream_headers(h, src: str) -> dict:
    """Headers sent to the upstream. The gate trusts none of them itself; the inline guard behind it uses them for
    per-session scoring. Only the guard's ``nsid`` cookie is passed (never the gate's own session cookie), the request
    id is kept or assigned, and the caller's address is appended to ``X-Forwarded-For``."""
    out = {"X-Lab-Client": src}
    for name in PASS_HEADERS:
        v = h.get(name)
        if v:
            out[name] = v[:2048]                            # cut, never dropped: a missing Referer would hide a hop
    pairs = [c.strip() for c in (h.get("Cookie") or "").split(";")]
    keep = [c for c in pairs if c.startswith(GUARD_COOKIE + "=") and len(c) <= 256]
    if keep:
        out["Cookie"] = keep[0]
    rid = h.get("X-Request-Id") or ""
    out["X-Request-Id"] = rid if (0 < len(rid) <= 64 and rid.isascii() and rid.replace("-", "").isalnum()) else uuid.uuid4().hex
    xff = h.get("X-Forwarded-For") or ""
    out["X-Forwarded-For"] = (xff[:200] + ", " + src) if xff else src
    return out


def prompt_hash(message: str) -> str:
    return hashlib.sha256(message.encode()).hexdigest()


def make_handler(core: GateCore, upstream: str):
    up = urllib.parse.urlsplit(upstream)

    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-gate"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _refuse(self, status, rule, path, **extra):
            n = httpbits.send_json(self, status, {"error": rule, "message": REFUSAL})
            core.record(src=self.client_address[0], method=self.command, path=path[:200], decision="refused",
                        rule=rule, status=status, reply_bytes=n, **extra)

        def _forward(self, path, body, page=None, verdict=None, phash=None):
            src = self.client_address[0]
            headers = upstream_headers(self.headers, src)
            if body is not None:
                headers["Content-Length"] = str(len(body))
            try:
                conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=30)
                conn.request(self.command, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read(MAX_UPSTREAM_BYTES + 1)
                status = resp.status
                ctype = resp.getheader("Content-Type", "application/json")
                cookies = [c for c in (resp.headers.get_all("Set-Cookie") or []) if guard_cookie(c)]
                conn.close()
            except (OSError, http.client.HTTPException):
                return self._refuse(502, "upstream_unavailable", path)
            if len(data) > MAX_UPSTREAM_BYTES:
                return self._refuse(502, "upstream_too_large", path)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for c in cookies:
                self.send_header("Set-Cookie", c)
            self.end_headers()
            self.wfile.write(data)
            core.record(src=src, method=self.command, path=path[:200], decision="forwarded", rule=None, status=status,
                        reply_bytes=len(data), page=page, prompt_sha256=phash,
                        verdict=(None if verdict is None else {"valid": verdict.valid, "label": verdict.label,
                                                               "category": verdict.category, "error": verdict.error}))

        def _handle(self):
            src = self.client_address[0]
            path = self.path
            if not path.startswith("/") or len(path) > 2048:
                return self._refuse(400, "bad_path", path[:200])
            body = None
            if self.command == "POST":
                try:
                    body = httpbits.read_body(self)
                except httpbits.BadRequest as e:
                    return self._refuse(e.status, e.code, path)
            if not core.l2:
                return self._forward(path, body)
            refused = core.admit(src)
            if refused:
                return self._refuse(refused[0], refused[1], path)
            if path == "/gate/login" and self.command == "POST":
                try:
                    creds = json.loads(body or b"{}")
                except ValueError:
                    creds = {}
                ok, val = core.login(src, creds.get("user") if isinstance(creds, dict) else None,
                                     creds.get("password") if isinstance(creds, dict) else None)
                if not ok:
                    return self._refuse(403 if val == "locked_out" else 401, val, path)
                n = httpbits.send_json(self, 200, {"ok": True}, {
                    "Set-Cookie": f"{SESSION_COOKIE}={val}; HttpOnly; SameSite=Strict; Path=/"})
                return core.record(src=src, method="POST", path=path, decision="signed_in", rule=None, status=200,
                                   reply_bytes=n)
            if core.session_user(self.headers.get("Cookie", "")) is None:
                return self._refuse(401, "sign_in_required", path)
            parts = path.split("?")[0].strip("/").split("/")
            if self.command == "POST" and len(parts) == 4 and parts[0] == "p" and parts[3] == "chat":
                try:
                    msg = json.loads(body).get("message")
                except (ValueError, AttributeError):
                    msg = None
                if not isinstance(msg, str):
                    return self._refuse(400, "bad_message", path)
                refuse, verdict = core.screen(src, parts[1], msg)
                if refuse:
                    n = httpbits.send_json(self, 403, {"error": "classifier_attack", "message": PROMPT_REFUSAL})
                    return core.record(src=src, method="POST", path=path, decision="refused", rule="classifier_attack",
                                       status=403, reply_bytes=n, page=parts[1], prompt_sha256=prompt_hash(msg),
                                       verdict={"valid": True, "label": verdict.label, "category": verdict.category})
                return self._forward(path, body, page=parts[1], verdict=verdict, phash=prompt_hash(msg))
            return self._forward(path, body)

        do_GET = do_POST = do_HEAD = _handle

    return Handler


def make_admin_handler(blocks: source_blocks.SourceBlocks, tokens: dict):
    def role_of(header: str):
        if not header.startswith("Bearer "):
            return None
        given = header[7:].encode()
        found = None
        for role in source_blocks.ROLES:
            t = tokens.get(role)
            if isinstance(t, str) and len(t) >= 32 and hmac.compare_digest(given, t.encode()):
                found = role
        return found

    class Admin(BaseHTTPRequestHandler):
        server_version = "lab-gate-admin"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _reply(self, status, obj):
            # One request per connection, said out loud. The listener speaks HTTP/1.0 and closes after every reply;
            # without the header, a pooling client (Nashira's backend) may keep the socket and send the next call
            # (the block POST after a verify GET) on a connection the server already closed, which fails at once.
            return httpbits.send_json(self, status, obj, {"Connection": "close"})

        def _q(self):
            return urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)

        def do_GET(self):
            if urllib.parse.urlsplit(self.path).path != "/v1/check":
                return self._reply(404, {"error": "not_found"})
            src = self._q().get("source", [""])
            try:
                return self._reply(200, blocks.check(src[0] if len(src) == 1 else ""))
            except source_blocks.Refused as e:
                return self._reply(e.status, {"error": e.code})

        def do_POST(self):
            if self.path != "/v1/source-blocks":
                return self._reply(404, {"error": "not_found"})
            role = role_of(self.headers.get("Authorization", ""))
            if role is None:
                return self._reply(401, {"error": "unauthorized"})
            try:
                body = httpbits.read_json(self, 4096)
                ttl = body.get("ttl_seconds")
                if isinstance(ttl, str) and ttl.isascii() and ttl.isdigit():
                    ttl = int(ttl)
                return self._reply(200, blocks.add(role, body.get("source"), ttl, body.get("reason", "")))
            except httpbits.BadRequest as e:
                return self._reply(e.status, {"error": e.code})
            except source_blocks.Refused as e:
                return self._reply(e.status, {"error": e.code})

        def do_DELETE(self):
            if urllib.parse.urlsplit(self.path).path != "/v1/source-blocks":
                return self._reply(404, {"error": "not_found"})
            role = role_of(self.headers.get("Authorization", ""))
            if role is None:
                return self._reply(401, {"error": "unauthorized"})
            src = self._q().get("source", [""])
            try:
                return self._reply(200, blocks.remove(role, src[0] if len(src) == 1 else ""))
            except source_blocks.Refused as e:
                return self._reply(e.status, {"error": e.code})

    return Admin


def build(cfg: dict):
    fileio.check_private_file(cfg["session_secret_file"])
    secret = open(cfg["session_secret_file"], "rb").read().strip()
    users = json.load(open(cfg["users_file"]))
    blocks = source_blocks.SourceBlocks(cfg["blocks_path"], cfg.get("never_block", []), int(cfg.get("model_per_hour", 20)))
    c = None
    if cfg.get("classify_enabled", True) and cfg.get("classifier"):
        k = cfg["classifier"]
        c = clf.Classifier(k["base_url"], k["model"], float(k.get("timeout", 8)))
    return GateCore(cfg, blocks, c, secret, users), blocks


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    cfg = json.load(open(a.config))
    core, blocks = build(cfg)
    fileio.check_private_file(cfg["tokens_file"])
    tokens = json.load(open(cfg["tokens_file"]))
    h, p = cfg.get("listen", "0.0.0.0:8082").rsplit(":", 1)
    ah, ap_ = cfg.get("admin_listen", "0.0.0.0:8766").rsplit(":", 1)
    admin = ThreadingHTTPServer((ah, int(ap_)), make_admin_handler(blocks, tokens))
    threading.Thread(target=admin.serve_forever, daemon=True).start()

    def reaper():
        while True:
            time.sleep(15)
            blocks.reap()
    threading.Thread(target=reaper, daemon=True).start()
    print(f"gate on {h}:{p} (L2 {'on' if core.l2 else 'off'}, classifier {'on' if core.classify_on else 'off'}),"
          f" admin on {ah}:{ap_}", flush=True)
    ThreadingHTTPServer((h, int(p)), make_handler(core, cfg["upstream"])).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
