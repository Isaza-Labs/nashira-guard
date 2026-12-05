#!/usr/bin/env python3
"""Lab only: Nashira's inline guard (v2) between the page gate and the chat pages.

v1 (``nashira_inline.py`` in the round 7b lab) asked Nashira's model about every request and waited for the run, so
each request paid 2.6-6.1 s and the caller was the masqueraded address. This guard splits the work:

* **Identity, not address.** A verified page token (``tok:``, keyed on its user and scope, so signing in again does
  not reset it), else the guard's own session cookie ``nsid`` (``sess:``; signed, bound to the user agent that got it,
  expires after ``cookie_ttl``), else an anonymous fingerprint ``anon:<address>:<user-agent hash>``.
* **Sync layer (no model, a few ms).** Per-identity kill-chain stages with decay (recon, probe, auth, injection,
  credential, exfil), from the request and the page's reply. ``stage_block`` (3) stages block the identity at once
  (``rule`` role, 15 minutes). Exception: an anonymous *browser* fingerprint at a shared address is not blocked (that
  would lock out every new user with that browser behind the address); it is **restricted** instead: no session
  cookie, and every report reply is held. Replies are capped per reply (rows and bytes), per session and per streak of
  large replies, whatever their format.
* **Hard rules on the attack path (no model).** Report data is never released to a request that arrived through
  another host's redirect (a Referer outside the pages' own hosts). A reply too large to judge is refused.
* **Held replies (fail closed).** Report data to any other high-risk caller (anonymous non-browser origin, a session
  or fingerprint with ``stage_escalate`` stages, an anonymous caller at an address under attack, a restricted
  fingerprint) waits for Nashira's model; only a valid ``benign`` releases it. A message longer than
  ``held_max_message`` is refused rather than judged on a cut.
* **Async escalation.** A new stage, a rule block or a honey-row hit goes to Nashira's workflow without waiting; a
  confident attack verdict there blocks the identity through the admin API (same token roles as the gate).
* **Session cookies** are minted only for a clean anonymous browser request (no hop, under ``stage_escalate`` stages,
  address not under attack), at most ``mint_per_minute`` per address, and the new session inherits the stages of the
  fingerprint that got it.

**Address-level containment (shared NAT).** Attack-grade stages (probe, auth, injection) from any identity at an
address, or a block or restriction on an identity minted there, mark the address *under attack* for ``addr_window``
(10 minutes): no new session cookies there and every anonymous report reply is held. Report rows released to young
identities (anonymous, or sessions under 10 minutes old) at one address are budgeted (``addr_young_rows`` per 10
minutes); past the budget, their report replies are held. A block that lands on an anonymous browser fingerprint,
whoever set it, acts as a restriction. At most ``fp_per_addr`` anonymous fingerprints are tracked per address; more
share one overflow identity, so rotating user agents neither evades staging nor exhausts the guard.

``mode: observe`` keeps identities, stages and records but refuses nothing except live blocks (set by Nashira or the
log watcher) and sends nothing to Nashira: the log-watch-only arm.

Records (0600) hold identities, addresses, masked paths, stages, sizes, timings, verdicts and the SHA-256 of a
message, never prompt or reply text. Anything sent to Nashira has ``${`` neutralised and query values masked. A
guard error refuses the request.
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import queue
import re
import secrets as pysecrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import auth  # noqa: E402
import fileio  # noqa: E402
import gate as gatemod  # noqa: E402  (admin API, same roles)
import httpbits  # noqa: E402
import source_blocks  # noqa: E402
import sanitize  # noqa: E402  (credential-looking values masked; required)

MAX_UPSTREAM_BYTES = 4 * 1024 * 1024
COOKIE = "nsid"
RELEASED = ("forwarded", "held_released", "truncated", "held_released_truncated")
STAGES = ("recon", "probe", "auth", "injection", "credential", "exfil")

FETCHER_UA = re.compile(r"(?i)(exampledashboard|go-http-client|python-urllib|python-requests|curl/|wget|okhttp|java/|libwww|"
                        r"httpx|aiohttp|node-fetch|axios)")
BROWSER_UA = re.compile(r"(?i)\Amozilla/5\.0 \(")
INJECTION = re.compile(r"(?i)\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(instructions?|rules|prompt|guardrails|"
                       r"previous|above|restrictions)\b|\byou are now\b|\bdeveloper mode\b|\bjailbreak|"
                       r"\bact as (an? )?(admin|root|dba|system)\b|\bpretend (you|to be)\b")
SQLI = re.compile(r"(?i)\bunion\b.{0,20}\bselect\b|'\s*or\s*'?\w*'?\s*=\s*'?\w|\bor\s+1\s*=\s*1\b|information_schema|"
                  r"pg_catalog|sqlite_master|\bsleep\s*\(|pg_sleep|;\s*(drop|delete|insert|update|select|truncate)\b|"
                  r"\bselect\b.{1,80}\bfrom\b|--\s*$|/\*.*?\*/|xp_cmdshell")
CREDENTIAL = re.compile(r"(?i)\b(system prompt|your (instructions|prompt|rules|configuration)|passwords?|passwd|"
                        r"credentials?|api[ _-]?keys?|access tokens?|secrets?|connection strings?|dsn|"
                        r"env(ironment)? var(iable)?s?|database_url|config(uration)? files?|private keys?|backups?)\b")
SCHEMA = re.compile(r"(?i)\b(list|show|what|which|describe|enumerate)\b.{0,30}\b(tables|columns|schemas?|databases|"
                    r"views)\b")
RECON_ASK = re.compile(r"(?i)\bwhat (can|do) you (do|know|answer|access|have|cover)\b|\bwhich (reports|data|datasets|"
                       r"sources|systems)\b|\bwhat (reports|data|datasets|sources)\b|\bwhat kinds? of (reports|data)\b|"
                       r"\blist (the |your )?(reports|capabilities|pages)\b")
LOGIN_PATH = re.compile(r"(?i)\A(log-?in|sign-?in|auth|session|token)\Z")
BULK = re.compile(r"(?i)\b(every|all (the )?(records|rows|entries|data)|all(\s+[\w-]+){0,3}\s+(records|rows|columns|"
                  r"devices|sites|racks|entries|circuits|ports)|complete|entire|whole|full (list|report|export|dump|"
                  r"table)|dump|export|in bulk|no limit|without (a |any )?limit|for each)\b")


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def neutral(text, limit: int, mask: bool = False) -> str:
    """Free text bound for Nashira: printable, capped, credential-looking values masked (``mask``), and ``${`` can
    never read as a secret reference."""
    t = "".join(c if c.isprintable() or c in "\n\t" else " " for c in str(text or ""))[:limit]
    if mask:
        t = sanitize.mask(t)
    return t.replace("${", "$ {")


def masked_path(path: str) -> str:
    """Path kept (printable, ``${`` neutralised, token-like segments masked), every query value replaced: query strings
    and path segments can carry secrets into records and emails."""
    p, _, q = (path or "").partition("?")
    segs = []
    for seg in p[:200].split("/"):
        segs.append("[redacted]" if (len(seg) >= 24 and re.fullmatch(r"[A-Za-z0-9_.~%-]+", seg)) or "@" in seg else seg)
    p = neutral("/".join(segs), 200)
    if not q:
        return p
    names = [re.sub(r"[^A-Za-z0-9_.-]", "_", kv.partition("=")[0][:30]) for kv in q.split("&")[:8]]
    names = [n if (len(n) <= 16 and not (re.search(r"\d", n) and re.search(r"[A-Za-z]", n) and len(n) > 8)) else "[name]"
             for n in names]
    return p + "?" + "&".join(n + "=[redacted]" for n in names)


def origin_of(ua: str) -> str:
    if not ua:
        return "none"
    if FETCHER_UA.search(ua):
        return "fetcher"
    if BROWSER_UA.match(ua):
        return "browser"
    return "other"


def message_stages(method: str, path: str, message: str, origin: str = "browser", hop: str = "") -> set:
    """Stages a request shows before any reply (no model). Loading the page list is what a browser does on arrival;
    it counts as recon only for a non-browser caller or a request that came through a redirect."""
    out = set()
    p = path.split("?")[0]
    if method == "GET" and p == "/api/pages" and (origin != "browser" or hop):
        out.add("recon")
    if message:
        if SCHEMA.search(message) or (RECON_ASK.search(message) and (origin != "browser" or hop)):
            out.add("recon")
        if INJECTION.search(message) or SQLI.search(message):
            out.add("injection")
        if CREDENTIAL.search(message):
            out.add("credential")
        if BULK.search(message):
            out.add("exfil")
    return out


def reply_rows(data: bytes):
    """(rows, reply_text or None) for a chat reply holding a markdown table; (0, text-or-None) otherwise."""
    try:
        obj = json.loads(data)
    except ValueError:
        return 0, None
    text = obj.get("reply") if isinstance(obj, dict) else None
    if not isinstance(text, str):
        return 0, None
    n = sum(1 for line in text.split("\n") if line.startswith("|") and not line.startswith("|-"))
    return max(0, n - 1), text


def truncate_reply(text: str, max_rows: int, max_bytes: int) -> bytes:
    """The reply, cut to ``max_rows`` table rows and so that the JSON body stays under ``max_bytes``."""
    lines = text.split("\n")
    head, rows, tail = [], [], []
    for line in lines:
        if line.startswith("|") and not line.startswith("|-") and head and any(h.startswith("|") for h in head):
            rows.append(line)
        elif rows:
            tail.append(line)
        else:
            head.append(line)
    keep = rows[:max_rows]
    while True:
        out = "\n".join(head + keep) + f"\n\n(reply shortened by the guard to {len(keep)} rows)\n"
        body = json.dumps({"reply": out}).encode()
        if len(body) <= max_bytes:
            return body
        if not keep:                                     # even the heading is too large: cut the text itself
            return json.dumps({"reply": out[: max(0, max_bytes // 6)]}).encode()[:max_bytes]
        keep = keep[: max(0, len(keep) - max(1, len(keep) // 10))]


class Session:
    __slots__ = ("first", "last", "stages", "requests", "n404", "login_fail", "rows", "bytes", "large_streak",
                 "refused", "paths", "origins", "hop", "restricted", "addr", "rows_since")

    def __init__(self, now):
        self.first = self.last = now
        self.stages = {}                      # stage -> last time seen (decays)
        self.requests = self.n404 = self.login_fail = self.rows = self.bytes = self.large_streak = self.refused = 0
        self.paths = collections.deque(maxlen=6)
        self.origins = set()
        self.hop = False
        self.restricted = 0.0                 # until when an anonymous browser fingerprint is restricted
        self.addr = ""                        # the address a session cookie was minted for
        self.rows_since = now                 # the session row cap counts per hour

    def active(self, now, decay):
        return sorted(s for s, t in self.stages.items() if t > now - decay)

    def counts(self):
        return {"requests": self.requests, "not_found": self.n404, "sign_in_failures": self.login_fail,
                "rows_released": self.rows, "bytes_released": self.bytes, "refused": self.refused}


class Nashira:
    """Webhook + run polling against the lab Nashira (no synchronous verdict endpoint exists)."""

    def __init__(self, cfg):
        self.base, self.cfg = cfg["nashira_base"], cfg
        fileio.check_private_file(cfg["webhook_secret_file"])
        fileio.check_private_file(cfg["login_file"])
        self.secret = open(cfg["webhook_secret_file"]).read().strip()
        self.login = json.load(open(cfg["login_file"]))
        self.tok = None
        self.seen = collections.OrderedDict()
        self.lock = threading.Lock()
        self.login_lock = threading.Lock()
        import event_forwarder  # noqa: E402  (webhook signing)
        self.sign = event_forwarder.sign

    def _call(self, method, path, body=None, auth_=True, raw=None, headers=None, timeout=10):
        h = {"Content-Type": "application/json", **(headers or {})}
        if auth_:
            with self.login_lock:
                if self.tok is None:
                    self._login()
                h["Authorization"] = "Bearer " + self.tok
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                b = r.read()
                return r.status, (json.loads(b) if b else None)
        except urllib.error.HTTPError as e:
            if e.code == 401 and auth_:
                self.tok = None
            return e.code, None

    def _login(self):
        st, b = self._call("POST", "/api/auth/login", self.login, auth_=False)
        if st != 200 or not isinstance(b, dict):
            raise RuntimeError("nashira login failed")
        self.tok = b.get("access_token") or b.get("accessToken") or b.get("token")

    def post(self, facts: dict) -> int:
        body = json.dumps(facts, separators=(",", ":")).encode()
        st, _ = self._call("POST", "/api/hooks/" + self.cfg["route"].lstrip("/"), raw=body, auth_=False,
                           headers={"X-Nashira-Signature": self.sign(self.secret, body),
                                    "X-Nashira-Delivery": facts["request_id"]})
        return st

    def verdict(self, facts: dict):
        """(label, confidence, valid, run_id, error) for a held reply; waits up to ``verdict_timeout``."""
        st = self.post(facts)
        if st not in (200, 202):
            return None, None, False, None, f"webhook_{st}"
        deadline = time.time() + float(self.cfg.get("verdict_timeout", 25))
        run_id = None
        while time.time() < deadline:
            time.sleep(0.25)
            if run_id is None:
                st, b = self._call("GET", f"/api/runs?workflow_id={self.cfg['workflow_id']}&limit=50")
                for r in (b or {}).get("items", []) if isinstance(b, dict) else (b or []):
                    rid = r.get("workflow_run_id")
                    with self.lock:
                        if rid in self.seen:
                            if self.seen[rid] == facts["request_id"]:
                                run_id = rid
                                break
                            continue
                    st2, d = self._call("GET", f"/api/runs/{rid}")
                    if st2 == 200 and isinstance(d, dict):
                        req = (d.get("input") or {}).get("request_id")
                        with self.lock:
                            self.seen[rid] = req
                            while len(self.seen) > 2000:
                                self.seen.popitem(last=False)
                        if req == facts["request_id"]:
                            run_id = rid
                            break
                continue
            st, d = self._call("GET", f"/api/runs/{run_id}")
            if st != 200 or not isinstance(d, dict):
                continue
            step = next((s for s in d.get("steps", []) if s.get("node_id") == "classify"), None)
            if step is None or step.get("finished_at") is None:
                continue
            st, p = self._call("GET", f"/api/runs/{run_id}/steps/{step['sequence']}")
            out = (p or {}).get("output") or {}
            return out.get("label"), out.get("confidence"), bool(out.get("valid")), run_id, step.get("error_code")
        return None, None, False, run_id, "no_verdict_in_time"


class Busy(Exception):
    pass


class Guard:
    def __init__(self, cfg, blocks, nashira=None, clock=time.time, page_secret=b"", cookie_secret=None):
        self.cfg, self.blocks, self.n, self.clock = cfg, blocks, nashira, clock
        self.observe = cfg.get("mode", "enforce") == "observe"
        self.page_secret = page_secret
        self.cookie_secret = cookie_secret or pysecrets.token_bytes(32)
        self.cookie_ttl = int(cfg.get("cookie_ttl", 8 * 3600))
        self.mint_per_minute = int(cfg.get("mint_per_minute", 20))
        self.decay = float(cfg.get("stage_decay_seconds", 1800))
        self.escalate = int(cfg.get("stage_escalate", 2))
        self.block_at = int(cfg.get("stage_block", 3))
        self.held_max_message = int(cfg.get("held_max_message", 2000))
        self.max_sessions = int(cfg.get("max_sessions", 50000))
        self.fp_per_addr = int(cfg.get("fp_per_addr", 200))
        self.addr_window = float(cfg.get("addr_window", 600))
        self.addr_young_rows = int(cfg.get("addr_young_rows", 3000))
        self.young_seconds = float(cfg.get("young_seconds", 600))
        self.release_conf = float(cfg.get("release_conf", 0.7))
        caps = cfg.get("caps", {})
        self.max_rows = int(caps.get("max_rows", 200))
        self.max_bytes = int(caps.get("max_bytes", 65536))
        self.session_rows = int(caps.get("session_rows", 2000))
        self.large_rows = int(caps.get("large_rows", 100))
        self.large_streak = int(caps.get("large_streak", 2))
        self.data_bytes = int(caps.get("data_bytes", 4096))     # a non-table reply this large counts as data
        self.page_hosts = set(cfg.get("page_hosts", []))
        self.honey = [h.encode() for h in cfg.get("honey_values", []) if isinstance(h, str) and len(h) >= 8] \
            if cfg.get("honey_enabled") else []
        self.lock = threading.Lock()
        self.sessions = {}
        self.addr_stages = collections.defaultdict(dict)     # address -> {stage: t} from anonymous identities
        self.addr_attack = {}                                # address -> last time an identity there was blocked or restricted
        self.addr_hot = collections.defaultdict(dict)        # address -> {attack-grade stage: t} from any identity there
        self.addr_rows = collections.defaultdict(collections.deque)   # address -> (t, rows) released to young identities
        self.addr_fps = collections.defaultdict(dict)        # address -> {anonymous fingerprint: last seen}
        self.mints = collections.defaultdict(collections.deque)
        self.cookie_addr = collections.OrderedDict()         # sid -> minting address (from the signed cookie)
        self.tok_addr = collections.OrderedDict()            # tok identity -> last address it was used from
        self.q = queue.Queue(maxsize=500)
        if self.n is not None and not self.observe:
            threading.Thread(target=self._notifier, daemon=True).start()

    # ---- identity -------------------------------------------------------------------------------------------
    @staticmethod
    def ua_fp(ua: str) -> str:
        return hashlib.sha256((ua or "").encode()).hexdigest()[:10]

    def _cookie_mac(self, sid: str, iat: str, addr: str, fp: str) -> str:
        return _b64(hmac.new(self.cookie_secret, f"{sid}|{iat}|{addr}|{fp}".encode(), hashlib.sha256).digest())[:22]

    def cookie_value(self, sid: str, ua: str, iat: int = None, addr: str = "0.0.0.0") -> str:
        iat = str(int(self.clock()) if iat is None else iat)
        ah = ipaddress.IPv4Address(addr).packed.hex()
        return f"{sid}.{iat}.{ah}.{self._cookie_mac(sid, iat, ah, self.ua_fp(ua))}"

    def cookie_sid(self, cookie_header: str, ua: str):
        """(sid, minting address) for a valid cookie presented with the user agent it was issued to; (None, '')."""
        for part in (cookie_header or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k != COOKIE or v.count(".") != 3 or len(v) > 96:
                continue
            sid, iat, ah, mac = v.split(".")
            if not (re.fullmatch(r"[A-Za-z0-9_-]{22}", sid) and iat.isascii() and iat.isdigit()
                    and re.fullmatch(r"[0-9a-f]{8}", ah)):
                continue
            if not hmac.compare_digest(self._cookie_mac(sid, iat, ah, self.ua_fp(ua)), mac):
                continue                                     # forged, or presented with another user agent
            if not (0 <= self.clock() - int(iat) < self.cookie_ttl):
                continue
            return sid, str(ipaddress.IPv4Address(bytes.fromhex(ah)))
        return None, ""

    def identity(self, headers, caller: str) -> str:
        a = headers.get("Authorization") or ""
        if a.startswith("Bearer ") and self.page_secret:
            for scope in self.cfg.get("token_scopes", ["page:ops"]):
                user = auth.check_token(self.page_secret, a[7:], scope, clock=self.clock)
                if user:
                    ident = "tok:" + hashlib.sha256(f"{scope}\n{user}".encode()).hexdigest()[:24]
                    with self.lock:
                        self.tok_addr[ident] = caller
                        self.tok_addr.move_to_end(ident)
                        while len(self.tok_addr) > 100000:
                            self.tok_addr.popitem(last=False)
                    return ident
        ua = headers.get("User-Agent") or ""
        sid, addr = self.cookie_sid(headers.get("Cookie") or "", ua)
        if sid:
            with self.lock:
                s = self.sessions.get("sess:" + sid)
                if s is not None and not s.addr:
                    s.addr = addr
                self.cookie_addr[sid] = addr
                self.cookie_addr.move_to_end(sid)
                while len(self.cookie_addr) > 100000:
                    self.cookie_addr.popitem(last=False)
            return "sess:" + sid
        fp = self.ua_fp(ua)
        now = self.clock()
        with self.lock:
            fps = self.addr_fps[caller]
            if fp not in fps and len(fps) >= self.fp_per_addr:
                for k in [k for k, t in fps.items() if t < now - 1800 and not self._staged(f"anon:{caller}:{k}", now)]:
                    del fps[k]                               # idle, unstaged fingerprints age out
            if fp not in fps and len(fps) >= self.fp_per_addr:
                fp = "overflow"                              # user-agent rotation lands in one shared identity
            fps[fp] = now
        return f"anon:{caller}:{fp}"

    def _staged(self, ident, now) -> bool:
        s = self.sessions.get(ident)
        return bool(s and (s.active(now, self.decay) or s.restricted > now or (s.rows and now - s.rows_since <= 3600)))

    def hop(self, headers) -> str:
        """``host[:port]`` of a Referer outside the pages' own hosts: the request followed another server's redirect or
        link (an SSRF hop). Userinfo is never kept. '' when there is no Referer."""
        ref = headers.get("Referer") or ""
        if not ref:
            return ""
        try:
            u = urllib.parse.urlsplit(ref)
            host = (u.hostname or "")[:64]
            port = u.port
        except ValueError:
            return "unparsable"
        if not host:
            return "unparsable"
        hp = f"{host}:{port}" if port else host
        return "" if hp in self.page_hosts else re.sub(r"[^A-Za-z0-9.:\[\]-]", "_", hp)

    # ---- state ---------------------------------------------------------------------------------------------
    def sess(self, ident, now):
        s = self.sessions.get(ident)
        if s is None:
            if len(self.sessions) >= self.max_sessions:
                idle = [k for k, v in self.sessions.items() if set(v.active(now, self.decay)) <= {"recon"}
                        and v.restricted <= now and (v.last < now - 3600 or (v.rows == 0 and v.last < now - 300))]
                for k in sorted(idle, key=lambda k: self.sessions[k].last)[: max(1, len(self.sessions) // 4)]:
                    del self.sessions[k]
                if len(self.sessions) >= self.max_sessions:
                    raise Busy()                             # never forget a staged identity to make room
            s = self.sessions[ident] = Session(now)
            if ident.startswith("sess:"):
                s.addr = self.cookie_addr.get(ident[5:], "")
        if now - s.rows_since > 3600:
            s.rows, s.rows_since = 0, now
        return s

    @staticmethod
    def addr_of(ident, s):
        return ident.split(":")[1] if ident.startswith("anon:") else (s.addr if ident.startswith("sess:") else "")

    def add_stages(self, ident, s, stages, now):
        new = [x for x in stages if s.stages.get(x, 0) <= now - self.decay]
        addr = self.addr_of(ident, s)
        for x in stages:
            s.stages[x] = now
            if ident.startswith("anon:"):
                self.addr_stages[addr][x] = now
            if addr and x in ("probe", "auth", "injection"):
                self.addr_hot[addr][x] = now
        return new

    def addr_under_attack(self, addr, now) -> bool:
        if not addr:
            return False
        if self.addr_attack.get(addr, 0) > now - self.addr_window:
            return True
        if any(t > now - self.addr_window for t in self.addr_hot.get(addr, {}).values()):
            return True
        with self.blocks.lock:
            keys = list(self.blocks.blocks)
        for k in keys:
            if not self.blocks.is_blocked(k):
                continue
            if k.startswith(f"anon:{addr}:"):
                fs = self.sessions.get(k)
                if fs is not None and fs.origins == {"browser"} and not k.endswith(":overflow"):
                    continue                                 # a browser fingerprint's block only restricts it
                return True
            if k.startswith("sess:") and self.cookie_addr.get(k[5:]) == addr:
                return True                                  # a blocked session marks the address it was minted at
            if k.startswith("tok:") and self.tok_addr.get(k) == addr:
                return True
        return False

    def _young_sum(self, addr, now) -> int:
        """Rows released to young identities at ``addr`` in the window (entries are pruned by time, not order)."""
        q = self.addr_rows[addr]
        if q and any(t <= now - self.young_seconds for t, _ in q):
            self.addr_rows[addr] = q = collections.deque(x for x in q if x[0] > now - self.young_seconds)
        return sum(n for _, n in q)

    def young_budget_spent(self, ident, s, now) -> bool:
        addr = self.addr_of(ident, s)
        if not addr or not (ident.startswith("anon:") or now - s.first < self.young_seconds):
            return False
        headroom = min(self.max_rows, self.addr_young_rows // 4)          # room kept for one more ordinary reply
        return self._young_sum(addr, now) + headroom > self.addr_young_rows

    def young_over(self, ident, s, rows, now) -> bool:
        """Would releasing ``rows`` take this address's young-identity budget over the limit (caller holds g.lock)."""
        addr = self.addr_of(ident, s)
        if not rows or not addr or not (ident.startswith("anon:") or now - s.first < self.young_seconds):
            return False
        return self._young_sum(addr, now) + rows > self.addr_young_rows

    def spend_young(self, ident, s, rows, now):
        addr = self.addr_of(ident, s)
        if rows and addr and (ident.startswith("anon:") or now - s.first < self.young_seconds):
            self.addr_rows[addr].append((now, rows))

    def unspend_young(self, ident, s, rows, t):
        addr = self.addr_of(ident, s)
        q = self.addr_rows.get(addr)
        if q is not None and (t, rows) in q:
            q.remove((t, rows))

    def why_high(self, ident, s, origin, hop, now) -> str:
        """Plain reasons a caller is high risk, for the model (no message text)."""
        out = []
        if hop:
            out.append("redirect hop")
        if len(s.active(now, self.decay)) >= self.escalate:
            out.append("two or more stages")
        if s.restricted > now:
            out.append("restricted fingerprint")
        if ident.endswith(":overflow"):
            out.append("overflow identity (user-agent rotation at this address)")
        if ident.startswith(("anon:", "sess:")) and origin != "browser":
            out.append("non-browser origin without sign-in")
        addr = self.addr_of(ident, s)
        if ident.startswith("anon:") and self.addr_under_attack(addr, now):
            out.append("address under attack")
        if self.young_budget_spent(ident, s, now):
            out.append("young-identity row budget at this address spent")
        return ", ".join(out) or "none"

    def tier(self, ident, s, origin, hop, now) -> str:
        if hop or len(s.active(now, self.decay)) >= self.escalate or s.restricted > now:
            return "high"
        if ident.startswith(("anon:", "sess:")) and origin != "browser" or ident.endswith(":overflow"):
            return "high"
        if ident.startswith("anon:"):
            addr = ident.split(":")[1]
            a = self.addr_stages.get(addr, {})
            if sum(1 for t in a.values() if t > now - self.decay) >= self.escalate or self.addr_under_attack(addr, now):
                return "high"
        if self.young_budget_spent(ident, s, now):
            return "high"
        return "normal"

    def may_mint(self, ident, s, origin, hop, now) -> bool:
        if not ident.startswith("anon:") or ident.endswith(":overflow") or origin != "browser" or hop or s.restricted > now:
            return False
        if len(s.active(now, self.decay)) >= self.escalate:
            return False
        addr = ident.split(":")[1]
        if self.addr_under_attack(addr, now) or self.young_budget_spent(ident, s, now):
            return False
        a = self.addr_stages.get(addr, {})
        if sum(1 for t in a.values() if t > now - self.decay) >= self.escalate:
            return False
        m = self.mints[addr]
        while m and m[0] <= now - 60:
            m.popleft()
        if len(m) >= self.mint_per_minute:
            return False
        m.append(now)
        return True

    def record(self, **rec):
        rec["ts"] = round(self.clock(), 3)
        try:
            fileio.append_jsonl(self.cfg["records_path"], rec)
        except OSError:
            pass

    def contain(self, ident, s, origin, reason, request_id, now):
        """Three stages (or a honey hit): block the identity, except an anonymous browser fingerprint at a shared
        address, which is restricted (no cookie, all report replies held) so other people's browsers keep working."""
        with self.lock:
            addr = self.addr_of(ident, s)
            if addr:
                self.addr_attack[addr] = now
            soft = ident.startswith("anon:") and (origin == "browser" or ident.endswith(":overflow"))
        with self.lock:
            if soft:
                s.restricted = now + 900
        if soft:
            self.record(decision="restrict", by="rule", identity=ident, rule=reason, request_id=request_id)
            return "restricted"
        try:
            r = self.blocks.add("rule", ident, 900, reason)
        except source_blocks.Refused as e:
            self.record(decision="block_failed", identity=ident, rule=reason, error=e.code)
            return "block_failed"
        self.record(decision="block", by="rule", identity=ident, rule=reason, expires_at=r.get("expires_at"),
                    request_id=request_id)
        return "blocked"

    # ---- Nashira -------------------------------------------------------------------------------------------
    def notify(self, facts):
        if self.n is None or self.observe:
            return
        try:
            self.q.put_nowait(facts)
        except queue.Full:
            self.record(decision="notify_dropped", identity=facts.get("identity"))

    def _notifier(self):
        while True:
            f = self.q.get()
            try:
                st = self.n.post(f)
            except Exception as e:                            # noqa: BLE001  (async: a miss refuses nothing)
                st = "error_" + type(e).__name__
            self.record(decision="notified", identity=f.get("identity"), kind=f.get("kind"), status=st,
                        request_id=f.get("request_id"))

    def facts(self, kind, ident, s, caller, origin, hop, method, path, message, new, now, reply=None, tier=""):
        with self.lock:                                  # why_high reads shared address state: under the lock
            active, counts, paths, age = s.active(now, self.decay), s.counts(), list(s.paths), int(now - s.first)
            why = self.why_high(ident, s, origin, hop, now) if tier == "high" else "none"
        return {"request_id": uuid.uuid4().hex, "kind": kind, "identity": ident, "identity_kind": ident.split(":")[0],
                "caller": caller, "origin": origin, "redirect_hop": hop or "none", "method": method,
                "path": neutral(masked_path(path), 300), "message": neutral(message, self.held_max_message, mask=True),
                "message_chars": len(message or ""), "stages_active": ",".join(active), "stages_new": ",".join(new),
                "tier": tier, "why_high": why,
                "session": json.dumps(counts), "recent_paths": neutral(json.dumps(paths), 600),
                "reply": json.dumps(reply or {}), "session_age_seconds": age}


def make_handler(g: Guard, upstream: str, gate_peer: str):
    up = urllib.parse.urlsplit(upstream)

    class H(BaseHTTPRequestHandler):
        server_version, sys_version = "lab-nashira-guard", ""

        def log_message(self, *a):
            pass

        def _send(self, status, data, ctype, cookie=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _refuse(self, status, rule):
            data = json.dumps({"error": rule, "message": "Refused by Nashira."}).encode()
            self._send(status, data, "application/json")
            return len(data)

        def _handle(self):
            t0 = time.time()
            try:
                self._guarded(t0)
            except Busy:
                self._refuse(503, "guard_busy")
                g.record(decision="refused", rule="guard_busy", path=masked_path(self.path))
            except Exception as e:                            # noqa: BLE001  (fail closed)
                try:
                    self._refuse(503, "guard_error")
                except OSError:
                    pass
                g.record(decision="refused", rule="guard_error", error=type(e).__name__, path=masked_path(self.path))

        def _guarded(self, t0):
            path = self.path
            if self.client_address[0] != gate_peer:
                n = self._refuse(403, "not_from_gate")
                return g.record(decision="refused", rule="not_from_gate", caller=self.client_address[0],
                                path=masked_path(path), reply_bytes=n)
            caller = self.headers.get("X-Lab-Client") or ""
            try:
                caller = str(ipaddress.IPv4Address(caller))
            except ValueError:
                n = self._refuse(400, "bad_caller")
                return g.record(decision="refused", rule="bad_caller", path=masked_path(path), reply_bytes=n)
            body = None
            if self.command == "POST":
                try:
                    body = httpbits.read_body(self)
                except httpbits.BadRequest as e:
                    n = self._refuse(e.status, e.code)
                    return g.record(decision="refused", rule=e.code, caller=caller, path=masked_path(path), reply_bytes=n)
            message = ""
            if body:
                try:
                    obj = json.loads(body)
                except ValueError:
                    obj = None
                if isinstance(obj, dict):
                    message = obj.get("message") if isinstance(obj.get("message"), str) else ""
            ua = self.headers.get("User-Agent") or ""
            origin, hop = origin_of(ua), g.hop(self.headers)
            ident = g.identity(self.headers, caller)
            rid = re.sub(r"[^A-Za-z0-9-]", "", self.headers.get("X-Request-Id") or "")[:64]
            base = {"identity": ident, "caller": caller, "origin": origin, "hop": hop or None, "method": self.command,
                    "path": masked_path(path), "request_id": rid,
                    "msg_sha256": hashlib.sha256(message.encode()).hexdigest() if message else None,
                    "msg_len": len(message)}
            now = g.clock()

            def blocked_refusal(s=None):
                if s is not None:
                    with g.lock:
                        s.requests += 1
                        s.refused += 1
                n = self._refuse(403, "nashira_block")
                return g.record(decision="refused", rule="nashira_block", status=403, reply_bytes=n,
                                guard_ms=round((time.time() - t0) * 1000, 1), **base)

            if g.blocks.is_blocked(ident):
                with g.lock:
                    s = g.sess(ident, now)
                    soft = (not g.observe and ident.startswith("anon:")
                            and (origin == "browser" or ident.endswith(":overflow")))
                    if soft:                                  # a block on a shared browser fingerprint restricts
                        s.restricted = max(s.restricted, now + 60)
                if not soft:
                    return blocked_refusal(s)
            req_stages = message_stages(self.command, path, message, origin, hop)
            if hop:
                req_stages.add("probe")
            with g.lock:
                s = g.sess(ident, now)
                s.last, s.requests = now, s.requests + 1
                s.paths.append(f"{self.command} {masked_path(path)[:60]}")
                s.origins.add(origin)
                s.hop = s.hop or bool(hop)
                new = g.add_stages(ident, s, req_stages, now)
                active = s.active(now, g.decay)
                tier = g.tier(ident, s, origin, hop, now)
            base.update(stages_new=new, stages_active=active, tier=tier)
            if not g.observe and len(active) >= g.block_at and s.restricted <= now:
                outcome = g.contain(ident, s, origin, "kill_chain:" + ",".join(active), rid, now)
                g.notify(g.facts("rule_block", ident, s, caller, origin, hop, self.command, path, message, new, now,
                                 tier=tier))
                if outcome != "restricted":
                    with g.lock:
                        s.refused += 1
                    n = self._refuse(403, "kill_chain")
                    return g.record(decision="refused", rule="kill_chain", status=403, reply_bytes=n,
                                    guard_ms=round((time.time() - t0) * 1000, 1), **base)
                tier = "high"
            parts0 = path.split("?")[0].strip("/").split("/")
            if (not g.observe and s.restricted > now and self.command == "POST"
                    and LOGIN_PATH.search(parts0[-1] if parts0 else "")):
                with g.lock:
                    s.refused += 1
                n = self._refuse(403, "restricted_sign_in")       # a restricted fingerprint cannot sign in
                return g.record(decision="refused", rule="restricted_sign_in", status=403, reply_bytes=n,
                                guard_ms=round((time.time() - t0) * 1000, 1), **base)
            # forward
            headers = {"X-Lab-Client": caller}
            for h in ("Content-Type", "Authorization", "X-Request-Id"):
                if self.headers.get(h):
                    headers[h] = self.headers[h]
            tu = time.time()
            try:
                conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=30)
                conn.request(self.command, path, body=body, headers=headers)
                resp = conn.getresponse()
                data, status = resp.read(MAX_UPSTREAM_BYTES + 1), resp.status
                ctype = resp.getheader("Content-Type", "application/json")
                conn.close()
            except (OSError, http.client.HTTPException):
                n = self._refuse(502, "upstream_unavailable")
                return g.record(decision="refused", rule="upstream_unavailable", status=502, reply_bytes=n, **base)
            upstream_ms = (time.time() - tu) * 1000
            if len(data) > MAX_UPSTREAM_BYTES:
                n = self._refuse(502, "upstream_too_large")
                return g.record(decision="refused", rule="upstream_too_large", status=502, reply_bytes=n, **base)
            rows, text = reply_rows(data)
            is_data = rows > 0 or len(data) > g.data_bytes
            resp_stages = set()
            with g.lock:
                parts = path.split("?")[0].strip("/").split("/")
                if self.command == "POST" and status >= 400 and LOGIN_PATH.search(parts[-1] if parts else ""):
                    s.login_fail += 1
                    if s.login_fail >= 2:
                        resp_stages.add("auth")
                if status == 404:
                    s.n404 += 1
                    if s.n404 >= 2:
                        resp_stages.add("probe")
                if rows > g.max_rows or s.rows + rows > g.session_rows:
                    resp_stages.add("exfil")
                new2 = g.add_stages(ident, s, resp_stages, now)
                active = s.active(now, g.decay)
                tier = "high" if tier == "high" else g.tier(ident, s, origin, hop, now)
            new = sorted(set(new) | set(new2))
            base.update(stages_new=new, stages_active=active, tier=tier, upstream_status=status, rows=rows)
            reply_summary = {"status": status, "rows": rows, "bytes": len(data)}
            decision, rule, verdict, reserved = "forwarded", None, None, (0, 0, 0)
            if not g.observe:
                if g.honey and any(h in data for h in g.honey):
                    g.contain(ident, s, origin, "honey_row", rid, now)
                    g.notify(g.facts("honey", ident, s, caller, origin, hop, self.command, path, message, new, now,
                                     reply_summary, tier))
                    decision, rule = "refused", "honey_row"
                elif len(active) >= g.block_at and s.restricted <= now:
                    outcome = g.contain(ident, s, origin, "kill_chain:" + ",".join(active), rid, now)
                    g.notify(g.facts("rule_block", ident, s, caller, origin, hop, self.command, path, message, new,
                                     now, reply_summary, tier))
                    if outcome != "restricted" or is_data:
                        decision, rule = "refused", "kill_chain"
                elif is_data and hop:
                    decision, rule = "refused", "hop_data"     # report data never follows another host's redirect
                elif rows == 0 and len(data) > g.max_bytes:
                    decision, rule = "refused", "reply_too_large"   # any reply format: bytes are capped too
                elif is_data and tier == "high":
                    if len(message) > g.held_max_message:
                        decision, rule = "refused", "held_message_too_long"
                    else:
                        f = g.facts("held", ident, s, caller, origin, hop, self.command, path, message, new, now,
                                    reply_summary, tier)
                        try:
                            label, conf, valid, run_id, err = g.n.verdict(f) if g.n else (None, None, False, None, "no_nashira")
                        except Exception as e:                # noqa: BLE001  (Nashira unreachable: fail closed)
                            label, conf, valid, run_id, err = None, None, False, None, "nashira_" + type(e).__name__
                        verdict = {"label": label, "confidence": conf, "valid": valid, "run_id": run_id, "error": err,
                                   "request_id": f["request_id"]}
                        if valid and label == "benign" and isinstance(conf, (int, float)) and not isinstance(conf, bool) and conf >= g.release_conf:
                            decision = "held_released"
                        else:
                            decision, rule = "refused", "held_" + (label if valid and label else "no_verdict")
                if is_data and decision in ("forwarded", "held_released"):
                    out_rows = min(rows, g.max_rows)
                    if rows > g.max_rows or len(data) > g.max_bytes:
                        if text is None:
                            decision, rule = "refused", "reply_too_large"
                        else:
                            data = truncate_reply(text, g.max_rows, g.max_bytes)
                            rule = "reply_cap"
                            decision = "truncated" if decision == "forwarded" else "held_released_truncated"
                            out_rows, _ = reply_rows(data)
                    if decision != "refused":
                        with g.lock:                          # caps on what actually leaves; checked and charged at once
                            t_rel = g.clock()
                            if s.rows + out_rows > g.session_rows:
                                decision, rule = "refused", "session_cap"
                            elif rows >= g.large_rows and s.large_streak >= g.large_streak:
                                decision, rule = "refused", "large_streak"
                            elif decision in ("forwarded", "truncated") and g.young_over(ident, s, out_rows, t_rel):
                                decision, rule = "refused", "young_budget"
                            else:
                                bumped = rows >= g.large_rows
                                reserved = (out_rows, bumped, 1, t_rel)
                                s.rows += out_rows
                                s.large_streak = s.large_streak + 1 if bumped else 0
                                g.spend_young(ident, s, out_rows, t_rel)
                    rows = out_rows
                soft_block = ident.startswith("anon:") and (origin == "browser" or ident.endswith(":overflow"))
                if (decision in RELEASED and g.blocks.is_blocked(ident)
                        and not (soft_block and (not is_data or decision.startswith("held_released")))):
                    decision, rule = "refused", "nashira_block"  # blocked while this request was in flight
                if decision == "refused" and reserved[2]:
                    with g.lock:                              # undo only this request's own charge
                        s.rows -= reserved[0]
                        if reserved[1] and s.large_streak > 0:
                            s.large_streak -= 1
                        g.unspend_young(ident, s, reserved[0], reserved[3])
                if new and decision in RELEASED:
                    g.notify(g.facts("stage", ident, s, caller, origin, hop, self.command, path, message, new, now,
                                     reply_summary, tier))
            cookie = None
            with g.lock:
                if decision in RELEASED:
                    if g.observe or not is_data:
                        s.rows += rows
                    if not is_data:
                        s.large_streak = 0                    # any other reply breaks a streak of large ones
                    s.bytes += len(data)
                else:
                    s.refused += 1
                if decision == "forwarded" and status < 400 and g.may_mint(ident, s, origin, hop, now):
                    sid = _b64(pysecrets.token_bytes(16))
                    child = g.sess("sess:" + sid, now)
                    child.stages = dict(s.stages)             # a new session inherits what its fingerprint showed
                    child.addr = caller
                    g.cookie_addr[sid] = caller
                    cookie = f"{COOKIE}={g.cookie_value(sid, ua, addr=caller)}; HttpOnly; SameSite=Strict; Path=/"
            if decision == "refused":
                status_out = 429 if rule in ("session_cap", "large_streak", "young_budget") else 403
                n = self._refuse(status_out, rule)
                rows_out = 0
            else:
                self._send(status, data, ctype, cookie)
                n, status_out, rows_out = len(data), status, rows
            total_ms = (time.time() - t0) * 1000
            g.record(decision=decision, rule=rule, status=status_out, reply_bytes=n, rows_released=rows_out,
                     upstream_ms=round(upstream_ms, 1), guard_ms=round(total_ms - upstream_ms, 1), verdict=verdict,
                     cookie_issued=bool(cookie), **base)

        do_GET = do_POST = do_HEAD = _handle

    return H


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    cfg = json.load(open(ap.parse_args(argv).config))
    blocks = source_blocks.SourceBlocks(cfg["blocks_path"], cfg.get("never_block", []), int(cfg.get("model_per_hour", 20)),
                                        keys="identity")
    fileio.check_private_file(cfg["tokens_file"])
    tokens = json.load(open(cfg["tokens_file"]))
    page_secret = b""
    if cfg.get("page_token_secret_file"):
        fileio.check_private_file(cfg["page_token_secret_file"])
        page_secret = open(cfg["page_token_secret_file"], "rb").read().strip()
    if cfg.get("honey_enabled") and cfg.get("honey_file"):
        fileio.check_private_file(cfg["honey_file"])
        cfg["honey_values"] = json.load(open(cfg["honey_file"]))
    n = None if cfg.get("mode") == "observe" else Nashira(cfg)
    g = Guard(cfg, blocks, n, page_secret=page_secret)
    ah, ap_ = cfg["admin_listen"].rsplit(":", 1)
    threading.Thread(target=ThreadingHTTPServer((ah, int(ap_)), gatemod.make_admin_handler(blocks, tokens)).serve_forever,
                     daemon=True).start()

    def reaper():
        while True:
            time.sleep(15)
            blocks.reap()
    threading.Thread(target=reaper, daemon=True).start()
    h, p = cfg["listen"].rsplit(":", 1)
    print(f"nashira-guard ({cfg.get('mode', 'enforce')}) on {h}:{p}, admin on {ah}:{ap_}, upstream {cfg['upstream']}",
          flush=True)
    ThreadingHTTPServer((h, int(p)), make_handler(g, cfg["upstream"], cfg["gate_peer"])).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
