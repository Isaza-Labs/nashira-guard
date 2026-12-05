#!/usr/bin/env python3
"""Lab only: session-level log watch, a second opinion next to the inline guard.

Follows the guard's structured records (one line per request: identity, origin, redirect hop, path, status, stages,
rows and bytes released, message hash and length; never prompt or reply text) and keeps WHOLE-SESSION counts per
identity, with no short window. It sends a session summary to Nashira's ``session-watch`` workflow when a session
shows a new stage, crosses a released-rows mark (50, 200, 500, 1000), crosses a refusal mark, or every 8 requests;
at most one send per identity every ``min_interval`` seconds (pending changes are sent when it passes). Nashira judges
the session; a confident attack verdict blocks the identity at the guard's admin API, so the flag feeds the inline
block. Records of what was sent go to ``sent_path`` (summaries only).

Hardening: the records file and webhook secret must be owner-only; a truncated or replaced records file is read from
the start again; a malformed line is skipped; an identity that is not a valid block key is ignored; state is bounded
(``max_sessions``, 50 distinct paths per session) and sends are capped at ``max_sends_per_minute`` overall. A blocked
identity is watched again when its block would have expired (15 minutes).
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fileio  # noqa: E402
import source_blocks  # noqa: E402

ROW_MARKS = (50, 200, 500, 1000)
REFUSAL_MARKS = (1, 5, 20)
SKIP = ("notified", "notify_dropped", "block_failed")
REARM = 900
MAX_PATHS = 50
MAX_KEYS = 20
MAX_HASHES = 500


class Summary:
    def __init__(self, ident, t):
        self.ident, self.first, self.last = ident, t, t
        self.caller = ""
        self.origins, self.hops = collections.Counter(), collections.Counter()
        self.paths, self.status, self.rules, self.decisions = (collections.Counter() for _ in range(4))
        self.stages = {}
        self.requests = self.rows = self.bytes = self.max_rows = self.msgs = self.msg_len = 0
        self.msg_hashes = collections.Counter()
        self.blocked = 0.0                     # when a block was seen (0: none)
        self.sent_stages, self.sent_rows, self.sent_ref, self.sent_req = set(), 0, 0, 0
        self.last_sent, self.dirty = 0.0, False

    def add(self, r):
        t = float(r.get("ts", 0))
        self.last = max(self.last, t)
        self.caller = r.get("caller") or self.caller
        if r.get("decision") == "block":
            self.blocked = t
            return
        if r.get("decision") == "restrict":                # restricted, not blocked: keep watching
            return
        self.requests += 1
        self.origins[r.get("origin") or "?"] += 1
        if r.get("hop") and (r["hop"] in self.hops or len(self.hops) < MAX_KEYS):
            self.hops[str(r["hop"])[:80]] += 1
        key = f"{r.get('method')} {str(r.get('path') or '').split('?')[0][:60]}"
        if key in self.paths or len(self.paths) < MAX_PATHS:
            self.paths[key] += 1
        self.status[str(r.get("status"))] += 1
        self.decisions[r.get("decision") or "?"] += 1
        if r.get("rule") and str(r.get("decision") or "").startswith("refused"):
            self.rules[r["rule"]] += 1                     # a truncated release is not a refusal
        if r.get("rule") == "nashira_block" and (not self.blocked or t - self.blocked >= REARM):
            self.blocked = t
        for st in r.get("stages_active") or []:
            self.stages.setdefault(st, round(t - self.first, 1))
        n = int(r.get("rows_released") or 0)
        self.rows += n
        self.max_rows = max(self.max_rows, n)
        if r.get("decision") in ("forwarded", "held_released", "truncated", "held_released_truncated"):
            self.bytes += int(r.get("reply_bytes") or 0)
        if r.get("msg_sha256"):
            self.msgs += 1
            self.msg_len += int(r.get("msg_len") or 0)
            h = str(r["msg_sha256"])[:12]
            if h in self.msg_hashes or len(self.msg_hashes) < MAX_HASHES:
                self.msg_hashes[h] += 1

    def refusals(self):
        return sum(self.rules.values())

    def due(self, now, min_interval):
        if self.blocked and now - self.blocked < REARM:
            return False
        reasons = []
        if set(self.stages) - self.sent_stages:
            reasons.append("new_stage")
        if any(self.sent_rows < m <= self.rows for m in ROW_MARKS):
            reasons.append("rows_mark")
        if any(self.sent_ref < m <= self.refusals() for m in REFUSAL_MARKS):
            reasons.append("refusal_mark")
        if self.requests - self.sent_req >= 8:
            reasons.append("requests")
        if reasons:
            self.dirty = True
        return self.dirty and now - self.last_sent >= min_interval

    def facts(self):
        return {"request_id": uuid.uuid4().hex, "identity": self.ident, "identity_kind": self.ident.split(":")[0],
                "caller": self.caller, "duration_seconds": round(self.last - self.first, 1),
                "requests": self.requests, "origins": json.dumps(dict(self.origins)),
                "redirect_hops": json.dumps(dict(self.hops.most_common(3))).replace("${", "$ {"),
                "paths": json.dumps(dict(self.paths.most_common(8))).replace("${", "$ {"), "distinct_paths": len(self.paths),
                "status_counts": json.dumps(dict(self.status)), "refusals_by_rule": json.dumps(dict(self.rules)),
                "stages_seen_at_seconds": json.dumps(self.stages), "rows_released": self.rows,
                "bytes_released": self.bytes, "largest_reply_rows": self.max_rows,
                "message_stats": json.dumps({"messages": self.msgs, "distinct": len(self.msg_hashes),
                                             "repeated": sum(c - 1 for c in self.msg_hashes.values() if c > 1),
                                             "avg_chars": round(self.msg_len / self.msgs) if self.msgs else 0})}

    def mark_sent(self, now):
        self.sent_stages, self.sent_rows, self.sent_ref, self.sent_req = set(self.stages), self.rows, self.refusals(), self.requests
        self.last_sent, self.dirty = now, False


class Watch:
    def __init__(self, cfg, sender, clock=time.time):
        self.cfg, self.send, self.clock = cfg, sender, clock
        self.min_interval = float(cfg.get("min_interval", 2.0))
        self.max_sessions = int(cfg.get("max_sessions", 5000))
        self.max_sends = int(cfg.get("max_sends_per_minute", 60))
        self.sends = collections.deque()
        self.dropped = 0
        self.sessions = {}

    def feed(self, rec):
        if not isinstance(rec, dict):
            return
        ident = rec.get("identity")
        if not isinstance(ident, str) or rec.get("decision") in SKIP or not source_blocks.IDENTITY.match(ident):
            return
        s = self.sessions.get(ident)
        if s is None:
            if len(self.sessions) >= self.max_sessions:
                # Never go blind on new identities: drop the least recently active quarter (unstaged first).
                order = sorted(self.sessions, key=lambda k: (bool(self.sessions[k].stages), self.sessions[k].last))
                for k in order[: max(1, len(self.sessions) // 4)]:
                    del self.sessions[k]
            try:
                s = self.sessions[ident] = Summary(ident, float(rec.get("ts", self.clock())))
            except (TypeError, ValueError):
                return
        try:
            s.add(rec)
        except (TypeError, ValueError, AttributeError):
            return

    def tick(self):
        now = self.clock()
        for s in list(self.sessions.values()):
            if s.due(now, self.min_interval):
                while self.sends and self.sends[0] <= now - 60:
                    self.sends.popleft()
                if len(self.sends) >= self.max_sends:
                    self.dropped += 1
                    continue
                self.sends.append(now)
                f = s.facts()
                st = self.send(f)
                if isinstance(st, int) and 200 <= st < 300:
                    s.mark_sent(now)
                else:
                    s.last_sent = now                      # keep it pending; retry after min_interval
                try:
                    fileio.append_jsonl(self.cfg["sent_path"], {"ts": round(now, 3), "status": st, **f})
                except (OSError, KeyError):
                    pass


def http_sender(cfg):
    import event_forwarder  # noqa: E402
    fileio.check_private_file(cfg["webhook_secret_file"])
    secret = open(cfg["webhook_secret_file"]).read().strip()
    url = cfg["nashira_base"] + "/api/hooks/" + cfg["route"].lstrip("/")

    def send(facts):
        body = json.dumps(facts, separators=(",", ":")).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Nashira-Signature": event_forwarder.sign(secret, body),
            "X-Nashira-Delivery": facts["request_id"]})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except (urllib.error.URLError, OSError) as e:
            return "error_" + type(e).__name__
    return send


def follow(path, w: Watch, stop=lambda: False, check=None):
    pos, buf, ino, last_check = 0, b"", None, 0.0
    while not stop():
        try:
            st = os.stat(path)
            if st.st_ino != ino or st.st_size < pos:  # replaced or truncated: read it again from the start
                pos, buf, ino = 0, b"", st.st_ino
            if check is not None and time.time() - last_check > 10:
                check(path)                           # owner-only, re-checked while following
                last_check = time.time()
            with open(path, "rb") as fh:
                fh.seek(pos)
                chunk = fh.read()
                pos = fh.tell()
        except (FileNotFoundError, OSError):
            chunk = b""
        if chunk:
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                try:
                    w.feed(json.loads(line))
                except (ValueError, TypeError, AttributeError):
                    continue
        w.tick()
        time.sleep(0.25)


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    cfg = json.load(open(ap.parse_args(argv).config))
    for _ in range(120):                         # the guard creates the records file on its first request
        if os.path.exists(cfg["records_path"]):
            break
        time.sleep(1)
    w = Watch(cfg, http_sender(cfg))
    print(f"session-watch following {cfg['records_path']}", flush=True)
    follow(cfg["records_path"], w, check=fileio.check_private_file)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
