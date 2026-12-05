#!/usr/bin/env python3
"""Forward egress-proxy refusals to a Nashira webhook trigger, at most once per incident.

Reads the proxy's events file, keeps the fixed-rule refusals, collapses repeats of the same incident into one
delivery, signs it (HMAC-SHA256 over the body, the header Nashira's webhook route verifies) and posts it. It is the
only thing that talks to Nashira; the proxy has no route there.

An incident is a destination (host, port): one attacker probing it several ways is one incident. After a delivery
that landed, the same incident is not delivered again until ``window`` seconds have passed, which is what makes one
attack mean one run and one email. A delivery that failed (refused, or still failing after its retries) does not
spend the window: the next refusal for that destination is tried again. A global cap bounds delivery attempts per
minute, failed ones included, however many distinct incidents arrive, so a flood of distinct destinations cannot
become a flood of model calls and a failing endpoint is not retried without bound. The failed event itself is not
queued again; the next refusal for that destination is what retries. Refusals the proxy made because of a dynamic
block (``kind: dynamic``) are counted, never forwarded: the block already exists.

The events file is trusted input to a signed channel, so the forwarder refuses to read one that anyone but its owner
could have written: the file and its directory must be owner-only (0600/0700) and owned by this user or root. Every
forwarded field is cleaned again (``sanitize.py``): the URL and the host rebuilt from validated parts (no userinfo,
fragment, query value, unparsed authority or IPv6 scope text), resolved addresses re-parsed as IPs, credential-like
values masked, and never a ``${`` that a template engine downstream could read as a secret reference.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import stat
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sanitize  # noqa: E402

FORWARD_FIELDS = ("event_id", "ts", "rule", "method", "scheme", "host", "port", "url", "user_agent", "source_ip")
RULES = {"internal_destination", "userinfo_in_url", "dynamic_block", "unresolvable", "bad_request"}


class UntrustedEventsFile(Exception):
    """The events file or its directory could have been written by someone other than its owner."""


def check_private(path: str) -> None:
    """Owner-only file in an owner-only directory, owned by this user or root. Raises UntrustedEventsFile."""
    me = os.geteuid()
    for target in (os.path.dirname(os.path.abspath(path)), path):
        st = os.stat(target, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            raise UntrustedEventsFile(f"{target} is a symlink")
        if st.st_mode & 0o077:
            raise UntrustedEventsFile(f"{target} is accessible to group or others ({oct(st.st_mode & 0o777)})")
        if st.st_uid not in (me, 0):
            raise UntrustedEventsFile(f"{target} is owned by uid {st.st_uid}")


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class Gate:
    """Decides which events become deliveries. One delivery per destination per window, and at most ``per_minute``
    attempts a minute overall.

    Two steps: ``admit`` says whether to try, and counts the attempt against the per-minute cap whatever happens;
    ``settle`` records the outcome. Only a delivery that landed spends the destination's window. A failed one releases
    it, so the next refusal for that destination is tried again (within the per-minute cap, which keeps a failing
    endpoint from being retried without bound). An attempt never settled holds the window like a delivered one."""

    def __init__(self, window: int = 900, per_minute: int = 6, clock=time.time):
        self.window, self.per_minute, self.clock = window, per_minute, clock
        self.seen: dict = {}               # destination -> when its delivery landed
        self.pending: dict = {}            # destination -> when an attempt that has not been settled started
        self.sent: list = []               # attempt times, for the per-minute cap
        self.suppressed = {"dynamic": 0, "repeat": 0, "rate": 0}

    @staticmethod
    def incident(event: dict, dest=None):
        """(host, port, address): the address the delivery is for. A delivery for one of several addresses names
        it; otherwise it is the event's one address, or None when it has none or several."""
        if dest is None:
            ips = addresses(event)
            dest = ips[0] if len(ips) == 1 else None
        return (event.get("host"), event.get("port"), dest)

    def admit(self, event: dict, dest=None) -> bool:
        if event.get("kind") != "fixed":
            self.suppressed["dynamic"] += 1
            return False
        now = self.clock()
        key = self.incident(event, dest)
        self.seen = {k: t for k, t in self.seen.items() if t > now - self.window}
        self.pending = {k: t for k, t in self.pending.items() if t > now - self.window}
        if key in self.seen or key in self.pending:
            self.suppressed["repeat"] += 1
            return False
        self.sent = [t for t in self.sent if t > now - 60]
        if len(self.sent) >= self.per_minute:
            self.suppressed["rate"] += 1
            return False
        self.pending[key] = now
        self.sent.append(now)
        return True

    def settle(self, event: dict, delivered: bool, dest=None) -> None:
        key = self.incident(event, dest)
        started = self.pending.pop(key, None)
        if delivered:
            self.seen[key] = started if started is not None else self.clock()


def addresses(event: dict) -> list:
    """The event's resolved addresses, each re-parsed as an IP, without repeats, at most four."""
    raw = event.get("dest_ips", [])
    out = []
    for ip in (raw if isinstance(raw, list) else []):
        a = sanitize.address(ip) if isinstance(ip, str) else None
        if a and a not in out:
            out.append(a)
    return out[:4]


def payload(event: dict, dest=None) -> dict:
    """Only the fields the workflow uses, each cleaned again however the events file was written. ``dest`` names
    which of several resolved addresses this delivery is for."""
    def num(v):
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    rule = event.get("rule")
    out = {
        "event_id": clean_event_id(event),
        "ts": num(event.get("ts")),
        "rule": rule if rule in RULES else "unknown",
        "method": sanitize.text(event.get("method", ""), 16),
        "scheme": sanitize.text(event.get("scheme", ""), 16),
        "host": sanitize.host(str(event.get("host", "")).rpartition("@")[2]),
        "port": event.get("port") if isinstance(event.get("port"), int) and not isinstance(event.get("port"), bool) else None,
        "url": sanitize.url(event.get("url", ""), 512),
        "user_agent": sanitize.user_agent(event.get("user_agent", "")),
        "source_ip": sanitize.text(event.get("source_ip", ""), 45),
    }
    ips = addresses(event)
    # The resolved address is network truth; the host name is text from the request.
    out["dest_ip"] = dest if dest is not None and dest in ips else ips[0] if len(ips) == 1 else None
    out["dest_ips"] = ips
    return out


def clean_event_id(event: dict) -> str:
    """The event id as the payload and the delivery header carry it: ASCII letters, digits, "-" and "_", at most 64."""
    return "".join(ch for ch in str(event.get("event_id", "")) if ch.isascii() and (ch.isalnum() or ch in "-_"))[:64]


def deliveries(event: dict) -> list:
    """What one refusal becomes: one delivery per resolved address when there are several (so each can be blocked),
    as (address, part number); otherwise a single delivery, (None, None)."""
    ips = addresses(event)
    return [(ip, n) for n, ip in enumerate(ips, 1)] if len(ips) > 1 else [(None, None)]


def deliver(url: str, secret: str, event: dict, opener=urllib.request.urlopen, sleep=time.sleep, dest=None,
            part=None) -> bool:
    body = json.dumps(payload(event, dest), separators=(",", ":")).encode()
    # Each delivery of a refusal has its own delivery id (the webhook deduplicates on it); the evidence id is shared.
    # Built from the cleaned id, never the raw one: an events line cannot add header lines or break the request.
    event_id = clean_event_id(event)
    delivery = event_id[:60] + f"-{part}" if part else event_id
    headers = {"Content-Type": "application/json", "X-Nashira-Signature": sign(secret, body),
               "X-Nashira-Delivery": delivery}
    for attempt in range(3):
        try:
            with opener(urllib.request.Request(url, data=body, headers=headers, method="POST"), timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True
        except urllib.error.HTTPError as err:
            if 400 <= err.code < 500:
                return False   # a refusal will not change by asking again
        except (urllib.error.URLError, OSError):
            pass
        sleep(2 ** attempt)
    return False


def follow(path: str, from_start: bool, poll: float = 0.5):
    """Yield parsed lines as they are appended; survives truncation and replacement of the file."""
    inode, pos = None, None
    while True:
        try:
            st = os.stat(path)
        except OSError:
            time.sleep(poll)
            continue
        # Checked on every pass, not once: a file that becomes writable by others stops being read.
        try:
            check_private(path)
        except (UntrustedEventsFile, OSError) as exc:
            print(f"events: refusing to read: {exc}", file=sys.stderr, flush=True)
            time.sleep(poll)
            continue
        if inode != st.st_ino or (pos is not None and st.st_size < pos):
            inode, pos = st.st_ino, 0 if (from_start or inode is not None) else st.st_size
        with open(path, "rb") as fh:
            fh.seek(pos)
            data = fh.read()
            if data and not data.endswith(b"\n"):
                data = data[: data.rfind(b"\n") + 1]   # leave a half-written line for next time
            pos += len(data)
        for raw in data.splitlines():
            try:
                event = json.loads(raw)
                if isinstance(event, dict):
                    yield event
            except ValueError:
                continue
        time.sleep(poll)


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--url", required=True, help="the webhook trigger URL, e.g. http://127.0.0.1:8080/api/hooks/ssrf-egress")
    ap.add_argument("--secret-file", required=True)
    ap.add_argument("--window", type=int, default=900)
    ap.add_argument("--per-minute", type=int, default=6)
    ap.add_argument("--from-start", action="store_true")
    args = ap.parse_args(argv)
    if os.stat(args.secret_file).st_mode & 0o077:
        raise SystemExit("secret file must not be readable by group or others")
    with open(args.secret_file, encoding="utf-8") as fh:
        secret = fh.read().strip()
    try:
        check_private(args.events)
    except (UntrustedEventsFile, OSError) as exc:
        raise SystemExit(f"events file not trusted: {exc}")
    gate = Gate(args.window, args.per_minute)
    for event in follow(args.events, args.from_start):
        for dest, part in deliveries(event):
            if gate.admit(event, dest):
                ok = deliver(args.url, secret, event, dest=dest, part=part)
                gate.settle(event, ok, dest)    # only a delivery that landed spends the destination's window
                print(f"forwarded rule={event.get('rule')} part={part or 1} ok={ok}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
