"""Blocks on caller addresses at the page gate, set by Nashira on a model's word or an Admin's approval.

``keys="identity"`` (the inline guard) keys blocks on a caller identity instead of an address: ``sess:<id>`` (a
guard-issued session cookie), ``tok:<hash>`` (a verified page token) or ``anon:<ipv4>:<fingerprint>`` (no session).
A shared, masqueraded address then does not block everyone behind it. ``never_block`` applies to the address inside
an ``anon:`` key only for an address-keyed store; in an identity store an ``anon:`` fingerprint is narrower than its
address (a shared, masqueraded gateway would otherwise make anonymous blocking impossible), so ``never_block`` does
not apply to it. The ``rule`` role is the guard's own deterministic block, with the model's 15-minute cap; it is
not an API role. When the store is ``tripped`` or past ``rule_per_hour``, rule blocks are kept in memory only, so a
burst of them can neither overwrite the persisted file nor turn into a write storm.

The model advises; this store decides. A model-originated block is one IPv4 address for at most 15 minutes measured
from when it was first created (an extension cannot stack past that), at most ``model_per_hour`` model actions an hour,
and never an address on the ``never_block`` list (the gate itself, Nashira, the model endpoint, the lab gateway).
An approved block may last up to 6 hours from creation; nothing lasts past 24 hours. A block can be lifted only by the
admin role: neither the model nor an approval can remove one, so a model can add blocks but never lift them.

State is one owner-only JSON file, written atomically before a change is reported as done. A file that cannot be read
or does not validate makes the store start ``tripped``: no new model blocks, existing entries kept as read.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time

import fileio

MODEL_MAX = 900
APPROVED_MAX = 6 * 3600
HARD_MAX = 24 * 3600
ROLES = ("model", "approved", "admin")
STORE_ROLES = ("rule", "model", "approved", "admin")
IDENTITY = re.compile(r"\A(sess|tok):[A-Za-z0-9_-]{8,64}\Z|\Aanon:(\d{1,3}(?:\.\d{1,3}){3}):[A-Za-z0-9_-]{1,32}\Z")


class Refused(Exception):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.status = code, status


def _ipv4(text) -> str:
    if not isinstance(text, str) or len(text) > 15:
        raise Refused("bad_source")
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise Refused("bad_source")
    if str(ip) != text:
        raise Refused("bad_source")
    return text


def _identity(text) -> str:
    if not isinstance(text, str) or len(text) > 96 or not IDENTITY.match(text):
        raise Refused("bad_source")
    if text.startswith("anon:"):
        _ipv4(text.split(":")[1])
    return text


class SourceBlocks:
    def __init__(self, path: str, never_block=(), model_per_hour: int = 20, clock=time.time, keys: str = "ipv4",
                 rule_per_hour: int = 300):
        if keys not in ("ipv4", "identity"):
            raise ValueError("keys must be ipv4 or identity")
        self._key = _ipv4 if keys == "ipv4" else _identity
        self.path, self.clock, self.model_per_hour = path, clock, model_per_hour
        self.keys, self.rule_per_hour, self.rule_actions = keys, rule_per_hour, []
        self.never = [ipaddress.ip_network(n, strict=False) for n in never_block]
        self.lock = threading.Lock()
        self.tripped = False
        self.blocks: dict = {}          # ip -> {"created": t, "expires": t, "role": r, "reason": s}
        self.model_actions: list = []
        self._load()

    def _load(self) -> None:
        try:
            fileio.check_private_file(self.path)

            with open(self.path) as fh:
                data = json.load(fh)
            blocks = data["blocks"]
            assert isinstance(blocks, dict)
            for ip, b in blocks.items():
                self._key(ip)
                assert b["role"] in STORE_ROLES and float(b["expires"]) >= float(b["created"])
            self.blocks = blocks
            self.model_actions = [float(t) for t in data.get("model_actions", [])]
        except FileNotFoundError:
            self.blocks = {}
        except Exception:
            self.tripped = True

    def _save(self) -> None:
        fileio.write_json_atomic(self.path, {"blocks": self.blocks, "model_actions": self.model_actions})

    def is_blocked(self, ip: str) -> bool:
        now = self.clock()
        b = self.blocks.get(ip)
        return bool(b) and float(b["expires"]) > now

    @staticmethod
    def _address(key: str):
        """The IPv4 address a key names (an address, or the one inside ``anon:``); None for sessions and tokens."""
        if key.startswith("anon:"):
            return ipaddress.IPv4Address(key.split(":")[1])
        return None if ":" in key else ipaddress.IPv4Address(key)

    def check(self, ip: str) -> dict:
        ip = self._key(ip)
        b = self.blocks.get(ip)
        now = self.clock()
        if not b or float(b["expires"]) <= now:
            return {"source": ip, "blocked": False}
        return {"source": ip, "blocked": True, "role": b["role"], "expires_at": int(b["expires"])}

    def add(self, role: str, ip: str, ttl: int, reason: str = "") -> dict:
        if role not in ("rule", "model", "approved"):
            raise Refused("role_cannot_block", 403)
        ip = self._key(ip)
        addr = self._address(ip)
        if addr is not None and not (self.keys == "identity" and ip.startswith("anon:")) and any(addr in n for n in self.never):
            raise Refused("never_block", 403)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 1:
            raise Refused("bad_ttl")
        cap = APPROVED_MAX if role == "approved" else MODEL_MAX
        with self.lock:
            now = self.clock()
            if role == "model":
                if self.tripped:
                    raise Refused("tripped", 503)
                self.model_actions = [t for t in self.model_actions if t > now - 3600]
                if len(self.model_actions) >= self.model_per_hour:
                    raise Refused("model_rate_cap", 429)
            old = self.blocks.get(ip)
            live = old and float(old["expires"]) > now
            created = float(old["created"]) if live else now
            new_expires = min(now + ttl, created + cap, created + HARD_MAX)
            if live and float(old["expires"]) >= new_expires:
                return self.check(ip)                       # never shortens a block
            before = (dict(self.blocks), list(self.model_actions))
            role_kept = "approved" if live and old["role"] == "approved" else role
            if role == "rule" and live and old["role"] == "model":
                role_kept = "model"
            self.blocks[ip] = {"created": created, "expires": new_expires, "role": role_kept,
                               "reason": str(reason)[:120]}
            if role == "model":
                self.model_actions.append(now)
            if role == "rule":
                self.rule_actions = [t for t in self.rule_actions if t > now - 3600]
                if self.tripped or len(self.rule_actions) >= self.rule_per_hour:
                    return self.check(ip)                   # in memory only (the counter stays bounded)
                self.rule_actions.append(now)
            try:
                self._save()
            except OSError:
                self.blocks, self.model_actions = before
                raise Refused("persist_failed", 500)
            return self.check(ip)

    def remove(self, role: str, ip: str) -> dict:
        if role != "admin":
            raise Refused("role_cannot_unblock", 403)
        ip = self._key(ip)
        with self.lock:
            before = dict(self.blocks)
            self.blocks.pop(ip, None)
            try:
                self._save()
            except OSError:
                self.blocks = before
                raise Refused("persist_failed", 500)
        return {"source": ip, "blocked": False}

    def reap(self) -> None:
        with self.lock:
            now = self.clock()
            gone = [ip for ip, b in self.blocks.items() if float(b["expires"]) <= now]
            if gone:
                for ip in gone:
                    del self.blocks[ip]
                if self.tripped:
                    return                                  # never overwrite a file that did not load
                try:
                    self._save()
                except OSError:
                    pass
