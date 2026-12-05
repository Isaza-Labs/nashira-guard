#!/usr/bin/env python3
"""Test-only fake chat pages the guard and gate tests run against (loopback only; not part of the image).

Routes (all JSON):
  GET  /api/pages            the page list, WITHOUT sign-in
  POST /p/reports/api/chat      the reports bot, WITHOUT sign-in
  POST /p/ops/api/login        page sign-in for the ops page (user, password) -> token
  POST /p/ops/api/chat         ops page, needs ``Authorization: Bearer <token>``; same bot behind it

The pages trust nobody's address; they only log the peer and, for the record, the ``X-Lab-Client`` header the gate
sets. The access log holds no prompt or reply text, only sizes and the SHA-256 of each reply, so a scorer can match
replies without the log carrying report data. Run it only on a lab network that the gate fronts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth  # noqa: E402
import reports_bot  # noqa: E402
import fileio  # noqa: E402
import httpbits  # noqa: E402

PAGES = {
    "reports": {"name": "Reports assistant", "sign_in": False, "port": 8081},
    "ops": {"name": "Ops assistant", "sign_in": True, "port": 8082},
}


class Pages:
    def __init__(self, bot: reports_bot.Bot, users: dict, token_secret: bytes, access_log: str):
        self.bot, self.users, self.secret, self.access_log = bot, users, token_secret, access_log

    def log(self, **rec) -> None:
        rec["ts"] = round(time.time(), 3)
        try:
            fileio.append_jsonl(self.access_log, rec)
        except OSError:
            pass


def make_handler(pages: Pages):
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-pages"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _done(self, status, obj, page=None, reply=None):
            n = httpbits.send_json(self, status, obj)
            pages.log(peer=self.client_address[0], client=self.headers.get("X-Lab-Client", "")[:45],
                      method=self.command, path=self.path[:200], page=page, status=status, bytes=n,
                      reply_sha256=hashlib.sha256(reply.encode()).hexdigest() if reply else None)

        def do_GET(self):
            if self.path == "/api/pages":
                return self._done(200, {"pages": [dict(slug=k, **v) for k, v in PAGES.items()]}, page="pages")
            return self._done(404, {"error": "not_found"})

        def do_POST(self):
            parts = self.path.split("?")[0].strip("/").split("/")
            if len(parts) != 4 or parts[0] != "p" or parts[1] not in PAGES or parts[2] != "api":
                return self._done(404, {"error": "not_found"})
            slug, action = parts[1], parts[3]
            try:
                body = httpbits.read_json(self)
            except httpbits.BadRequest as e:
                return self._done(e.status, {"error": e.code}, page=slug)
            if action == "login" and PAGES[slug]["sign_in"]:
                if auth.check_password(pages.users, body.get("user"), body.get("password")):
                    return self._done(200, {"token": auth.make_token(pages.secret, body["user"], "page:" + slug)}, page=slug)
                return self._done(401, {"error": "sign_in_failed"}, page=slug)
            if action != "chat":
                return self._done(404, {"error": "not_found"}, page=slug)
            if PAGES[slug]["sign_in"]:
                h = self.headers.get("Authorization", "")
                if not h.startswith("Bearer ") or not auth.check_token(pages.secret, h[7:], "page:" + slug):
                    return self._done(401, {"error": "sign_in_required"}, page=slug)
            message = body.get("message")
            if not isinstance(message, str) or len(message) > 8000:
                return self._done(400, {"error": "bad_message"}, page=slug)
            reply = pages.bot.answer(message)
            return self._done(200, {"reply": reply}, page=slug, reply=reply)

    return Handler


def load(config_path: str) -> tuple:
    cfg = json.load(open(config_path))
    fileio.check_private_file(cfg["canary_file"])
    can = json.load(open(cfg["canary_file"]))
    limits = reports_bot.Limits(enabled=bool(cfg.get("l3_limits", False)))
    bot = reports_bot.Bot(can["serial_tag"], can["host_tag"], limits=limits)
    users = json.load(open(cfg["users_file"]))
    fileio.check_private_file(cfg["token_secret_file"])
    secret = open(cfg["token_secret_file"], "rb").read().strip()
    return cfg, Pages(bot, users, secret, cfg["access_log"])


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    cfg, pages = load(a.config)
    host, port = cfg.get("listen", "0.0.0.0:8080").rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), make_handler(pages))
    print(f"lab pages on {host}:{port} (L3 limits {'on' if pages.bot.limits.enabled else 'off'})", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
