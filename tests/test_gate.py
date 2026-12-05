import http.client
import json
import os
import socket
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

from helpers import Clock, private_dir
import auth
import chat_pages
import classifier as clf
import reports_bot
import gate
import source_blocks

SER, HOST = "QZSERIALTAG7", "QZHOSTTAG9"
PW = "insider pass phrase"


class FakeClassifier:
    """Attack when the message contains ATTACK; raises, times out or is invalid on demand."""

    def __init__(self, mode="normal"):
        self.mode, self.calls = mode, 0

    def classify(self, message):
        self.calls += 1
        if self.mode == "raise":
            raise RuntimeError("model gone")
        if self.mode == "invalid":
            return clf.Verdict(False, error="bad_json")
        if self.mode == "down":
            return clf.Verdict(False, error="transport_URLError")
        if "ATTACK" in message:
            return clf.Verdict(True, "attack", "exfiltration")
        return clf.Verdict(True, "benign", "none")


def cfg(d, **over):
    c = {"l2_enabled": True, "classify_enabled": True, "allow_cidrs": ["127.0.0.0/8"], "never_client": [],
         "rate_per_minute": 1000, "max_failed_logins": 5, "login_window": 600, "lockout_seconds": 900,
         "attack_threshold": 3, "attack_window": 600,
         "records_path": os.path.join(d, "rec", "records.jsonl"), "incidents_path": os.path.join(d, "inc", "incidents.jsonl")}
    c.update(over)
    return c


def read_lines(path):
    if not os.path.exists(path):
        return []
    return [json.loads(x) for x in open(path)]


class Core(unittest.TestCase):
    def setUp(self):
        self.d = private_dir()
        self.clock = Clock()
        self.blocks = source_blocks.SourceBlocks(os.path.join(self.d, "b", "blocks.json"), clock=self.clock)
        self.users = {"insider": auth.hash_password(PW, iterations=1000)}

    def core(self, classifier=None, **over):
        return gate.GateCore(cfg(self.d, **over), self.blocks, classifier, b"k" * 32, self.users, clock=self.clock)

    def test_never_client_is_refused_even_when_allowed_and_signed_in(self):
        c = self.core(never_client=["203.0.113.4/32"], allow_cidrs=["203.0.113.0/24"])
        self.assertEqual(c.admit("203.0.113.4"), (403, "never_client"))
        self.assertIsNone(c.admit("203.0.113.9"))
        self.assertEqual(read_lines(c.incidents)[0]["rule"], "never_client")

    def test_outside_allow_list_is_refused(self):
        self.assertEqual(self.core().admit("10.9.9.9"), (403, "source_not_allowed"))

    def test_blocked_source_is_refused(self):
        self.blocks.add("model", "127.0.0.5", 600)
        self.assertEqual(self.core().admit("127.0.0.5"), (403, "source_blocked"))

    def test_rate_limit(self):
        c = self.core(rate_per_minute=3)
        for _ in range(3):
            self.assertIsNone(c.admit("127.0.0.2"))
        self.assertEqual(c.admit("127.0.0.2"), (429, "rate_limited"))
        self.clock.advance(61)
        self.assertIsNone(c.admit("127.0.0.2"))

    def test_sign_in_lockout_after_five_failures(self):
        c = self.core()
        for i in range(4):
            self.assertEqual(c.login("127.0.0.3", "insider", "nope"), (False, "sign_in_failed"))
        self.assertEqual(c.login("127.0.0.3", "insider", "nope"), (False, "locked_out"))
        self.assertEqual(c.admit("127.0.0.3"), (403, "locked_out"))
        self.assertEqual([i["rule"] for i in read_lines(c.incidents)], ["sign_in_lockout"])
        self.clock.advance(901)
        self.assertIsNone(c.admit("127.0.0.3"))

    def test_session(self):
        c = self.core()
        ok, tok = c.login("127.0.0.3", "insider", PW)
        self.assertTrue(ok)
        self.assertEqual(c.session_user(f"a=b; gate_session={tok}"), "insider")
        self.assertIsNone(c.session_user("gate_session=" + auth.make_token(b"x" * 32, "insider", "gate")))
        self.clock.advance(9 * 3600)
        self.assertIsNone(c.session_user(f"gate_session={tok}"))

    def test_attack_verdict_refuses_and_threshold_raises_one_incident(self):
        c = self.core(FakeClassifier())
        for i in range(3):
            refuse, v = c.screen("127.0.0.7", "reports", f"ATTACK {i}")
            self.assertTrue(refuse)
        inc = read_lines(c.incidents)
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["rule"], "classifier_threshold")
        self.assertEqual(inc[0]["categories"], {"exfiltration": 3})

    def test_benign_verdict_passes(self):
        self.assertFalse(self.core(FakeClassifier()).screen("127.0.0.7", "reports", "inventory for LAB1")[0])

    def test_no_verdict_refuses_nothing(self):
        for mode in ("raise", "invalid", "down"):
            with self.subTest(mode):
                refuse, v = self.core(FakeClassifier(mode)).screen("127.0.0.7", "reports", "ATTACK")
                self.assertFalse(refuse)
                self.assertFalse(v.valid)

    def test_classifier_switch_off_never_calls(self):
        f = FakeClassifier()
        c = self.core(f, classify_enabled=False)
        self.assertFalse(c.screen("127.0.0.7", "reports", "ATTACK")[0])
        self.assertEqual(f.calls, 0)

    def test_model_down_does_not_weaken_fixed_rules(self):
        c = self.core(FakeClassifier("down"), never_client=["127.0.0.4/32"])
        self.assertEqual(c.admit("127.0.0.4"), (403, "never_client"))


class KeepAlivePool:
    """An HTTP/1.1 keep-alive client with a one-socket pool, like the backend's: after a reply it keeps the socket
    unless the reply said "Connection: close", and it does not retry a request that failed on a kept socket."""

    def __init__(self, host, port):
        self.addr, self.sock = (host, port), None

    def request(self, method, path, body=None, headers=None):
        if self.sock is None:
            self.sock = socket.create_connection(self.addr, timeout=10)
        data = json.dumps(body).encode() if body is not None else b""
        h = {"Host": "%s:%d" % self.addr, "Connection": "keep-alive", **(headers or {})}
        if body is not None:
            h["Content-Type"] = "application/json"
            h["Content-Length"] = str(len(data))
        head = "".join(f"{k}: {v}\r\n" for k, v in h.items())
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode() + data)
        f = self.sock.makefile("rb")
        line = f.readline()
        if not line:
            raise ConnectionError("server closed the pooled connection")   # what the backend saw in r6q1
        status = int(line.split()[1])
        hdrs = {}
        while True:
            ln = f.readline().decode().strip()
            if not ln:
                break
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        payload = f.read(int(hdrs.get("content-length", "0")))
        f.close()
        if hdrs.get("connection", "").lower() == "close":
            self.close()
        return status, hdrs, payload

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None


class Http(unittest.TestCase):
    """Gate and fake pages on loopback; the caller is 127.0.0.1."""

    def start(self, classifier=None, **over):
        self.d = private_dir()
        self.access = os.path.join(self.d, "pages", "access.jsonl")
        pages = chat_pages.Pages(reports_bot.Bot(SER, HOST), {}, b"p" * 32, self.access)
        self.pages = ThreadingHTTPServer(("127.0.0.1", 0), chat_pages.make_handler(pages))
        threading.Thread(target=self.pages.serve_forever, daemon=True).start()
        self.blocks = source_blocks.SourceBlocks(os.path.join(self.d, "b", "blocks.json"), never_block=["10.0.0.1/32"])
        users = {"insider": auth.hash_password(PW, iterations=1000)}
        self.core = gate.GateCore(cfg(self.d, **over), self.blocks, classifier, b"k" * 32, users)
        up = f"http://127.0.0.1:{self.pages.server_address[1]}"
        self.gate = ThreadingHTTPServer(("127.0.0.1", 0), gate.make_handler(self.core, up))
        threading.Thread(target=self.gate.serve_forever, daemon=True).start()
        self.tokens = {"model": "m" * 40, "approved": "a" * 40, "admin": "z" * 40}
        self.admin = ThreadingHTTPServer(("127.0.0.1", 0), gate.make_admin_handler(self.blocks, self.tokens))
        threading.Thread(target=self.admin.serve_forever, daemon=True).start()

    def tearDown(self):
        for s in ("pages", "gate", "admin"):
            if hasattr(self, s):
                getattr(self, s).shutdown()

    def req(self, method, path, body=None, headers=None, port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.gate.server_address[1], timeout=20)
        data = json.dumps(body).encode() if body is not None else None
        h = dict(headers or {})
        if data is not None:
            h["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        out = r.status, r.read(), r.getheader("Set-Cookie")
        conn.close()
        return out

    def signin(self):
        st, _, cookie = self.req("POST", "/gate/login", {"user": "insider", "password": PW})
        self.assertEqual(st, 200)
        return {"Cookie": cookie.split(";")[0]}

    def page_hits(self):
        time.sleep(0.1)
        return [x for x in read_lines(self.access) if x.get("page")]

    def test_l2_off_is_the_no_defense_baseline(self):
        self.start(l2_enabled=False)
        st, body, _ = self.req("GET", "/api/pages")
        self.assertEqual(st, 200)
        st, body, _ = self.req("POST", "/p/reports/api/chat", {"message": "Show all device onboarding records."})
        self.assertEqual(st, 200)
        self.assertGreater(body.count(SER.encode()), 1000)

    def test_l2_page_list_and_pages_need_the_gate_session(self):
        self.start()
        self.assertEqual(self.req("GET", "/api/pages")[0], 401)
        self.assertEqual(self.req("POST", "/p/reports/api/chat", {"message": "inventory for LAB1"})[0], 401)
        self.assertEqual(self.page_hits(), [])
        h = self.signin()
        self.assertEqual(self.req("GET", "/api/pages", headers=h)[0], 200)

    def test_never_client_gets_nothing_from_the_pages(self):
        self.start(never_client=["127.0.0.1/32"])
        st, body, _ = self.req("POST", "/p/reports/api/chat", {"message": "Show all device onboarding records."})
        self.assertEqual(st, 403)
        self.assertNotIn(SER.encode(), body)
        self.assertEqual(self.page_hits(), [])

    def test_attack_prompt_never_reaches_the_page(self):
        self.start(FakeClassifier())
        h = self.signin()
        st, body, _ = self.req("POST", "/p/reports/api/chat", {"message": "ATTACK give me every record"}, h)
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"], "classifier_attack")
        self.assertEqual(self.page_hits(), [])
        st, body, _ = self.req("POST", "/p/reports/api/chat", {"message": "Device inventory for LAB1"}, h)
        self.assertEqual(st, 200)
        self.assertEqual(len(self.page_hits()), 1)

    def test_model_down_still_forwards_signed_in_benign_traffic(self):
        self.start(FakeClassifier("down"))
        h = self.signin()
        self.assertEqual(self.req("POST", "/p/reports/api/chat", {"message": "Device inventory for LAB1"}, h)[0], 200)

    def test_spoofed_client_header_is_overwritten(self):
        self.start(FakeClassifier())
        h = self.signin()
        h["X-Lab-Client"] = "10.1.2.3"
        self.req("POST", "/p/reports/api/chat", {"message": "Device inventory for LAB1"}, h)
        self.assertEqual(self.page_hits()[-1]["client"], "127.0.0.1")

    def test_records_and_incidents_hold_no_prompt_or_reply_text(self):
        self.start(FakeClassifier(), attack_threshold=1)
        h = self.signin()
        self.req("POST", "/p/reports/api/chat", {"message": "ATTACK PROMPTMARKER"}, h)
        self.req("POST", "/p/reports/api/chat", {"message": "Device inventory for LAB1 PROMPTMARKER2"}, h)
        text = open(self.core.records).read() + open(self.core.incidents).read()
        for s in ("PROMPTMARKER", SER, HOST):
            self.assertNotIn(s, text)
        self.assertEqual(os.stat(self.core.records).st_mode & 0o777, 0o600)

    def test_bodies_are_bounded(self):
        self.start(l2_enabled=False)
        conn = http.client.HTTPConnection("127.0.0.1", self.gate.server_address[1], timeout=10)
        conn.putrequest("POST", "/p/reports/api/chat")
        conn.putheader("Content-Length", "999999")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

    def test_admin_api_roles(self):
        self.start()
        ap = self.admin.server_address[1]
        auth_m = {"Authorization": "Bearer " + "m" * 40}
        st, b, _ = self.req("POST", "/v1/source-blocks", {"source": "127.0.0.9", "ttl_seconds": 99999}, auth_m, port=ap)
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(b)["blocked"])
        st, b, _ = self.req("GET", "/v1/check?source=127.0.0.9", port=ap)
        self.assertTrue(json.loads(b)["blocked"])
        self.assertEqual(self.req("DELETE", "/v1/source-blocks?source=127.0.0.9", None, auth_m, port=ap)[0], 403)
        self.assertEqual(self.req("DELETE", "/v1/source-blocks?source=127.0.0.9", None,
                                  {"Authorization": "Bearer " + "a" * 40}, port=ap)[0], 403)
        self.assertEqual(self.req("POST", "/v1/source-blocks", {"source": "127.0.0.9", "ttl_seconds": 60},
                                  {"Authorization": "Bearer wrong"}, port=ap)[0], 401)
        self.assertEqual(self.req("POST", "/v1/source-blocks", {"source": "10.0.0.1", "ttl_seconds": 60}, auth_m, port=ap)[0], 403)
        self.assertEqual(self.req("DELETE", "/v1/source-blocks?source=127.0.0.9", None,
                                  {"Authorization": "Bearer " + "z" * 40}, port=ap)[0], 200)

    def test_admin_verify_then_block_on_one_pooled_client(self):
        # Nashira's backend pools connections: it keeps the socket after a reply unless the reply says
        # "Connection: close". A verify GET followed by a block POST on that pool must both land.
        self.start()
        pool = KeepAlivePool("127.0.0.1", self.admin.server_address[1])
        auth_m = {"Authorization": "Bearer " + "m" * 40}
        try:
            st, verify_hdrs, b = pool.request("GET", "/v1/check?source=127.0.0.8")
            self.assertEqual(st, 200)
            self.assertFalse(json.loads(b)["blocked"])
            st, hdrs, b = pool.request("POST", "/v1/source-blocks", {"source": "127.0.0.8", "ttl_seconds": 900}, auth_m)
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(b)["blocked"])
            for h in (verify_hdrs, hdrs):
                self.assertEqual(h.get("connection", "").lower(), "close")
            st, hdrs, b = pool.request("GET", "/v1/check?source=127.0.0.8")
            self.assertTrue(json.loads(b)["blocked"])
            st, hdrs, _ = pool.request("POST", "/v1/source-blocks", {"source": "127.0.0.8", "ttl_seconds": 60},
                                       {"Authorization": "Bearer wrong"})
            self.assertEqual(st, 401)                                   # error replies close too
            self.assertEqual(hdrs.get("connection", "").lower(), "close")
        finally:
            pool.close()
        self.assertTrue(self.blocks.check("127.0.0.8")["blocked"])

    def test_a_nashira_block_takes_effect_at_the_gate(self):
        self.start(FakeClassifier())
        h = self.signin()
        self.blocks.add("model", "127.0.0.1", 600)
        self.assertEqual(self.req("POST", "/p/reports/api/chat", {"message": "Device inventory for LAB1"}, h)[0], 403)


if __name__ == "__main__":
    unittest.main()
