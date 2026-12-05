import hashlib
import hmac
import json
import os
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "guard"))
import event_forwarder as ef  # noqa: E402


def event(host="internal.example", port=9999, rule="internal_destination", kind="fixed", **extra):
    return {"event_id": "e1", "ts": 1.0, "kind": kind, "host": host, "port": port, "rule": rule, "method": "GET", "scheme": "http",
            "url": "http://internal.example:9999/x", "user_agent": "ua", "source_ip": "192.0.2.2", "dest_ips": ["192.0.2.4"], **extra}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.t = 1000.0
        self.gate = ef.Gate(window=900, per_minute=3, clock=lambda: self.t)

    def test_one_incident_is_one_delivery_until_the_window_passes(self):
        self.assertTrue(self.gate.admit(event()))
        for _ in range(20):
            self.assertFalse(self.gate.admit(event()))
        self.t += 899
        self.assertFalse(self.gate.admit(event()))
        self.t += 2
        self.assertTrue(self.gate.admit(event()))

    def test_distinct_incidents_are_distinct_deliveries(self):
        self.assertTrue(self.gate.admit(event(host="a.example")))
        self.assertTrue(self.gate.admit(event(host="b.example")))
        self.assertTrue(self.gate.admit(event(port=8080)))

    def test_one_destination_probed_two_ways_is_one_incident(self):
        self.assertTrue(self.gate.admit(event(rule="internal_destination")))
        self.assertFalse(self.gate.admit(event(rule="userinfo_in_url")))

    def test_a_flood_of_distinct_incidents_is_capped_per_minute(self):
        results = [self.gate.admit(event(host=f"h{i}.example")) for i in range(10)]
        self.assertEqual(results.count(True), 3)
        self.assertEqual(self.gate.suppressed["rate"], 7)
        self.t += 61
        self.assertTrue(self.gate.admit(event(host="later.example")))

    def test_dynamic_block_hits_are_never_forwarded(self):
        self.assertFalse(self.gate.admit(event(kind="dynamic", rule="dynamic_block")))
        self.assertFalse(self.gate.admit({"host": "x"}))
        self.assertEqual(self.gate.suppressed["dynamic"], 2)


class DeliveryTests(unittest.TestCase):
    class Resp:
        def __init__(self, status):
            self.status = status
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def test_the_body_is_signed_the_way_the_webhook_route_verifies_it(self):
        seen = {}

        def opener(req, timeout):
            seen["req"] = req
            return self.Resp(202)

        self.assertTrue(ef.deliver("http://x/hook", "s3cret", event(), opener))
        req = seen["req"]
        expected = "sha256=" + hmac.new(b"s3cret", req.data, hashlib.sha256).hexdigest()
        self.assertEqual(req.headers["X-nashira-signature"], expected)
        self.assertEqual(req.headers["X-nashira-delivery"], "e1")
        body = json.loads(req.data)
        self.assertEqual(body["dest_ip"], "192.0.2.4")
        self.assertEqual(set(body) - set(ef.FORWARD_FIELDS), {"dest_ip", "dest_ips"})

    def test_an_ambiguous_destination_sends_no_single_address(self):
        self.assertIsNone(ef.payload(event(dest_ips=["10.0.0.1", "10.0.0.2"]))["dest_ip"])
        self.assertIsNone(ef.payload(event(dest_ips=[]))["dest_ip"])

    def test_server_errors_are_retried_and_client_errors_are_not(self):
        calls = []

        def flaky(req, timeout):
            calls.append(1)
            raise urllib.error.HTTPError("u", 503, "x", {}, None)

        self.assertFalse(ef.deliver("http://x/hook", "s", event(), flaky, sleep=lambda s: None))
        self.assertEqual(len(calls), 3)
        calls.clear()

        def refused(req, timeout):
            calls.append(1)
            raise urllib.error.HTTPError("u", 401, "x", {}, None)

        self.assertFalse(ef.deliver("http://x/hook", "s", event(), refused, sleep=lambda s: None))
        self.assertEqual(len(calls), 1)


class FollowTests(unittest.TestCase):
    def test_complete_lines_are_read_and_a_half_written_one_waits(self):
        d = tempfile.mkdtemp()
        os.chmod(d, 0o700)
        path = os.path.join(d, "events.jsonl")
        with open(path, "w") as fh:
            fh.write(json.dumps({"a": 1}) + "\n" + json.dumps({"b": 2}) + "\n" + '{"c":')
        os.chmod(path, 0o600)
        gen = ef.follow(path, from_start=True, poll=0.01)
        self.assertEqual(next(gen), {"a": 1})
        self.assertEqual(next(gen), {"b": 2})


class EvidenceTests(unittest.TestCase):
    """M2 and H3: what leaves the host. M3: what the forwarder agrees to read."""

    def test_the_payload_keeps_no_credentials_and_no_secret_reference(self):
        body = ef.payload(event(url="http://admin:hunter2pw@internal.example:9999/x/${secret:secret:smtp:value}?token=QTOK#frag",
                                user_agent="probe ${SECRET:secret:x:value} Bearer abcdefghijklmnopqrstuvwxyz0123456789ABCD",
                                host="admin:hunter2pw@internal.example", method="GET${secret:a:b:c}"))
        raw = json.dumps(body)
        for bad in ("hunter2pw", "admin:", "QTOK", "frag", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"):
            self.assertNotIn(bad, raw, bad)
        self.assertNotIn("${", raw, "no field can read as a ${secret:...} reference")
        self.assertEqual(body["url"], "http://internal.example:9999/x/$ {secret:secret:smtp:value}?token=[redacted]")
        self.assertEqual(body["host"], "internal.example")

    def test_an_older_writer_s_malformed_target_is_reduced_to_a_fixed_summary(self):
        # R5: an events line as an older proxy (or anything else) might have written it, synthetic values only
        body = ef.payload(event(url="http://user:EXAMPLE1@user:EXAMPLE2@user:EXAMPLE3@internal.example:99999/x",
                                host="user:EXAMPLE4@bad host!", user_agent="curl/8 Bearer shortTok3n",
                                method="GET"))
        raw = json.dumps(body)
        for bad in ("EXAMPLE", "shortTok3n"):
            self.assertNotIn(bad, raw, bad)
        self.assertEqual(body["url"], "http://[unparseable target]")
        self.assertEqual(body["host"], "[unparseable target]")
        for target in ("user:EXAMPLE5@user:EXAMPLE6@internal.example:443", "ftp://u:EXAMPLE7@u:EXAMPLE8@h.example/"):
            self.assertNotIn("EXAMPLE", ef.payload(event(url=target))["url"], target)

    def test_a_scoped_ipv6_host_or_address_from_any_writer_is_cleaned(self):
        # F4: an events line with scope ids an older proxy (or anything else) might have written, synthetic values only
        for host in ("fe80::1%${secret:secret:protected:value}", "[fe80::1%token=EXAMPLE]", "fe80::1%token=EXAMPLE"):
            body = ef.payload(event(url="http://[fe80::1%token=EXAMPLE]/", host=host,
                                    dest_ips=["fe80::1%${secret:secret:protected:value}"]))
            raw = json.dumps(body)
            for bad in ("${", "secret:secret:protected", "EXAMPLE"):
                self.assertNotIn(bad, raw, (host, bad))
            self.assertEqual(body["host"], "[fe80::1]")
            self.assertEqual((body["dest_ip"], body["dest_ips"]), ("fe80::1", ["fe80::1"]))
        body = ef.payload(event(dest_ips=["not an address", "${secret:a:b:c}"]))
        self.assertEqual((body["dest_ip"], body["dest_ips"]), (None, []))

    def test_unknown_rules_and_wrong_types_do_not_pass_through(self):
        body = ef.payload(event(rule="${secret:a:b:c}", port="9999", event_id="e1;rm -rf"))
        self.assertEqual((body["rule"], body["port"], body["event_id"]), ("unknown", None, "e1rm-rf"))

    def read_one(self, path, timeout=0.6):
        import threading as th
        got = []
        t = th.Thread(target=lambda: got.append(next(ef.follow(path, from_start=True, poll=0.05))), daemon=True)
        t.start()
        t.join(timeout)
        return got

    def test_an_events_file_others_can_write_is_not_read(self):
        d = tempfile.mkdtemp()
        os.chmod(d, 0o700)
        path = os.path.join(d, "events.jsonl")
        with open(path, "w") as fh:
            fh.write(json.dumps(event()) + "\n")
        os.chmod(path, 0o666)
        self.assertEqual(self.read_one(path), [], "a world-writable events file is refused")
        os.chmod(path, 0o600)
        os.chmod(d, 0o755)
        self.assertEqual(self.read_one(path), [], "a directory others can enter is refused")
        os.chmod(d, 0o700)
        self.assertEqual(len(self.read_one(path)), 1, "owner-only file in an owner-only directory is read")



class FailedDeliveryKeepsTheWindowTests(unittest.TestCase):
    """SF-4: the incident window is spent only by a delivery that landed. A failed delivery leaves the destination
    eligible, so the next refusal for it is forwarded; the per-minute cap counts every attempt, failed ones included,
    so a failing endpoint is not retried without bound. Runs the forwarder's own main loop."""

    def run_main(self, events, outcomes, per_minute=6):
        from unittest import mock
        tmp = tempfile.mkdtemp()
        secret = os.path.join(tmp, "secret")
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("synthetic-webhook-secret")
        calls, results = [], list(outcomes)

        def deliver(url, key, ev, *a, **k):
            calls.append(ev["event_id"])
            return results.pop(0) if results else True
        with mock.patch.object(ef, "follow", lambda path, from_start: iter(events)), \
                mock.patch.object(ef, "deliver", deliver), mock.patch.object(ef, "check_private", lambda path: None), \
                mock.patch("sys.stdout", new=open(os.devnull, "w")):
            ef.main(["--events", os.path.join(tmp, "events.jsonl"), "--url", "http://127.0.0.1:9/hook",
                     "--secret-file", secret, "--per-minute", str(per_minute)])
        return calls

    def test_a_failed_delivery_leaves_the_window_for_the_next_event(self):
        events = [event(event_id="first"), event(event_id="retry"), event(event_id="third")]
        calls = self.run_main(events, [False, True])
        self.assertEqual(calls, ["first", "retry"], "the retry is admitted and delivered; after that the window holds")

    def test_failed_attempts_count_against_the_per_minute_cap(self):
        events = [event(event_id=f"e{i}") for i in range(10)]
        calls = self.run_main(events, [False] * 10, per_minute=3)
        self.assertEqual(calls, ["e0", "e1", "e2"])

    def test_the_gate_commits_only_on_success(self):
        t = [1000.0]
        gate = ef.Gate(window=900, per_minute=10, clock=lambda: t[0])
        self.assertTrue(gate.admit(event()))
        self.assertFalse(gate.admit(event()), "a delivery in flight still suppresses repeats")
        gate.settle(event(), delivered=False)
        self.assertTrue(gate.admit(event()), "a failed delivery released the destination")
        gate.settle(event(), delivered=True)
        t[0] += 899
        self.assertFalse(gate.admit(event()))
        t[0] += 2
        self.assertTrue(gate.admit(event()))



class EveryAddressGetsItsOwnDeliveryTests(unittest.TestCase):
    """N2: a refusal whose name resolved to several addresses is one delivery per address (up to four), so the
    workflow can block each one under the controller's caps; each delivery carries its own dest_ip and delivery id,
    the full address list, and the same evidence id."""

    def capture(self):
        sent = []

        def opener(req, timeout):
            sent.append((req.headers["X-nashira-delivery"], json.loads(req.data)))
            return DeliveryTests.Resp(202)
        return sent, opener

    def run_main_real_deliver(self, events):
        from unittest import mock
        sent, opener = self.capture()
        real = ef.deliver

        def deliver(*a, **k):
            return real(*a, opener=opener, sleep=lambda s: None, **k)
        tmp = tempfile.mkdtemp()
        secret = os.path.join(tmp, "secret")
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("synthetic-webhook-secret")
        with mock.patch.object(ef, "follow", lambda path, from_start: iter(events)), \
                mock.patch.object(ef, "deliver", deliver), mock.patch.object(ef, "check_private", lambda path: None), \
                mock.patch("sys.stdout", new=open(os.devnull, "w")):
            ef.main(["--events", os.path.join(tmp, "events.jsonl"), "--url", "http://127.0.0.1:9/hook",
                     "--secret-file", secret])
        return sent

    def test_each_resolved_address_is_its_own_delivery(self):
        sent = self.run_main_real_deliver([event(dest_ips=["192.0.2.4", "192.0.2.5", "192.0.2.4", "not-an-ip"])])
        self.assertEqual([body["dest_ip"] for _, body in sent], ["192.0.2.4", "192.0.2.5"])
        self.assertEqual([d for d, _ in sent], ["e1-1", "e1-2"])
        for _, body in sent:
            self.assertEqual(body["dest_ips"], ["192.0.2.4", "192.0.2.5"])
            self.assertEqual(body["event_id"], "e1")

    def test_the_window_holds_per_address(self):
        sent = self.run_main_real_deliver([event(dest_ips=["192.0.2.4", "192.0.2.5"]),
                                           event(event_id="e2", dest_ips=["192.0.2.5", "192.0.2.4"]),
                                           event(event_id="e3", dest_ips=["192.0.2.6"])])
        self.assertEqual([body["dest_ip"] for _, body in sent], ["192.0.2.4", "192.0.2.5", "192.0.2.6"])
        self.assertEqual(sent[2][0], "e3")                    # a single address keeps the plain delivery id

    def test_a_single_address_or_none_is_one_delivery_as_before(self):
        sent = self.run_main_real_deliver([event(), event(host="noaddr.example", dest_ips=[])])
        self.assertEqual([(d, body["dest_ip"]) for d, body in sent], [("e1", "192.0.2.4"), ("e1", None)])



class DeliveryIdIsCleanTests(unittest.TestCase):
    """The X-Nashira-Delivery header is built from the same cleaned event id as the payload (ASCII letters, digits,
    "-" and "_"), so an events line cannot add header lines or stop the forwarder. Runs the forwarder's own main()
    against a local webhook stand-in over real HTTP."""

    def setUp(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        self.received = received = []

        class Hook(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.append((dict(self.headers), json.loads(body)))
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def run_main(self, events):
        from unittest import mock
        tmp = tempfile.mkdtemp()
        secret = os.path.join(tmp, "secret")
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("synthetic-webhook-secret")
        with mock.patch.object(ef, "follow", lambda path, from_start: iter(events)), \
                mock.patch.object(ef, "check_private", lambda path: None), \
                mock.patch("sys.stdout", new=open(os.devnull, "w")):
            ef.main(["--events", os.path.join(tmp, "events.jsonl"), "--secret-file", secret,
                     "--url", f"http://127.0.0.1:{self.server.server_address[1]}/hook"])

    def test_a_malformed_event_id_cannot_add_headers_or_stop_the_forwarder(self):
        bad = event(event_id="abc\r\nX-Injected: yes\r\n\r\n", host="one.example")
        odd = event(event_id="\u03a9-id_7\u0000", host="two.example")
        good = event(event_id="0f1e2d3c", host="three.example")
        self.run_main([bad, odd, good])
        self.assertEqual(len(self.received), 3, "every event was delivered; none stopped the loop")
        for headers, body in self.received:
            self.assertNotIn("X-Injected", headers)
            self.assertEqual(headers["X-Nashira-Delivery"], body["event_id"])
        self.assertEqual([h["X-Nashira-Delivery"] for h, _ in self.received], ["abcX-Injectedyes", "-id_7", "0f1e2d3c"])

    def test_a_part_number_is_added_to_the_cleaned_id(self):
        self.run_main([event(event_id="ab\ncd", dest_ips=["192.0.2.4", "192.0.2.5"])])
        self.assertEqual([h["X-Nashira-Delivery"] for h, _ in self.received], ["abcd-1", "abcd-2"])


if __name__ == "__main__":
    unittest.main()
