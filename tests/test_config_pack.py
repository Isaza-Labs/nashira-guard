"""The Nashira config pack (nashira/) and the example configs (config/) stay in step with the code and each other."""
import json
import os
import re
import unittest

from helpers import HERE

ROOT = os.path.dirname(HERE)
PACK = os.path.join(ROOT, "nashira")
WF = os.path.join(PACK, "workflows")


def load(*p):
    return json.load(open(os.path.join(ROOT, *p)))


def nodes(name):
    return {n["id"]: n for n in load("nashira", "workflows", name)["nodes"]}


def source(name):
    return open(os.path.join(ROOT, "guard", name)).read()


def code_default(src, key):
    m = re.search(r'\.get\("%s", ([^)]+)\)' % re.escape(key), src)
    return None if m is None else eval(m.group(1), {})   # literals only: numbers and "8 * 3600"


class ConfigPack(unittest.TestCase):
    def test_instruction_files_match_the_workflows(self):
        for wf, txt in (("guard-screen.json", "guard-screen.txt"), ("guard-session-watch.json", "session-watch.txt")):
            ins = nodes(wf)["classify"]["config_overrides"]["instruction"]
            self.assertEqual(open(os.path.join(PACK, "instructions", txt)).read().rstrip("\n"), ins, txt)

    def test_thresholds_match_the_workflows(self):
        t = load("nashira", "thresholds.json")["workflows"]
        for wf in ("guard-screen.json", "guard-session-watch.json"):
            n = nodes(wf)
            e = [x for x in load("nashira", "workflows", wf)["edges"] if x["target"] == "block"][0]["condition"]
            self.assertIn(f'>= {t["block_when"]["min_confidence"]}', e)
            self.assertIn(f'== "{t["block_when"]["label"]}"', e)
            self.assertEqual(n["block"]["config_overrides"]["body"]["ttl_seconds"], t["model_block_ttl_seconds"])
            self.assertEqual(n["escalate"]["config_overrides"]["payload"]["ttl_seconds"], t["approval_extension_ttl_seconds"])
            self.assertEqual(n["escalate"]["config_overrides"]["ttl_seconds"], t["approval_offer_ttl_seconds"])
            c = n["classify"]["config_overrides"]
            self.assertEqual(c["labels"], t["classify_labels"])
            self.assertLessEqual(len(c["evidence"]), t["classify_limits"]["max_evidence_fields"])
            self.assertLessEqual(len(c["instruction"]), t["classify_limits"]["max_instruction_chars"])
            posts = [x for x in n.values() if x["config_overrides"].get("method") == "POST"]
            self.assertEqual(len(posts), t["block_call_attempts"], wf)

    def test_thresholds_match_the_guard_defaults(self):
        t = load("nashira", "thresholds.json")
        g, sw = source("inline_guard.py"), source("session_watch.py")
        for k, v in t["guard"].items():
            if k == "caps":
                for ck, cv in v.items():
                    self.assertEqual(code_default(g, ck), cv, ck)
            else:
                self.assertEqual(code_default(g, k), v, k)
        for k, v in t["session_watch"].items():
            self.assertEqual(code_default(sw, k), v, k)

    def test_example_configs_carry_every_required_key(self):
        g, sw = load("config", "guard.example.json"), load("config", "session-watch.example.json")
        for k in set(re.findall(r'cfg\["([a-z_]+)"\]', source("inline_guard.py"))) - {"honey_values"}:
            self.assertIn(k, g, k)
        for k in set(re.findall(r'cfg\["([a-z_]+)"\]', source("session_watch.py"))):
            self.assertIn(k, sw, k)
        self.assertEqual(g["mode"], "enforce")
        self.assertFalse(g["honey_enabled"])

    def test_env_example_holds_placeholders_only(self):
        for line in open(os.path.join(PACK, ".env.example")):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            k, v = line.split("=", 1)
            if k.startswith("SECRET_"):
                self.assertRegex(v, r"\A[a-z-]+\Z", k)                  # a secret's NAME in Nashira's store
            else:
                self.assertRegex(v, r"\A<[^<>]+>\Z", k)

    def test_workflows_hold_placeholders_not_deployment_values(self):
        for name in os.listdir(WF):
            text = open(os.path.join(WF, name)).read()
            for v in re.findall(r'"(?:url|to|provider|on_approve_trigger_id)": "([^"]*)"', text):
                self.assertRegex(v, r"\A__[A-Z_]+__", (name, v))
            for ref in re.findall(r"\$\{secret:([^}]*)\}", text):
                self.assertRegex(ref, r"\Asecret:gate-(model|approved)-token:value\Z", name)


if __name__ == "__main__":
    unittest.main()
