import os, sys, json, unittest, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import darkwp as dw


def _cfg(target="http://example.com"):
    return {"target": target, "threads": 2, "timeout": 5, "max_pages": 2, "depth": 1,
            "max_points": 3, "logpath": os.path.join(ROOT, "test_dwp.log"),
            "max_requests": 50, "jitter": 0, "proxy": None, "oob": None,
            "webhook": None, "headers": {}, "qtable": {}, "exclude": None,
            "epss": False, "max_seconds": 0}


class TestHelpers(unittest.TestCase):
    def test_mask_secrets(self):
        s = dw.mask_secrets("DB_USER=root DB_PASS=toor API_KEY=secret123")
        self.assertIn("REDACTED", s)
        self.assertNotIn("toor", s)

    def test_to_jsonable(self):
        v = dw._to_jsonable({"a": {1, 2}, "b": 3})
        self.assertEqual(v["a"], [1, 2])
        json.dumps(v)

    def test_ratio(self):
        self.assertGreater(dw.ratio("abc", "abc"), 0.99)

    def test_resp_json(self):
        r = dw.Resp(200, '{"a": 1}', {}, "http://x", [])
        self.assertEqual(r.json(), {"a": 1})


class TestBus(unittest.TestCase):
    def test_bus_in_scope(self):
        b = dw.Bus(_cfg())
        self.assertTrue(b.in_scope("http://example.com/a"))
        self.assertFalse(b.in_scope("http://other.com/a"))

    def test_state_dict_cookies_key(self):
        b = dw.Bus(_cfg())
        st = dw._state_dict(b)
        self.assertIn("cookies", st["data"])
        self.assertIn("data", st)

    def test_add_finding_verification_confidence(self):
        b = dw.Bus(_cfg())
        f = b.add_finding("Test", "High", "http://example.com/x", verification=["a", "b"])
        self.assertEqual(f.get("confidence"), "kesin")
        self.assertEqual(len(f.get("verification")), 2)


class TestPlugins(unittest.TestCase):
    def test_plugins_load(self):
        b = dw.Bus(_cfg())
        h = dw.Http(b, 5)
        sup = dw.Supervisor(b, h)
        dw.load_plugins(sup, b)
        self.assertGreaterEqual(len(sup.agents), 30)


class TestCLI(unittest.TestCase):
    def test_selftest(self):
        r = subprocess.run([sys.executable, "darkwp.py", "--selftest"],
                           cwd=ROOT, capture_output=True, text=True, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        self.assertIn("SELFTEST", out)
        self.assertIn("PASS", out)


if __name__ == "__main__":
    unittest.main()
