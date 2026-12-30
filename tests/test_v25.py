import os, sys, json, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import darkwp as dw


class _DummyBus:
    def __init__(self):
        self.findings = []
        self.target = "https://example.com"
        self.host = "example.com"
        self.data = {}
        self.logs = []

    def add_finding(self, name, sev, url, detail="", exploited=False, confidence=None,
                    how="", evidence="", category=""):
        self.findings.append({"name": name, "severity": sev, "url": url, "detail": detail,
                              "how": how, "category": category})

    def log(self, *a, **k):
        self.logs.append(" ".join(str(x) for x in a))


class TestWpscanParse(unittest.TestCase):
    def test_wpscan_vuln_to_finding(self):
        ta = dw.ToolAgent()
        bus = _DummyBus()
        ta._wpscan_add(bus, "elementor 3.0", {
            "title": "Elementor XSS",
            "references": {"cve": ["CVE-2024-0001"]},
        })
        self.assertEqual(len(bus.findings), 1)
        f = bus.findings[0]
        self.assertEqual(f["severity"], "High")
        self.assertIn("CVE-2024-0001", f["detail"])
        self.assertIn("wpscan", f["how"])

    def test_wpscan_no_cve_is_medium(self):
        ta = dw.ToolAgent()
        bus = _DummyBus()
        ta._wpscan_add(bus, "pluginx", {"title": "Bilinmeyen sorun"})
        self.assertEqual(bus.findings[0]["severity"], "Medium")

    def test_toolagent_has_methods(self):
        ta = dw.ToolAgent()
        self.assertTrue(callable(getattr(ta, "wpscan", None)))
        self.assertTrue(callable(getattr(ta, "sqlmap", None)))


class TestBrowserEngine(unittest.TestCase):
    def test_playwright_ready(self):
        try:
            be = dw.BrowserEngine(headless=True)
        except Exception as e:
            self.skipTest("BrowserEngine kurulamadi: %r" % (e,))
        try:
            self.assertIn(be.kind, ("playwright", "selenium", "selenium-ff", None))
        finally:
            try:
                if be.kind == "playwright" and be._browser:
                    be._browser.close()
                if getattr(be, "_pw", None):
                    be._pw.stop()
            except Exception:
                pass


class TestPlaywrightEnvHelpers(unittest.TestCase):
    def test_find_chromium_helper_exists(self):
        self.assertTrue(callable(getattr(dw, "_dwp_find_chromium", None)))
        self.assertTrue(callable(getattr(dw, "_dwp_prep_playwright_env", None)))


if __name__ == "__main__":
    unittest.main()


class TestMulticallParse(unittest.TestCase):
    SAMPLE = ("<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
              "<value><struct><member><name>faultCode</name><value><int>403</int></value></member>"
              "<member><name>faultString</name><value><string>Incorrect</string></value></member></struct></value>"
              "<value><struct><member><name>blogid</name><value><string>1</string></value></member>"
              "<member><name>blogName</name><value><string>Blog</string></value></member></struct></value>"
              "</data></array></value></param></params></methodResponse>")

    def test_parse_lists_success(self):
        import agents.tier36 as t36
        r = t36._mc_results(self.SAMPLE)
        self.assertEqual(r, [False, True])

    def test_parse_bad_xml(self):
        import agents.tier36 as t36
        self.assertIsNone(t36._mc_results("<not xml"))


if __name__ == "__main__":
    unittest.main()


class TestPasswordList(unittest.TestCase):
    def test_wordlist_loaded(self):
        import agents.tier36 as t36

        class _B:
            target = "https://www.example.com"
            host = "www.example.com"
            data = {}

        pw = t36._passwords(_B())
        self.assertGreater(len(pw), 1000)
        self.assertIn("123456", pw)
        # site-ozel tahmin one gelmeli
        self.assertEqual(pw[0], "example")


class TestAttemptOrder(unittest.TestCase):
    def test_spray_default(self):
        import agents.tier36 as t36
        out = t36._build_attempts(["u1", "u2"], ["p1", "p2", "p3"], 4, order="spray")
        self.assertEqual(out[:2], [("u1", "p1"), ("u2", "p1")])
        self.assertEqual(len(out), 4)

    def test_user_order(self):
        import agents.tier36 as t36
        out = t36._build_attempts(["u1", "u2"], ["p1", "p2"], 4, order="user")
        self.assertEqual(out, [("u1", "p1"), ("u1", "p2"), ("u2", "p1"), ("u2", "p2")])


class TestWpscanMergeToWp(unittest.TestCase):
    def test_merge(self):
        ta = dw.ToolAgent()
        bus = _DummyBus()
        ta._wp_merge(bus, {
            "version": {"number": "6.6.2"},
            "plugins": {"elementor": {"version": {"number": "3.24.4"}}},
            "users": {"admin": {}},
        })
        wp = bus.data.get("wp")
        self.assertEqual(wp["version"], "6.6.2")
        self.assertEqual(wp["plugins"]["elementor"], "3.24.4")
        self.assertIn("admin", wp["users"])


class TestSqlmapParse(unittest.TestCase):
    SAMPLE = ("sqlmap identified the following injection point(s) with a total of 53 HTTP(s) requests:\n"
              "---\nParameter: id (GET)\n    Type: boolean-based blind\n    Payload: id=1 AND 1=1\n---\n")

    def test_hit(self):
        h = dw._sqlmap_hit(self.SAMPLE)
        self.assertIsNotNone(h)
        self.assertIn("Parameter: id (GET)", h)
        self.assertIn("Type: boolean-based blind", h)

    def test_no_hit(self):
        self.assertIsNone(dw._sqlmap_hit("all tested parameters do not appear to be injectable"))


class TestHttpxParse(unittest.TestCase):
    def test_parse(self):
        out = '{"url":"http://a","status_code":200,"tech":["PHP"]}\nnotjson\n{"url":"http://b"}'
        rows = dw._httpx_parse(out)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["url"], "http://a")

    def test_empty(self):
        self.assertEqual(dw._httpx_parse(""), [])


class TestDalfoxParse(unittest.TestCase):
    def test_parse_skips_meta(self):
        out = '{"meta":{"findings_count":0}}\n{"url":"http://a","payload":"<script>"}'
        rows = dw._dalfox_parse(out)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["payload"], "<script>")

    def test_parse_garbage(self):
        self.assertEqual(dw._dalfox_parse("not json\n\n"), [])
