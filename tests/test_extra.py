import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
import darkwp as dw


def _cfg():
    return {"target": "http://example.com", "threads": 2, "timeout": 5,
            "max_pages": 2, "depth": 1, "max_points": 3,
            "logpath": os.path.join(ROOT, "test_dwp.log"),
            "max_requests": 50, "jitter": 0, "proxy": None, "oob": None,
            "webhook": None, "headers": {}, "qtable": {}, "exclude": None,
            "epss": False, "max_seconds": 0}


class TestAgentBus(unittest.TestCase):
    def _load(self):
        b = dw.Bus(_cfg())
        h = dw.Http(b, 5)
        sup = dw.Supervisor(b, h)
        dw.load_plugins(sup, b)
        return b, sup

    def test_share_emit(self):
        b, sup = self._load()
        if not hasattr(b, "share"):
            self.skipTest("AgentBus yok")
        b.share("k", "v", src="test")
        self.assertIn("v", b.shared("k"))
        if hasattr(b, "emit"):
            b.emit("k", "v2", src="test")
        self.assertIn("v", b.shared("k"))

    def test_plugins_min_count(self):
        b, sup = self._load()
        self.assertGreaterEqual(len(sup.agents), 40)


if __name__ == "__main__":
    unittest.main()
