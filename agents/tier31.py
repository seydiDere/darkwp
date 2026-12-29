# agents/tier31.py — Otomatik proxy havuzu (DARKWP_AUTO_PROXY=1 / engine proxy_auto: true)
# 429/ban gorulunce dogrulanmis proxy'lere gecer; havuz bosalinca arka planda kendini yeniler.
import sys, os, time, threading

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
try:
    import proxy_auto as pa
except Exception:
    pa = None


def _auto_wanted():
    try:
        if str(os.environ.get("DARKWP_AUTO_PROXY", "")).lower() in ("1", "true", "yes", "on"):
            return True
        if "--proxy-auto" in sys.argv:
            return True
    except Exception:
        pass
    return False


class AutoProxyPool:
    def __init__(self, ttl=3600, min_keep=3, target=None):
        self.ttl = ttl
        self.min_keep = min_keep
        self.target = target
        self._lock = threading.Lock()
        self._good = []
        self._i = 0
        self._last = None
        self._refreshing = False
        self._load()

    def _load(self):
        try:
            if pa is None:
                return
            if self.target:
                return
            good = pa.load_cache(self.ttl)
            if good:
                with self._lock:
                    self._good = [g["p"] for g in good if isinstance(g, dict) and g.get("p")]
        except Exception:
            pass

    def count(self):
        with self._lock:
            return len(self._good)

    def next(self):
        need = False
        p = None
        with self._lock:
            if not self._good:
                need = True
            else:
                host = self._good[self._i % len(self._good)]
                self._last = host
                self._i += 1
                p = "http://" + host
        if need:
            self.kick()
        return p

    def mark_bad(self):
        low = False
        with self._lock:
            last = getattr(self, "_last", None)
            if last and last in self._good:
                try:
                    self._good.remove(last)
                except Exception:
                    pass
            self._last = None
            low = len(self._good) < self.min_keep
        if low:
            self.kick()

    def kick(self):
        with self._lock:
            if self._refreshing:
                return
            self._refreshing = True

        def run():
            try:
                self._refresh_now()
            finally:
                with self._lock:
                    self._refreshing = False
        try:
            threading.Thread(target=run, daemon=True).start()
        except Exception:
            with self._lock:
                self._refreshing = False

    def _refresh_now(self):
        try:
            if pa is None:
                return
            cands = []
            try:
                cached = pa.load_cache(10 ** 9)
                cands = [g["p"] for g in cached if isinstance(g, dict) and g.get("p")]
            except Exception:
                cands = []
            if not cands:
                cands = pa.fetch_candidates(limit_per=300, verbose=False)
            good = pa.validate(cands, workers=40, timeout=6, max_check=150, verbose=False, url=self.target)
            if good:
                if not self.target:
                    pa.save(good)
                with self._lock:
                    self._good = [g["p"] for g in good]
                    self._i = 0
        except Exception:
            pass

    def wait_ready(self, timeout=20):
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.count() > 0:
                return True
            with self._lock:
                busy = self._refreshing
            if not busy:
                return self.count() > 0
            time.sleep(0.4)
        return self.count() > 0


def _install():
    try:
        if getattr(dw.Http, "_dwp_proxyauto", False):
            return
        _orig_rot = dw.Http._rotate_proxy

        def _rotate(self):
            try:
                if getattr(self.bus, "proxy_pool", None) is None and _auto_wanted():
                    pool = getattr(self.bus, "_auto_pool", None)
                    if pool is None:
                        pool = AutoProxyPool(target=getattr(self.bus, "target", None))
                        self.bus._auto_pool = pool
                        pool.kick()
                    pool.wait_ready(25)
                    self.bus.proxy_pool = pool
                    try:
                        self.bus.log(" [proxy-auto] %d proxy hazir" % pool.count())
                    except Exception:
                        pass
            except Exception:
                pass
            return _orig_rot(self)

        dw.Http._rotate_proxy = _rotate
        dw.Http._dwp_proxyauto = True
    except Exception:
        pass


_install()


class AutoProxyAgent(dw.Agent):
    name = "AutoProxyAgent"

    def discover(self, bus, http):
        try:
            if getattr(bus, "_auto_pool", None) is not None:
                return
            if not _auto_wanted():
                return
            pool = AutoProxyPool(target=getattr(bus, "target", None))
            bus._auto_pool = pool
            pool.kick()
            try:
                bus.log(" [proxy-auto] havuz isitiliyor (429/ban gelince devreye girer)")
            except Exception:
                pass
        except Exception:
            pass
