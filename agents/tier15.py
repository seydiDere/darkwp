# agents/tier15.py — AgentBus (ajanlar arasi iletisim) + CoordinationAgent
import sys
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent

try:
    if not hasattr(dw.Bus, "share"):
        def _share(self, key, val, src=""):
            try:
                with self._lock:
                    sh = self.data.setdefault("shared", {})
                    lst = sh.setdefault(key, [])
                    if val not in lst: lst.append(val)
                    if len(lst) > 200: del lst[:50]
            except Exception: pass
        dw.Bus.share = _share
    if not hasattr(dw.Bus, "shared"):
        dw.Bus.shared = lambda self, key, default=None: (self.data.get("shared", {}).get(key) or default)
except Exception:
    pass


class CoordinationAgent(Agent):
    name = "CoordinationAgent"
    def followup(self, bus, http):
        if bus.data.get("_coord_done"): return
        bus.data["_coord_done"] = True
        try:
            for f in bus.findings:
                if f.get("exploited"): bus.share("exploited", f.get("name"), src=f.get("agent", ""))
                if f.get("category"): bus.share("categories", f.get("category"), src=f.get("agent", ""))
                if f.get("url"):      bus.share("urls", f.get("url"), src=f.get("agent", ""))
            for c in (bus.data.get("creds") or []):
                if c.get("raw"): bus.share("creds", c.get("raw"), src=c.get("source", ""))
            for b in (bus.data.get("backdoors") or []):
                bus.share("backdoors", b, src="PostExploit")
            wp = bus.data.get("wp") or {}
            for u in (wp.get("users") or []): bus.share("wp_users", u)
            for k in (wp.get("plugins") or {}): bus.share("wp_plugins", k)
            if bus.data.get("authenticated"): bus.share("auth", True)
            sh = bus.data.get("shared", {})
            bus.log("\n[A70] CoordinationAgent — paylasilan kara tahta:")
            for k, v in sh.items():
                bus.log("  [coord] %s: %d" % (k, len(v)))
        except Exception:
            pass
