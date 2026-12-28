# agents/tier11.py — DarkWP otonomi: AdaptivePlanner
import sys
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class AdaptivePlannerAgent(Agent):
    name = "AdaptivePlannerAgent"
    def followup(self, bus, http):
        if bus.data.get("_planner_done"): return
        bus.data["_planner_done"] = True
        tech = [str(t).lower() for t in (bus.data.get("tech") or [])]
        waf = bus.data.get("waf")
        ports = set(bus.data.get("open_ports") or [])
        authed = bus.data.get("authenticated")
        tasks = []
        if waf: tasks.append(("stealth", "medium"))
        if any("wordpress" in t for t in tech): tasks.append(("wp_deep", "high"))
        if 3306 in ports: tasks.append(("mysql_attack", "high"))
        if 6379 in ports: tasks.append(("redis_chain", "high"))
        if 9200 in ports: tasks.append(("es_chain", "high"))
        if bus.login_forms and not authed: tasks.append(("auth_retry", "critical"))
        if any("sql" in (f.get("category") or "").lower() for f in bus.findings): tasks.append(("sqli_chain", "critical"))
        if len(bus.points) < 10: tasks.append(("deep_crawl", "high"))
        if not any(f.get("exploited") for f in bus.findings): tasks.append(("fallback_scan", "medium"))
        bus.log("\n[A56] AdaptivePlannerAgent")
        bus.log("  [PLAN] " + (", ".join("%s:%s" % (n, p) for n, p in tasks) or "ek gorev yok"))
        _ORD = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        tasks = sorted(tasks, key=lambda t: _ORD.get(t[1], 9))
        for name, prio in tasks:
            if bus.stopping(): break
            try:
                if name == "auth_retry":
                    a = getattr(dw, "AuthAgent", None)
                    if a and bus.login_forms:
                        lf = bus.login_forms[0]
                        a().exploit({"type": "auth", "url": lf["url"], "form": lf, "score": 7}, bus, http)
                elif name == "wp_deep":
                    a = getattr(dw, "WPAgent", None)
                    if a: a().discover(bus, http)
                elif name in ("redis_chain", "es_chain"):
                    a = getattr(dw, "ChainAgent", None)
                    if a: a().followup(bus, http)
                elif name == "deep_crawl":
                    a = getattr(dw, "CrawlAgent", None)
                    if a: a().discover(bus, http)
                elif name == "fallback_scan":
                    a = getattr(dw, "FileAgent", None)
                    if a: a().discover(bus, http)
            except Exception as e:
                try: bus.log_error("planner:" + name, e)
                except Exception: pass
        bus.log("  [PLAN] uygulandi")
