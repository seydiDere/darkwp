# agents/tier6.py — DarkWP otonomi: auth sonrasi yeniden crawl (D-2)
import sys
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _find_agent(bus, name):
    for a in getattr(bus, "_supervisor_agents", []):
        if getattr(a, "name", "") == name:
            return type(a)
    return getattr(dw, name, None)


class AuthCrawlAgent(Agent):
    name = "AuthCrawlAgent"
    def followup(self, bus, http):
        if not bus.data.get("authenticated"): return
        if bus.data.get("_auth_crawled"): return
        bus.data["_auth_crawled"] = True
        bus.log("\n[A53] AuthCrawlAgent (oturumlu yeniden crawl)")
        before = len(bus.links)
        for clsname in ("CrawlAgent", "JSAnalyzerAgent", "OpenAPIAgent", "ParamMinerAgent"):
            if bus.stopping(): break
            cls = _find_agent(bus, clsname)
            if cls is None: continue
            try: cls().discover(bus, http)
            except Exception as e:
                try: bus.log_error("authcrawl:" + clsname, e)
                except Exception: pass
        bus.log("  [authcrawl] %d yeni link, oturumlu kesif bitti" % max(0, len(bus.links) - before))
