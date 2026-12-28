# agents/tier26.py — Attack Graph (tum bilgiyi tek grafikte toplar, AgentBus'a yayinlar)
import sys, os, json, time
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class KnowledgeGraphAgent(Agent):
    name = "KnowledgeGraphAgent"
    def followup(self, bus, http):
        if bus.data.get("_graph_done"): return
        bus.data["_graph_done"] = True
        try:
            target = getattr(bus, "target", "")
            host = (getattr(bus, "host", None) or "target").replace(":", "_")
            findings = []
            endpoints = {}
            edges = []
            for f in bus.findings:
                fnode = {
                    "name": f.get("name"), "severity": f.get("severity"),
                    "category": f.get("category"), "url": f.get("url"),
                    "agent": f.get("agent"), "exploited": bool(f.get("exploited")),
                    "confidence": f.get("confidence"),
                    "verification": f.get("verification") or [],
                }
                findings.append(fnode)
                u = f.get("url")
                if u:
                    endpoints.setdefault(u, {"url": u, "findings": 0, "exploited": 0})
                    endpoints[u]["findings"] += 1
                    if f.get("exploited"): endpoints[u]["exploited"] += 1
                if f.get("category") and u:
                    edges.append({"from": "cat:" + str(f["category"]), "to": "url:" + str(u)})
            creds = bus.data.get("creds") or []
            backdoors = bus.data.get("backdoors") or []
            wp = bus.data.get("wp") or {}
            graph = {
                "target": target,
                "generated": time.time(),
                "findings": findings,
                "endpoints": list(endpoints.values()),
                "creds": creds,
                "backdoors": backdoors,
                "wp": {"version": wp.get("version"), "users": wp.get("users"),
                       "plugins": wp.get("plugins"), "themes": wp.get("themes")},
                "sensitive": bus.data.get("sensitive", {}),
                "edges": edges,
            }
            path = os.path.join(os.getcwd(), "attack_graph_%s.json" % host)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(graph, fh, ensure_ascii=False, indent=2)
            try: os.chmod(path, 0o600)
            except Exception: pass
            bus.log("  [graph] %s -> findings=%d endpoints=%d creds=%d backdoors=%d" % (
                os.path.basename(path), len(findings), len(endpoints), len(creds), len(backdoors)))
            try: bus.share("attack_graph", os.path.basename(path))
            except Exception: pass
            try: bus.emit("graph_ready", {"path": path, "findings": len(findings)})
            except Exception: pass
        except Exception:
            pass
