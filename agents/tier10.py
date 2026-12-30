# agents/tier10.py — DarkWP otonomi: TargetProfile + GoalEngine
import sys, os, json, time
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class AutonomyAgent(Agent):
    name = "AutonomyAgent"
    def followup(self, bus, http):
        # ---- TargetProfile (kalici hedef profili) ----
        prof = {
            "target": getattr(bus, "target", None),
            "ts": time.time(),
            "tech": bus.data.get("tech", []),
            "waf": bus.data.get("waf"),
            "open_ports": bus.data.get("open_ports", []),
            "authenticated": bus.data.get("authenticated", False),
            "findings": len(bus.findings),
            "exploited": sum(1 for f in bus.findings if f.get("exploited")),
            "creds": len(bus.data.get("creds", [])),
            "categories": sorted(set((f.get("category") or "") for f in bus.findings if f.get("category"))),
        }
        path = getattr(bus, "profile_path", None) or "darkwp_profiles.json"
        try:
            data = {}
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            data[str(prof["target"])] = prof
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            bus.log("  [profile] %s kaydedildi" % path)
        except Exception:
            pass

        # ---- GoalEngine ----
        goal = (getattr(bus, "goal", None) or "").strip().lower()
        if not goal: return
        cats = set((f.get("category") or "").lower() for f in bus.findings if f.get("exploited"))
        names = " ".join((f.get("name") or "").lower() for f in bus.findings if f.get("exploited"))
        ok = False; why = ""
        if goal in ("admin_access", "admin"):
            ok = bool(bus.data.get("authenticated")) and (any(("auth" in c or "chain" in c) for c in cats) or "admin" in names)
            why = "authenticated=%s cats=%s" % (bus.data.get("authenticated"), sorted(cats)[:5])
        elif goal in ("data_exfil", "data", "sqli"):
            ok = any(("sqli" in c or "chain" in c) for c in cats) or len(bus.data.get("creds", [])) > 0
            why = "sql_data=%s creds=%d" % (any("sqli" in c for c in cats), len(bus.data.get("creds", [])))
        elif goal in ("rce", "shell"):
            ok = any(k in names for k in ("rce", "command", "cmdi", "exec", "shell"))
            why = "exploited_names=" + names[:80]
        elif goal in ("full", "full_compromise", "takeover", "compromise", "pwn"):
            ok = (bool(bus.data.get("authenticated")) or bool(bus.data.get("wp_shell"))
                  or bool(bus.data.get("wp_creds")) or any(k in names for k in ("rce", "shell", "exec", "cmdi", "takeover")))
            why = "auth=%s shell=%s creds=%d" % (bool(bus.data.get("authenticated")), bool(bus.data.get("wp_shell")), len(bus.data.get("creds", [])))
        else:  # full_coverage / default
            ok = len(bus.findings) > 0 and bool(bus.points)
            why = "findings=%d points=%d" % (len(bus.findings), len(bus.points))
        bus.log("  [GOAL:%s] %s (%s)" % (goal, "ACHIEVED" if ok else "not-yet", why))
        if ok and getattr(bus, "stop_on_goal", False):
            try: dw.STOP_EVENT.set()
            except Exception: pass
