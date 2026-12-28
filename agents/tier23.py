# agents/tier23.py — MobileApi (JSON endpoint kesfi) + NotifyAgent (Termux bildirimi)
import sys, re, json, shutil, subprocess
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class MobileApiAgent(Agent):
    name = "MobileApiAgent"
    PATHS = ("/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/graphql",
             "/swagger.json", "/openapi.json", "/api-docs", "/swagger/v1/swagger.json")
    def discover(self, bus, http):
        base = (bus.target or "").split("?")[0].split("#")[0].rstrip("/")
        for p in self.PATHS:
            if getattr(bus, "stopping", None) and bus.stopping(): break
            try:
                r = http.request(base + p, timeout=12)
                if not r or r.status_code != 200: continue
                ct = ""
                try: ct = (r.headers.get("content-type") or "").lower()
                except Exception: pass
                body = (r.text or "").lstrip()
                if "json" in ct or body[:1] in ("{", "["):
                    url = base + p
                    try:
                        if hasattr(bus, "add_link"): bus.add_link(url)
                        elif url not in bus.links: bus.links.add(url)
                    except Exception: pass
                    bus.add_finding("API endpoint (JSON)", "Low", url,
                        detail="content-type=%s" % (ct or "?"), category="API")
            except Exception:
                pass


class NotifyAgent(Agent):
    name = "NotifyAgent"
    def followup(self, bus, http):
        if bus.data.get("_notify_done"): return
        bus.data["_notify_done"] = True
        try:
            cnt = len(bus.findings)
            exp = sum(1 for f in bus.findings if f.get("exploited"))
            risk = min(100, sum(dw.SCORE.get(f.get("severity", ""), 0) for f in bus.findings))
            tgt = str(getattr(bus, "target", ""))
            exe = shutil.which("termux-notification")
            if exe:
                subprocess.run([exe, "--title", "DarkWP: %s" % tgt,
                                "--content", "Bulgu:%d Sizma:%d Risk:%d" % (cnt, exp, risk)],
                               timeout=6)
            vib = shutil.which("termux-vibrate")
            if vib and exp:
                subprocess.run([vib, "-d", "300"], timeout=4)
        except Exception:
            pass
