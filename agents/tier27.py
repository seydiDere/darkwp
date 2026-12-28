# agents/tier27.py — WP guncellik kontrolu (core + plugin) + HackerTarget subdomain
import sys, re, json
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _vt(v):
    try: return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])
    except Exception: return (0,)


def _lt(a, b):
    va, vb = _vt(a), _vt(b)
    a = va + (0,) * (3 - len(va)); b = vb + (0,) * (3 - len(vb))
    return a < b


class WPUpdateCheckAgent(Agent):
    name = "WPUpdateCheckAgent"
    def followup(self, bus, http):
        if bus.data.get("_wp_update_done"): return
        bus.data["_wp_update_done"] = True
        wp = bus.data.get("wp") or {}
        if not wp: return
        try:
            r = http.request("https://api.wordpress.org/core/version-check/1.7/", timeout=12, anon=True)
            if r and r.status_code == 200 and r.text:
                d = json.loads(r.text)
                latest = None
                if isinstance(d, dict) and d.get("offers"):
                    latest = d["offers"][0].get("current") or d["offers"][0].get("version")
                cur = wp.get("version")
                if latest and cur and cur not in ("?", "") and _lt(cur, latest):
                    bus.add_finding("WordPress core guncel degil", "Medium", getattr(bus, "target", ""),
                        detail="v%s -> v%s" % (cur, latest),
                        evidence="api.wordpress.org guncel=%s" % latest,
                        exploited=False, confidence="kesin", how="resmi update API",
                        category="WP-Update", verification=["version_check"])
        except Exception:
            pass
        plugins = wp.get("plugins") or {}
        for slug, ver in list(plugins.items())[:15]:
            try:
                r = http.request(
                    "https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=" + str(slug),
                    timeout=10, anon=True)
                if not r or r.status_code != 200 or not r.text: continue
                d = json.loads(r.text)
                if not isinstance(d, dict): continue
                latest = d.get("version")
                if latest and ver and str(ver) not in ("?", "") and _lt(ver, latest):
                    bus.add_finding("WP eklenti guncel degil: %s" % slug, "Medium", getattr(bus, "target", ""),
                        detail="v%s -> v%s" % (ver, latest),
                        evidence="api.wordpress.org latest=%s" % latest,
                        exploited=False, confidence="kesin", how="resmi plugin API",
                        category="WP-Update", verification=["version_check"])
            except Exception:
                pass


class SubdomainExtraAgent(Agent):
    name = "SubdomainExtraAgent"
    def discover(self, bus, http):
        host = getattr(bus, "domain", None) or getattr(bus, "host", None)
        if not host: return
        try:
            r = http.request("https://api.hackertarget.com/hostsearch/?q=" + str(host), timeout=15, anon=True)
            if not r or r.status_code != 200 or not r.text: return
            found = set()
            for line in r.text.splitlines()[:250]:
                if "," not in line: continue
                h = line.split(",", 1)[0].strip().lower()
                if h and h != host.lower() and h.endswith(str(host).lower()):
                    found.add(h)
            if found:
                try: bus.data["subdomains"].update(found)
                except Exception: pass
                bus.log("  [subdomains] hackertarget: %d yeni alt alan" % len(found))
        except Exception:
            pass
