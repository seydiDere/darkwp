# agents/tier22.py — JS icinden endpoint madenciligi
import sys, re
from urllib.parse import urljoin, urlsplit, parse_qsl, urlunsplit
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class JSEndpointAgent(Agent):
    name = "JSEndpointAgent"
    def discover(self, bus, http):
        try: links = [u for u in list(getattr(bus, "links", []) or [])
                      if isinstance(u, str) and ".js" in u][:12]
        except Exception: links = []
        if not links: return
        base = (bus.target or "").split("?")[0].split("#")[0].rstrip("/")
        found = set()
        pat1 = re.compile(r'''["'](/[A-Za-z0-9_\-./]+(?:\?[^"']{0,80})?)["']''')
        pat2 = re.compile(r'''["']((?:/|\.\./)?[A-Za-z0-9_\-/]*api/[A-Za-z0-9_\-./]+)["']''', re.I)
        for u in links:
            if getattr(bus, "stopping", None) and bus.stopping(): break
            try:
                r = http.request(u, timeout=12)
                if not r or not r.text: continue
                t = r.text
                for m in pat1.finditer(t):
                    ep = m.group(1)
                    if any(x in ep.lower() for x in (".png", ".jpg", ".jpeg", ".gif", ".css", ".svg", ".woff", ".ico")): continue
                    full = urljoin(base + "/", ep.lstrip("/"))
                    if hasattr(bus, "in_scope") and not bus.in_scope(full): continue
                    found.add(full)
                for m in pat2.finditer(t):
                    ep = m.group(1)
                    full = urljoin(base + "/", ep.lstrip("./"))
                    if hasattr(bus, "in_scope") and not bus.in_scope(full): continue
                    found.add(full)
            except Exception:
                pass
        added = 0
        for u in list(found)[:100]:
            try:
                if hasattr(bus, "add_link"):
                    if bus.add_link(u): added += 1
                elif u not in bus.links:
                    bus.links.add(u); added += 1
                sp = urlsplit(u)
                if sp.query:
                    d = dict(parse_qsl(sp.query, keep_blank_values=True))
                    if d: bus.add_point(urlunsplit((sp.scheme, sp.netloc, sp.path, "", "")), "GET", d)
            except Exception:
                pass
        bus.log("  [js-endpoint] %d endpoint eklendi" % added)
