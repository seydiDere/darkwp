# agents/tier4.py — DarkWP ek ajanlar (Wayback / SourceMap / DNS brute)
import sys, re, json, socket
from urllib.parse import urlsplit, urljoin, urlparse, parse_qsl, urlunsplit
from concurrent.futures import ThreadPoolExecutor

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _add_link(bus, u):
    try:
        if hasattr(bus, "in_scope") and not bus.in_scope(u): return False
        if hasattr(bus, "add_link"): return bus.add_link(u)
        ls = bus.links
        if u in ls: return False
        if hasattr(ls, "add"): ls.add(u)
        else: ls.append(u)
        return True
    except Exception:
        return False


class WaybackAgent(Agent):
    name = "WaybackAgent"
    def discover(self, bus, http):
        host = getattr(bus, "domain", None)
        if not host: return
        bus.log("\n[A50] WaybackAgent (wayback + commoncrawl)")
        urls = []
        # --- Wayback Machine CDX ---
        try:
            r = http.request("https://web.archive.org/cdx/search/cdx?url=%s/*&output=json&collapse=urlkey&filter=statuscode:200&fl=original&limit=400" % host, timeout=25, anon=True)
            if r and r.status_code == 200 and r.text:
                try: data = json.loads(r.text)
                except Exception: data = None
                if isinstance(data, list):
                    for row in data[1:]:
                        try: urls.append(row[0])
                        except Exception: pass
        except Exception as e:
            try: bus.log_error("wayback", e)
            except Exception: pass
        # --- CommonCrawl ---
        try:
            _cc = None
            try:
                _rr = http.request("https://index.commoncrawl.org/collinfo.json", timeout=12, anon=True)
                if _rr and _rr.status_code == 200 and _rr.text:
                    _lst = json.loads(_rr.text)
                    if isinstance(_lst, list) and _lst:
                        _cc = _lst[0].get("cdx-api")
            except Exception:
                _cc = None
            if not _cc:
                _cc = "https://index.commoncrawl.org/CC-MAIN-2024-10-index"
            r = http.request(_cc + ("&" if "?" in _cc else "?") + "url=%s/*&output=json&limit=200" % host, timeout=25, anon=True)
            if r and r.status_code == 200 and r.text:
                for line in r.text.splitlines():
                    try:
                        j = json.loads(line); u = j.get("url")
                        if u: urls.append(u)
                    except Exception: pass
        except Exception as e:
            try: bus.log_error("commoncrawl", e)
            except Exception: pass

        added = 0; seen = set()
        for u in urls:
            try:
                if not u: continue
                sp = urlsplit(u)
                if not sp.scheme: u = "http://" + u; sp = urlsplit(u)
                if sp.scheme not in ("http", "https"): continue
                h = sp.netloc.split("@")[-1].split(":")[0]
                if h.lower() != host.lower() and not h.lower().endswith("." + host.lower()): continue
                if u in seen: continue
                seen.add(u)
                if _add_link(bus, u): added += 1
                if added >= 200: break
            except Exception: pass
        bus.log("  [wayback] %d yeni URL eklendi" % added)
        for u in seen:
            try:
                sp=urlsplit(u)
                if sp.query:
                    _d=dict(parse_qsl(sp.query, keep_blank_values=True))
                    if _d: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",_d)
            except Exception: pass


class SourceMapAgent(Agent):
    name = "SourceMapAgent"
    def discover(self, bus, http):
        try: links = list(bus.links)
        except Exception: return
        js = [u for u in links if isinstance(u, str) and urlsplit(u).path.endswith(".js")][:15]
        if not js: return
        bus.log("\n[A51] SourceMapAgent")
        for u in js:
            if getattr(bus, "stopping", None) and bus.stopping(): break
            try:
                r = http.request(u, timeout=15)
                if not r or not r.text: continue
                m = re.search(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)", r.text)
                if not m: continue
                mu = urljoin(u, m.group(1))
                rm = http.request(mu, timeout=15, anon=(urlsplit(mu).netloc != bus.host))
                if rm and rm.status_code == 200 and rm.text and '"sources"' in rm.text:
                    bus.add_finding("JS source map acik", "Low", mu,
                                    detail="sourceMappingURL=" + m.group(1),
                                    exploited=False, confidence="olası",
                                    how="sourceMappingURL=" + m.group(1), category="Info")
            except Exception: pass


class DNSBruteAgent(Agent):
    name = "DNSBruteAgent"
    SUBS = ("www","mail","api","dev","staging","test","admin","portal","shop","blog","cdn","static",
            "m","app","beta","old","vpn","ftp","remote","webmail","cpanel","autodiscover",
            "ns1","ns2","smtp","pop","imap","db","sql","mysql","redis","monitor","status",
            "dashboard","internal","intranet","uat","qa","pre","prod")
    def discover(self, bus, http):
        host = getattr(bus, "domain", None)
        if not host: return
        bus.log("\n[A52] DNSBruteAgent")
        def probe(s):
            h = s + "." + host
            try:
                ip = socket.gethostbyname(h)
                return h if ip else None
            except Exception:
                return None
        found = set()
        with ThreadPoolExecutor(max_workers=min(10, max(4, getattr(bus, "threads", 6)))) as ex:
            for res in ex.map(probe, self.SUBS):
                if res: found.add(res)
        if found:
            try: bus.data["subdomains"].update(found)
            except Exception: pass
            bus.log("  Alt alan adlari: " + ", ".join(sorted(found)))
