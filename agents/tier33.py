# agents/tier33.py — v23/2: VhostAgent + ZoneTransferAgent + PermutationAgent + FaviconAgent
import sys, re, os, json, socket, struct, base64
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _domain(bus):
    d = getattr(bus, "domain", None) or getattr(bus, "host", None) or ""
    d = str(d).lower()
    if d.startswith("www."):
        d = d[4:]
    return d


def _root(bus):
    try:
        sp = urlsplit(getattr(bus, "target", "") or "")
        return (sp.scheme or "https") + "://" + (getattr(bus, "host", None) or sp.netloc)
    except Exception:
        return ""


def _doh(http, name, rtype):
    try:
        r = http.request("https://dns.google/resolve?name=%s&type=%s" % (name, rtype), timeout=8, anon=True)
        if r and r.status_code == 200 and r.text:
            return json.loads(r.text)
    except Exception:
        pass
    return None


class VhostAgent(Agent):
    name = "VhostAgent"
    CAND = ["www", "dev", "staging", "stage", "test", "admin", "api", "cpanel", "webmail", "mail",
            "blog", "shop", "portal", "intranet", "vpn", "git", "jenkins", "beta", "demo", "old",
            "new", "app", "m", "dashboard", "status"]

    def followup(self, bus, http):
        if bus.data.get("_vhost_done"):
            return
        bus.data["_vhost_done"] = True
        base = _root(bus)
        dom = _domain(bus)
        if not base or not dom:
            return
        b = http.request(base + "/", timeout=10, allow_redirects=False)
        if not b:
            return
        blen = len(b.text or "")
        bstat = b.status_code
        ctrl = http.request(base + "/", headers={"Host": "dwpctrl-x9.invalid"},
                            timeout=10, allow_redirects=False)
        clen = len(ctrl.text or "") if ctrl is not None else -1
        cstat = ctrl.status_code if ctrl is not None else -1
        for c in sorted(self.CAND)[:22]:
            vh = c + "." + dom
            try:
                r = http.request(base + "/", headers={"Host": vh}, timeout=10, allow_redirects=False)
            except Exception:
                continue
            if not r or r.status_code >= 500:
                continue
            ln = len(r.text or "")
            if ln < 150:
                continue
            if r.status_code == bstat and abs(ln - blen) <= 20:
                continue
            if ctrl is not None and r.status_code == cstat and abs(ln - clen) <= 20:
                continue
            bus.add_finding("Vhost bulundu: %s" % vh, "Info", base + "/",
                            detail="HTTP %s (%d byte) | baseline %s (%d byte) | control %s (%d byte)" % (
                                r.status_code, ln, bstat, blen, cstat, clen),
                            evidence="Host: %s" % vh, how="Host header fuzz + control", category="Vhost",
                            confidence="olasi", verification=["vhost"])

class PermutationAgent(Agent):
    name = "PermutationAgent"
    WORDS = ("dev", "test", "stage", "staging", "prod", "old", "new", "beta", "demo", "v2", "app")

    def discover(self, bus, http):
        if bus.data.get("_perm_done"):
            return
        bus.data["_perm_done"] = True
        dom = _domain(bus)
        if not dom or re.match(r"^[0-9.]+$", dom):
            return
        try:
            subs = [str(x).lower() for x in (bus.data.get("subdomains") or set()) if x]
        except Exception:
            subs = []
        bases = []
        for s in subs[:8]:
            first = s.split(".")[0]
            if first and first not in ("www", dom) and first not in bases:
                bases.append(first)
        bases = bases[:4]
        cand = set()
        for b in bases:
            for w in self.WORDS:
                cand.add("%s-%s" % (b, w))
                cand.add("%s%s" % (b, w))
                cand.add("%s-%s" % (w, b))
        cand = sorted(cand)[:60]
        if not cand:
            return

        def chk(sub):
            try:
                return (sub + "." + dom, socket.gethostbyname(sub + "." + dom))
            except Exception:
                return None

        hits = []
        try:
            with ThreadPoolExecutor(max_workers=12) as ex:
                for r in ex.map(chk, cand):
                    if r:
                        hits.append(r)
        except Exception:
            pass
        new = 0
        for name, ip in hits[:12]:
            if name in subs:
                continue
            new += 1
            try:
                bus.data.setdefault("subdomains", set()).add(name)
            except Exception:
                pass
            bus.add_finding("Permutasyon subdomain: %s" % name, "Info", "https://" + name,
                            detail="IP: %s (permutasyon)" % ip,
                            evidence="gethostbyname=%s" % ip, how="permutasyon",
                            category="Recon", confidence="kesin", verification=["dns"])
        if new:
            try:
                bus.log(" [perm] %d yeni subdomain" % new)
            except Exception:
                pass


class ZoneTransferAgent(Agent):
    name = "ZoneTransferAgent"

    def _ns_list(self, http, dom):
        d = _doh(http, dom, "NS")
        out = []
        try:
            for a in (d or {}).get("Answer") or []:
                if int(a.get("type", 0)) == 2:
                    out.append(str(a.get("data", "")).rstrip("."))
        except Exception:
            pass
        return out[:4]

    def followup(self, bus, http):
        if bus.data.get("_axfr_done"):
            return
        bus.data["_axfr_done"] = True
        dom = _domain(bus)
        if not dom or re.match(r"^[0-9.]+$", dom):
            return
        for ns in self._ns_list(http, dom):
            try:
                ip = socket.gethostbyname(ns)
            except Exception:
                d = _doh(http, ns, "A")
                try:
                    ans = (d or {}).get("Answer") or []
                    ip = str(ans[0].get("data")) if ans else None
                except Exception:
                    ip = None
            if not ip:
                continue
            try:
                tid = 0x1234
                q = b"".join(bytes([len(p)]) + p.encode() for p in dom.split(".")) + b"\x00"
                msg = struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0) + q + struct.pack("!HH", 252, 1)
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect((ip, 53))
                s.sendall(struct.pack("!H", len(msg)) + msg)
                hdr = s.recv(2)
                if len(hdr) < 2:
                    s.close()
                    continue
                ln = struct.unpack("!H", hdr)[0]
                data = b""
                while len(data) < ln:
                    chunk = s.recv(ln - len(data))
                    if not chunk:
                        break
                    data += chunk
                s.close()
                ancount = struct.unpack("!H", data[6:8])[0] if len(data) >= 12 else 0
                if ancount > 0:
                    bus.add_finding("DNS Zone Transfer (AXFR) acik: %s" % ns, "High", "dns://" + ns,
                                    detail="%d kayit | zone=%s" % (ancount, dom),
                                    evidence="AXFR %s -> %s" % (ns, ip), how="TCP/53 AXFR",
                                    category="DNS", confidence="kesin", verification=["axfr"])
                    break
            except Exception:
                continue


def _mmh3(data, seed=0):
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    h1 = seed
    n = len(data)
    i = 0
    while i + 4 <= n:
        k1 = int.from_bytes(data[i:i + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xe6546b64) & 0xFFFFFFFF
        i += 4
    k1 = 0
    tail = data[i:]
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= n
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


class FaviconAgent(Agent):
    name = "FaviconAgent"

    def followup(self, bus, http):
        if bus.data.get("_favicon_done"):
            return
        bus.data["_favicon_done"] = True
        root = _root(bus)
        if not root:
            return
        url = root + "/favicon.ico"
        try:
            import requests
            try:
                import urllib3
                urllib3.disable_warnings()
            except Exception:
                pass
            r = requests.get(url, timeout=10, verify=False, headers={"User-Agent": "Mozilla/5.0"})
            if r.status_code != 200 or not r.content:
                return
            data = r.content
            h = _mmh3(base64.encodebytes(data))
            if h >= 2 ** 31:
                h -= 2 ** 32
            import hashlib
            md5 = hashlib.md5(data).hexdigest()
            bus.add_finding("Favicon hash: %s" % h, "Info", url,
                            detail="mmh3=%s | md5=%s | %d byte" % (h, md5, len(data)),
                            evidence="shodan: http.favicon.hash:%s" % h,
                            how="favicon.ico", category="Favicon", confidence="kesin",
                            verification=["favicon"])
        except Exception:
            pass
