# agents/tier29.py — Parity Pack 1 (reNgine / PentestGPT / Osmedeus esintili)
# PostureAgent      : DNS posture (SPF, DMARC, DKIM, DNSSEC, CAA, MTA-STS) - Google DoH
# HygieneAgent      : COOP/COEP, CORS wildcard, cerez bayraklari
# CloudBucketAgent  : S3 / GCS / Azure public bucket listing
# GFAgent           : gf benzeri URL siniflandirma -> gf_<host>.json
# KEVAgent          : CISA KEV ile CVE iceren bulgulari eslestirir
import sys, re, os, json, time
from urllib.parse import urlsplit, parse_qsl

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _host(bus):
    for a in ("domain", "host"):
        try:
            v = getattr(bus, a, None)
            if v:
                return str(v)
        except Exception:
            pass
    try:
        return urlsplit(getattr(bus, "target", "") or "").hostname or ""
    except Exception:
        return ""


def _root(bus):
    try:
        r = getattr(bus, "root", None)
        if r:
            return str(r).rstrip("/")
    except Exception:
        pass
    try:
        sp = urlsplit(getattr(bus, "target", "") or "")
        return (sp.scheme or "https") + "://" + (getattr(bus, "host", None) or sp.netloc)
    except Exception:
        return ""


def _write_private(path, obj):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False, default=str)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _has_finding(bus, words):
    try:
        for f in (getattr(bus, "findings", None) or []):
            if not isinstance(f, dict):
                continue
            blob = " ".join(str(f.get(k, "") or "") for k in ("name", "category", "detail")).lower()
            for w in words:
                if w in blob:
                    return True
    except Exception:
        pass
    return False


def _log(bus, msg):
    try:
        bus.log(msg)
    except Exception:
        pass


class PostureAgent(Agent):
    name = "PostureAgent"

    def _doh(self, http, name, rtype):
        try:
            u = "https://dns.google/resolve?name=%s&type=%s" % (name, rtype)
            r = http.request(u, timeout=8, anon=True)
            if not r or r.status_code != 200 or not r.text:
                return None
            d = json.loads(r.text)
            return d if isinstance(d, dict) else None
        except Exception:
            return None

    @staticmethod
    def _txt(d):
        out = []
        try:
            for a in ((d or {}).get("Answer") or []):
                if int(a.get("type", 0)) == 16:
                    out.append(str(a.get("data", "")))
        except Exception:
            pass
        return " ".join(out).lower()

    def discover(self, bus, http):
        if bus.data.get("_posture_done"):
            return
        bus.data["_posture_done"] = True
        dom = _host(bus)
        if not dom or re.match(r"^[0-9a-fA-F:.]+$", dom):
            return
        a = self._doh(http, dom, "A")
        if not a:
            return
        res = {"dnssec": bool(a.get("AD"))}
        if not res["dnssec"]:
            bus.add_finding("DNSSEC imzali degil", "Low", bus.target,
                            detail="Alan adi DNSSEC ile dogrulanmiyor",
                            evidence="DoH AD=false", how="Google DoH", category="Posture",
                            confidence="kesin", verification=["doh_ad"])
        spf = "v=spf1" in self._txt(self._doh(http, dom, "TXT"))
        res["spf"] = spf
        if not spf:
            bus.add_finding("SPF kaydi yok", "Medium", bus.target,
                            detail="E-posta spoofing riski (v=spf1 bulunamadi)",
                            evidence="DoH TXT", how="Google DoH", category="Posture",
                            confidence="kesin", verification=["doh_txt"])
        dm = self._doh(http, "_dmarc." + dom, "TXT")
        if dm is not None:
            ok = "v=dmarc1" in self._txt(dm)
            res["dmarc"] = ok
            if not ok:
                bus.add_finding("DMARC kaydi yok", "Medium", bus.target,
                                detail="_dmarc TXT yok (v=DMARC1)",
                                evidence="DoH TXT _dmarc", how="Google DoH", category="Posture",
                                confidence="kesin", verification=["doh_txt"])
        sel = None
        for s in ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim"):
            t = self._txt(self._doh(http, s + "._domainkey." + dom, "TXT"))
            if "v=dkim1" in t or ("p=" in t and "k=" in t):
                sel = s
                break
        res["dkim"] = sel
        if not sel:
            bus.add_finding("DKIM secicisi bulunamadi", "Low", bus.target,
                            detail="Yaygin seciciler denendi (default, google, selector1, selector2, k1, s1, mail, dkim)",
                            evidence="DoH TXT _domainkey", how="Google DoH", category="Posture",
                            confidence="olasi", verification=["doh_txt"])
        caa = self._doh(http, dom, "CAA")
        if caa is not None:
            ok = bool(caa.get("Answer"))
            res["caa"] = ok
            if not ok:
                bus.add_finding("CAA kaydi yok", "Low", bus.target,
                                detail="Sertifika veren CA'lar sinirlandirilmamis",
                                evidence="DoH CAA", how="Google DoH", category="Posture",
                                confidence="kesin", verification=["doh_caa"])
        ms = self._doh(http, "_mta-sts." + dom, "TXT")
        if ms is not None:
            ok = "v=stsv1" in self._txt(ms)
            res["mta_sts"] = ok
            if not ok:
                bus.add_finding("MTA-STS yok", "Info", bus.target,
                                detail="_mta-sts TXT yok",
                                evidence="DoH TXT _mta-sts", how="Google DoH", category="Posture",
                                confidence="kesin", verification=["doh_txt"])
        bus.data["posture"] = res
        _log(bus, " [posture] SPF=%s DMARC=%s DKIM=%s DNSSEC=%s" % (
            res.get("spf"), res.get("dmarc"), res.get("dkim"), res.get("dnssec")))


class HygieneAgent(Agent):
    name = "HygieneAgent"

    def followup(self, bus, http):
        if bus.data.get("_hygiene_done"):
            return
        bus.data["_hygiene_done"] = True
        r = http.request(_root(bus) or bus.target, timeout=10)
        if not r:
            return
        h = getattr(r, "headers", None) or {}
        if not h.get("cross-origin-opener-policy"):
            bus.add_finding("COOP (Cross-Origin-Opener-Policy) yok", "Info", bus.target,
                            detail="Izolasyon basligi yok", evidence="header: cross-origin-opener-policy",
                            how="Header kontrolu", category="Hygiene", confidence="kesin",
                            verification=["header"])
        if not h.get("cross-origin-embedder-policy"):
            bus.add_finding("COEP (Cross-Origin-Embedder-Policy) yok", "Info", bus.target,
                            detail="Izolasyon basligi yok", evidence="header: cross-origin-embedder-policy",
                            how="Header kontrolu", category="Hygiene", confidence="kesin",
                            verification=["header"])
        acao = (h.get("access-control-allow-origin") or "").strip()
        acac = (h.get("access-control-allow-credentials") or "").strip().lower()
        if acao == "*" and not _has_finding(bus, ["cors"]):
            bus.add_finding("CORS wildcard (ACAO=*)", "Medium" if acac == "true" else "Info", bus.target,
                            detail="ACAO=* ACAC=%s" % (acac or "-"),
                            evidence="access-control-allow-origin: *",
                            how="Header kontrolu", category="CORS", confidence="kesin",
                            verification=["header"])
        sc = h.get("set-cookie") or ""
        if sc and not _has_finding(bus, ["cookie"]):
            miss = []
            for part in re.split(r",\s*(?=[A-Za-z0-9_\-]+=)", str(sc)):
                nm = part.split("=", 1)[0].strip()
                if not nm:
                    continue
                low = part.lower()
                bad = [f for f in ("secure", "httponly", "samesite") if f not in low]
                if bad:
                    miss.append("%s: %s eksik" % (nm, ",".join(bad)))
            if miss:
                bus.add_finding("Cerez bayraklari eksik", "Low", bus.target,
                                detail="; ".join(miss)[:300],
                                evidence="Set-Cookie basliklari",
                                how="Header kontrolu", category="Cookies", confidence="kesin",
                                verification=["header"])


class CloudBucketAgent(Agent):
    name = "CloudBucketAgent"
    RX = [
        (re.compile(r"https?://([a-z0-9][a-z0-9.-]{1,62})\.s3[.-][a-z0-9-]+\.amazonaws\.com", re.I), "s3"),
        (re.compile(r"https?://s3[.-][a-z0-9-]+\.amazonaws\.com/([a-z0-9][a-z0-9._-]{1,62})", re.I), "s3"),
        (re.compile(r"https?://s3\.amazonaws\.com/([a-z0-9][a-z0-9._-]{1,62})", re.I), "s3"),
        (re.compile(r"https?://storage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,62})", re.I), "gcs"),
        (re.compile(r"https?://([a-z0-9][a-z0-9._-]{1,62})\.storage\.googleapis\.com", re.I), "gcs"),
        (re.compile(r"https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9-]{1,63}))?", re.I), "azure"),
    ]

    def _check(self, http, kind, bucket, container):
        try:
            if kind == "s3":
                u = "https://%s.s3.amazonaws.com/?list-type=2" % bucket
                r = http.request(u, timeout=12, anon=True)
                if r and r.status_code == 200 and "<ListBucketResult" in (r.text or ""):
                    return u, (r.text or "")[:400]
            elif kind == "gcs":
                u = "https://storage.googleapis.com/%s" % bucket
                r = http.request(u, timeout=12, anon=True)
                if r and r.status_code == 200 and "<ListBucketResult" in (r.text or ""):
                    return u, (r.text or "")[:400]
            elif kind == "azure":
                if container:
                    u = "https://%s.blob.core.windows.net/%s?restype=container&comp=list" % (bucket, container)
                else:
                    u = "https://%s.blob.core.windows.net/?comp=list" % bucket
                r = http.request(u, timeout=12, anon=True)
                if r and r.status_code == 200 and ("EnumerationResults" in (r.text or "") or "<Containers" in (r.text or "")):
                    return u, (r.text or "")[:400]
        except Exception:
            pass
        return None

    def followup(self, bus, http):
        if bus.data.get("_bucket_done"):
            return
        bus.data["_bucket_done"] = True
        seen = []
        try:
            links = list(getattr(bus, "links", None) or [])
        except Exception:
            links = []
        for u in links[:3000]:
            if len(seen) >= 8:
                break
            for rx, kind in self.RX:
                m = rx.search(str(u))
                if not m:
                    continue
                b = (m.group(1) or "").lower()
                cont = None
                if kind == "azure":
                    try:
                        cont = (m.group(2) or "").lower() or None
                    except Exception:
                        cont = None
                if not b or b in ("s3", "s3-accelerate"):
                    continue
                key = (kind, b, cont)
                if key in seen:
                    continue
                seen.append(key)
                break
        for kind, b, cont in seen[:8]:
            got = self._check(http, kind, b, cont)
            if not got:
                continue
            url, body = got
            bus.add_finding("Acik cloud bucket listeleme (%s)" % kind.upper(), "High", url,
                            detail="Bucket: %s | public listing" % b,
                            evidence=body, exploited=False, how="Bucket listing response",
                            category="Cloud", confidence="kesin", verification=["listing"])


GF_PARAMS = {
    "sqli": {"id", "select", "report", "role", "update", "query", "user", "name", "sort", "where",
             "search", "keyword", "filter", "order", "by", "limit", "offset", "view", "num",
             "year", "cat", "category", "type", "sid", "news", "item", "page_id"},
    "xss": {"q", "s", "search", "lang", "keyword", "query", "callback", "redirect", "url", "msg",
            "error", "text", "content", "title"},
    "lfi": {"file", "page", "path", "doc", "template", "include", "dir", "folder", "view",
            "download", "load", "read", "conf", "filename"},
    "ssrf": {"url", "uri", "dest", "redirect", "return", "next", "target", "proxy", "src", "link",
             "host", "callback", "feed", "domain", "site"},
    "redirect": {"redirect", "url", "next", "return", "dest", "goto", "target", "rurl", "go",
                 "redirect_uri", "continue"},
    "idor": {"id", "user", "uid", "account", "number", "order", "no", "doc", "key", "profile",
             "user_id", "item_id", "product_id"},
    "debug_logic": {"debug", "test", "admin", "role", "source", "token", "dev", "mode", "trace",
                    "sql", "cmd", "exec", "shell"},
}
GF_EXT = {"json", "xml", "bak", "old", "zip", "tar", "gz", "sql", "log", "env", "swp", "txt",
          "conf", "ini", "yaml", "yml"}


class GFAgent(Agent):
    name = "GFAgent"

    def followup(self, bus, http):
        if bus.data.get("_gf_done"):
            return
        bus.data["_gf_done"] = True
        out = dict((k, []) for k in GF_PARAMS)
        out["interestingEXT"] = []
        try:
            links = list(getattr(bus, "links", None) or [])
        except Exception:
            links = []
        for u in links[:4000]:
            try:
                sp = urlsplit(str(u))
                names = [k.lower() for k, _ in parse_qsl(sp.query, keep_blank_values=True)]
                for cat, pool in GF_PARAMS.items():
                    if any(p in pool for p in names):
                        if len(out[cat]) < 60 and u not in out[cat]:
                            out[cat].append(u)
                m = re.search(r"\.([a-zA-Z0-9]{1,6})$", sp.path or "")
                if m and m.group(1).lower() in GF_EXT:
                    if len(out["interestingEXT"]) < 60 and u not in out["interestingEXT"]:
                        out["interestingEXT"].append(u)
            except Exception:
                pass
        host = re.sub(r"[^a-z0-9._-]", "_", (_host(bus) or "target").lower())
        path = "gf_%s.json" % host
        _write_private(path, out)
        bus.data["gf"] = dict((k, len(v)) for k, v in out.items())
        tot = sum(len(v) for v in out.values())
        if tot:
            _log(bus, " [gf] %d ilginc URL siniflandirildi -> %s" % (tot, path))


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE = "darkwp_kev.json"
KEV_TTL = 24 * 3600


def _kev_load(http):
    try:
        if os.path.exists(KEV_CACHE) and (time.time() - os.path.getmtime(KEV_CACHE)) < KEV_TTL:
            with open(KEV_CACHE, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and d.get("vulnerabilities"):
                return d
    except Exception:
        pass
    try:
        r = http.request(KEV_URL, timeout=25, anon=True)
        if r and r.status_code == 200 and r.text:
            d = json.loads(r.text)
            if isinstance(d, dict) and d.get("vulnerabilities"):
                _write_private(KEV_CACHE, d)
                return d
    except Exception:
        pass
    try:
        if os.path.exists(KEV_CACHE):
            with open(KEV_CACHE, encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return None


class KEVAgent(Agent):
    name = "KEVAgent"

    def followup(self, bus, http):
        if bus.data.get("_kev_done"):
            return
        bus.data["_kev_done"] = True
        cves = []
        try:
            for f in (getattr(bus, "findings", None) or []):
                if not isinstance(f, dict):
                    continue
                blob = " ".join(str(f.get(k, "") or "") for k in ("name", "detail", "evidence", "how"))
                cves += re.findall(r"CVE-\d{4}-\d{4,7}", blob, re.I)
        except Exception:
            pass
        cves = list(dict.fromkeys(c.upper() for c in cves))
        if not cves:
            return
        d = _kev_load(http)
        if not d:
            return
        idx = {}
        for v in (d.get("vulnerabilities") or []):
            try:
                idx[str(v.get("cveID", "")).upper()] = v
            except Exception:
                pass
        hit = 0
        for cve in cves[:50]:
            v = idx.get(cve)
            if not v:
                continue
            hit += 1
            bus.add_finding("KEV: %s aktif somuruluyor" % cve, "High", bus.target,
                            detail="%s | %s %s | ransomware=%s" % (
                                v.get("vulnerabilityName", ""), v.get("vendorProject", ""),
                                v.get("product", ""), v.get("knownRansomwareCampaignUse", "?")),
                            evidence="CISA KEV dateAdded=%s" % v.get("dateAdded", "?"),
                            how="cisa.gov KEV feed", category="KEV", confidence="kesin",
                            verification=["kev_feed"])
        bus.data["kev_hits"] = hit
        if hit:
            _log(bus, " [kev] %d CVE KEV listesinde" % hit)
