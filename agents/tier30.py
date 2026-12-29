# agents/tier30.py — WP Health + hata jurnali
# - Bus.log_error -> wp_errors_<host>.jsonl (append, JSONL)
# - Supervisor fazlari (discover/exploit_all/followups/deep_escalation) sure + hata kaydi
# - WPHealthAgent: WP uclarinin tani kontrolleri -> wp_health_<host>.json + .md
import sys, os, re, json, time, traceback
from urllib.parse import urlsplit

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent

try:
    import threading
    _LOCK = threading.Lock()
except Exception:
    _LOCK = None

_SESS = {}


def _now():
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception:
        return ""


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
        sp = urlsplit(getattr(bus, "target", "") or "")
        return (sp.scheme or "https") + "://" + (getattr(bus, "host", None) or sp.netloc)
    except Exception:
        return ""


def _clean_host(bus):
    return re.sub(r"[^a-z0-9._-]", "_", (_host(bus) or "target").lower())


def _sess(bus):
    key = id(bus)
    try:
        if _LOCK:
            _LOCK.acquire()
        try:
            s = _SESS.get(key)
            if s is None:
                h = _clean_host(bus)
                s = {"host": h, "_bus": bus, "errors": [], "phases": [],
                     "err_path": "wp_errors_%s.jsonl" % h}
                _SESS[key] = s
            return s
        finally:
            if _LOCK:
                _LOCK.release()
    except Exception:
        return {"host": "target", "errors": [], "phases": [], "err_path": "wp_errors_target.jsonl"}


def _err(bus, phase, e, kind="error"):
    try:
        s = _sess(bus)
        rec = {"ts": _now(), "kind": kind, "phase": str(phase)[:100],
               "type": type(e).__name__ if isinstance(e, BaseException) else "Note",
               "error": str(e)[:800]}
        if isinstance(e, BaseException):
            try:
                rec["trace"] = traceback.format_exc(limit=4)[-1000:]
            except Exception:
                pass
        s["errors"].append(rec)
        try:
            with open(s["err_path"], "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            try:
                os.chmod(s["err_path"], 0o600)
            except Exception:
                pass
        except Exception:
            pass
    except Exception:
        pass


def _phase(sup, ph, secs, exc):
    try:
        bus = None
        for a in ("bus", "b", "ctx"):
            v = getattr(sup, a, None)
            if v is not None and hasattr(v, "log"):
                bus = v
                break
        if bus is None:
            return
        s = _sess(bus)
        rec = {"phase": ph, "seconds": round(float(secs), 2), "ok": exc is None}
        if exc is not None:
            rec["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
        s["phases"].append(rec)
    except Exception:
        pass


def _install():
    try:
        if not getattr(dw.Bus, "_dwp_wpjournal", False):
            _orig_log_error = getattr(dw.Bus, "log_error", None)
            if callable(_orig_log_error):
                def _log_error(self, phase, e, *a, **kw):
                    try:
                        _err(self, phase, e)
                    except Exception:
                        pass
                    return _orig_log_error(self, phase, e, *a, **kw)
                dw.Bus.log_error = _log_error
            dw.Bus._dwp_wpjournal = True
    except Exception:
        pass
    for ph in ("discover", "exploit_all", "followups", "deep_escalation"):
        try:
            orig = getattr(dw.Supervisor, ph, None)
            if not callable(orig) or getattr(orig, "_dwp_phasewrapped", False):
                continue

            def _mk(o, name):
                def w(self, *a, **kw):
                    t0 = time.time()
                    try:
                        r = o(self, *a, **kw)
                    except BaseException as ex:
                        _phase(self, name, time.time() - t0, ex)
                        raise
                    _phase(self, name, time.time() - t0, None)
                    return r
                w._dwp_phasewrapped = True
                w.__name__ = getattr(o, "__name__", name)
                return w
            setattr(dw.Supervisor, ph, _mk(orig, ph))
        except Exception:
            pass


def _install_log():
    try:
        if getattr(dw.Bus, "_dwp_logfilter", False):
            return
        orig_log = dw.Bus.log

        def _log(self, msg, *a, **kw):
            try:
                if isinstance(msg, str) and "hicbir ajana uymadi" in msg:
                    return
            except Exception:
                pass
            return orig_log(self, msg, *a, **kw)

        dw.Bus.log = _log
        dw.Bus._dwp_logfilter = True
    except Exception:
        pass


_install()
_install_log()


def _req(http, url, method="GET", **kw):
    t0 = time.time()
    kw.setdefault("timeout", 10)
    kw.setdefault("anon", True)
    try:
        r = http.request(url, method, **kw)
        ms = int((time.time() - t0) * 1000)
        if r is None:
            return None, ms, "yanit yok (butce/timeout/aglama hatasi)"
        return r, ms, ""
    except Exception as e:
        return None, int((time.time() - t0) * 1000), "%s: %s" % (type(e).__name__, str(e)[:200])


def run_checks(http, base, full=None):
    base = (base or "").rstrip("/")
    out = []

    def add(name, url, ok, status, ms, detail):
        out.append({"name": name, "url": url, "ok": bool(ok), "status": int(status or 0),
                    "ms": int(ms or 0), "detail": str(detail or "")[:500]})

    # 1) wp-json
    u = base + "/wp-json/"
    r, ms, err = _req(http, u)
    handled = False
    jd = None
    if r is not None and r.status_code == 200 and r.text:
        try:
            jd = json.loads(r.text)
        except Exception as e:
            add("wp-json", u, False, r.status_code, ms, "JSON parse: %s" % e)
            handled = True
        if isinstance(jd, dict):
            ns = jd.get("namespaces") or []
            routes = jd.get("routes") or {}
            try:
                nsn = len(ns)
            except Exception:
                nsn = 0
            add("wp-json", u, True, r.status_code, ms, "namespaces=%d routes=%d" % (nsn, len(routes)))
            try:
                if isinstance(ns, list) and ns:
                    out[-1]["namespaces"] = [str(x) for x in ns][:40]
            except Exception:
                pass
            handled = True
    if not handled:
        add("wp-json", u, False, getattr(r, "status_code", 0), ms,
            err or ("HTTP %s" % getattr(r, "status_code", 0)))
        u2 = base + "/?rest_route=/"
        r2, ms2, err2 = _req(http, u2)
        if r2 is not None and r2.status_code == 200 and r2.text and r2.text.strip().startswith("{"):
            try:
                d2 = json.loads(r2.text)
                if isinstance(d2, dict):
                    add("rest_route", u2, True, r2.status_code, ms2,
                        "namespaces=%d" % len(d2.get("namespaces") or []))
            except Exception:
                pass

    # 2) wp-login.php
    u = base + "/wp-login.php"
    r, ms, err = _req(http, u)
    ok = bool(r and r.status_code == 200 and r.text and ("user_login" in r.text or "wp-submit" in r.text))
    add("wp-login.php", u, ok, getattr(r, "status_code", 0), ms,
        err or ("login formu" if ok else "HTTP %s" % getattr(r, "status_code", 0)))

    # 3) readme.html
    u = base + "/readme.html"
    r, ms, err = _req(http, u)
    ver = ""
    if r and r.status_code == 200 and r.text:
        m = re.search(r"Version\s+([0-9][0-9A-Za-z.\-]*)", r.text)
        ver = m.group(1) if m else ""
    add("readme.html", u, bool(ver), getattr(r, "status_code", 0), ms,
        err or (("versiyon=%s" % ver) if ver else "versiyon bulunamadi"))

    if full is None:
        full = any(c.get("ok") for c in out)
    if not full:
        return out

    # 4) wp/v2/users
    u = base + "/wp-json/wp/v2/users?per_page=100"
    r, ms, err = _req(http, u)
    users = []
    ok = False
    detail = err or ("HTTP %s" % getattr(r, "status_code", 0))
    if r and r.status_code == 200 and r.text:
        try:
            d = json.loads(r.text)
            if isinstance(d, list):
                users = sorted(set(str(x.get("slug") or x.get("name") or "?") for x in d if isinstance(x, dict)))
                ok = len(users) > 0
                detail = "%d kullanici: %s" % (len(users), ", ".join(users[:12]))
        except Exception as e:
            detail = "JSON parse: %s" % e
    add("wp users", u, ok, getattr(r, "status_code", 0), ms, detail)
    if users:
        out[-1]["users"] = users[:50]

    # 5) xmlrpc.php
    u = base + "/xmlrpc.php"
    body = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
    r, ms, err = _req(http, u, "POST", data=body, headers={"Content-Type": "text/xml"})
    ok = False
    detail = err or ("HTTP %s" % getattr(r, "status_code", 0))
    if r and r.status_code == 200 and r.text and "<methodResponse>" in r.text:
        meths = re.findall(r"<string>([^<]+)</string>", r.text)
        flags = [m for m in ("system.multicall", "pingback.ping", "wp.getUsersBlogs", "wp.uploadFile") if m in meths]
        ok = True
        detail = "%d metot | %s" % (len(meths), ",".join(flags) if flags else "-")
    add("xmlrpc.php", u, ok, getattr(r, "status_code", 0), ms, detail)

    # 6) wp-admin
    u = base + "/wp-admin/"
    r, ms, err = _req(http, u, allow_redirects=False)
    loc = ""
    try:
        loc = (getattr(r, "headers", None) or {}).get("location", "") or ""
    except Exception:
        pass
    low = (loc or "").lower()
    is_redir = bool(r and r.status_code in (301, 302, 303, 307))
    ok = bool(r and (r.status_code == 200 or (is_redir and ("wp-login" in low or "login" in low))))
    if is_redir and "login" in low and "wp-login" not in low:
        note = "login redirect (SSO olabilir): " + loc
    else:
        note = loc or ("HTTP %s" % getattr(r, "status_code", 0))
    add("wp-admin", u, ok, getattr(r, "status_code", 0), ms, err or note)

    # 7) author=1
    u = base + "/?author=1"
    r, ms, err = _req(http, u, allow_redirects=False)
    loc = ""
    try:
        loc = (getattr(r, "headers", None) or {}).get("location", "") or ""
    except Exception:
        pass
    ok = bool(loc and "/author/" in loc)
    add("author=1", u, ok, getattr(r, "status_code", 0), ms,
        err or (loc or ("HTTP %s" % getattr(r, "status_code", 0))))

    # 8) feed generator
    u = base + "/feed/"
    r, ms, err = _req(http, u)
    ver = ""
    if r and r.status_code == 200 and r.text:
        m = re.search(r"wordpress\.org/\?v=([0-9][^<\s\"]*)", r.text, re.I)
        ver = m.group(1) if m else ""
    add("feed generator", u, bool(ver), getattr(r, "status_code", 0), ms,
        err or (("versiyon=%s" % ver) if ver else "generator yok"))

    # 9) sitemap
    ok = False
    detail = ""
    u = base + "/wp-sitemap.xml"
    r = None
    ms = 0
    for suf in ("/wp-sitemap.xml", "/sitemap_index.xml"):
        u = base + suf
        r, ms, err = _req(http, u)
        if r and r.status_code == 200 and r.text and ("<urlset" in r.text or "<sitemapindex" in r.text):
            ok = True
            detail = suf
            break
        detail = err or ("HTTP %s" % getattr(r, "status_code", 0))
    add("sitemap", u, ok, getattr(r, "status_code", 0), ms, detail)

    # 10) debug.log
    u = base + "/wp-content/debug.log"
    r, ms, err = _req(http, u)
    ok = bool(r and r.status_code == 200 and (r.text or "").strip())
    add("debug.log", u, ok, getattr(r, "status_code", 0), ms,
        err or (("%d byte" % len(r.text or "")) if ok else "HTTP %s" % getattr(r, "status_code", 0)))

    # 11) uploads listing
    u = base + "/wp-content/uploads/"
    r, ms, err = _req(http, u)
    ok = bool(r and r.status_code == 200 and "index of" in (r.text or "").lower())
    add("uploads listing", u, ok, getattr(r, "status_code", 0), ms,
        err or ("Index of" if ok else "HTTP %s" % getattr(r, "status_code", 0)))

    # 12) plugins listing
    u = base + "/wp-content/plugins/"
    r, ms, err = _req(http, u)
    ok = bool(r and r.status_code == 200 and "index of" in (r.text or "").lower())
    add("plugins listing", u, ok, getattr(r, "status_code", 0), ms,
        err or ("Index of" if ok else "HTTP %s" % getattr(r, "status_code", 0)))

    # 13) wp-config backups
    ok = False
    detail = ""
    u = base + "/wp-config.php.bak"
    r = None
    ms = 0
    for n in ("wp-config.php.bak", "wp-config.php~", "wp-config.bak", "wp-config.php.txt"):
        u = base + "/" + n
        r, ms, err = _req(http, u)
        t = (r.text or "") if r else ""
        if r and r.status_code == 200 and "DB_NAME" in t and ("DB_PASSWORD" in t or "DB_USER" in t):
            ok = True
            detail = n + " -> DB_NAME bulundu"
            break
        detail = err or ("HTTP %s" % getattr(r, "status_code", 0))
    add("wp-config yedek", u, ok, getattr(r, "status_code", 0), ms, detail)

    return out


def _warn_lines(bus):
    out = []
    try:
        p = getattr(bus, "logpath", None)
        if not p or not os.path.exists(p):
            return out
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            data = f.read()
        words = ("uyari", "hata", "[!]", "atlandi", "error", "exception", "traceback")
        for ln in data.splitlines():
            low = ln.lower()
            if any(w in low for w in words):
                out.append(ln[:400])
        return out[-80:]
    except Exception:
        return out


def _log_tail(bus, n=40):
    try:
        p = getattr(bus, "logpath", None)
        if not p or not os.path.exists(p):
            return []
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            return [x[:400] for x in f.read().splitlines()[-n:]]
    except Exception:
        return []


def _md(r):
    L = []
    L.append("# WP Health - %s" % r.get("host", ""))
    L.append("")
    L.append("- Hedef: `%s`" % r.get("target", ""))
    L.append("- Tarih: %s" % r.get("ts", ""))
    su = r.get("summary") or {}
    L.append("- Kontroller: **%d/%d OK** | Hata: **%d** | WP bulgusu: **%d**" % (
        su.get("checks_ok", 0), su.get("checks_total", 0), su.get("errors", 0), su.get("wp_findings", 0)))
    wp = r.get("wp") or {}
    if wp:
        L.append("- WP: version=%s | plugin=%s" % (wp.get("version") or "?", len(wp.get("plugins") or [])))
    L.append("")
    L.append("## Kontroller")
    L.append("")
    L.append("| Kontrol | Durum | Kod | Sure | Detay |")
    L.append("|---|---|---|---|---|")
    for c in r.get("checks") or []:
        det = str(c.get("detail", "") or "").replace("|", "/")[:120]
        L.append("| %s | %s | %s | %dms | %s |" % (
            c.get("name", ""), "OK" if c.get("ok") else "FAIL",
            c.get("status", 0), c.get("ms", 0), det))
    L.append("")
    if r.get("phases"):
        L.append("## Fazlar")
        L.append("")
        L.append("| Faz | Durum | Sure | Hata |")
        L.append("|---|---|---|---|")
        for p in r["phases"]:
            L.append("| %s | %s | %.2fs | %s |" % (
                p.get("phase", ""), "OK" if p.get("ok") else "HATA",
                float(p.get("seconds", 0) or 0), str(p.get("error", "") or "")[:120]))
        L.append("")
    if r.get("errors"):
        L.append("## Hatalar")
        L.append("")
        for e in r["errors"][-20:]:
            L.append("- `%s` **%s** (%s): %s" % (
                e.get("ts", ""), e.get("phase", ""), e.get("type", ""), str(e.get("error", ""))[:200]))
        L.append("")
    if r.get("warnings"):
        L.append("## Log uyarilari (son 20)")
        L.append("")
        for w in r["warnings"][-20:]:
            L.append("- %s" % str(w).replace("\n", " ")[:220])
        L.append("")
    return "\n".join(L) + "\n"


def write_health(bus, checks, sess=None):
    s = sess or _sess(bus)
    host = s["host"]
    jp = "wp_health_%s.json" % host
    mp = "wp_health_%s.md" % host
    wp = {}
    try:
        w = bus.data.get("wp") or {}
        if isinstance(w, dict):
            pl = w.get("plugins")
            wp = {"version": w.get("version"),
                  "plugins": sorted(list(pl.keys()))[:100] if isinstance(pl, dict) else pl}
    except Exception:
        wp = {}
    findings = []
    try:
        findings = list(getattr(bus, "findings", None) or [])
    except Exception:
        findings = []
    cats = {}
    for f in findings:
        try:
            k = str(f.get("category") or f.get("name") or "?")
            cats[k] = cats.get(k, 0) + 1
        except Exception:
            pass
    wpf = []
    for f in findings:
        try:
            blob = (str(f.get("category", "")) + " " + str(f.get("name", ""))).lower()
            if "wp" in blob or "wordpress" in blob:
                wpf.append({"name": f.get("name"), "severity": f.get("severity"), "url": f.get("url")})
        except Exception:
            pass
    cov = {}
    try:
        c = bus.data.get("coverage") or {}
        cov = {"agents": sorted(list(c.get("agents") or []))[:80],
               "techniques": sorted(list(c.get("techniques") or []))[:80]}
    except Exception:
        cov = {}
    rep = {
        "host": host,
        "target": getattr(bus, "target", ""),
        "ts": _now(),
        "summary": {
            "checks_ok": sum(1 for c in checks if c.get("ok")),
            "checks_total": len(checks),
            "errors": len(s.get("errors") or []),
            "phases": len(s.get("phases") or []),
            "wp_findings": len(wpf),
            "findings_total": len(findings),
        },
        "wp": wp,
        "checks": checks,
        "phases": s.get("phases") or [],
        "errors": s.get("errors") or [],
        "wp_findings": wpf[:60],
        "findings_by_category": cats,
        "coverage": cov,
        "warnings": _warn_lines(bus),
        "log_tail": _log_tail(bus),
    }
    try:
        with open(jp, "w", encoding="utf-8") as f:
            json.dump(rep, f, indent=2, ensure_ascii=False, default=str)
        try:
            os.chmod(jp, 0o600)
        except Exception:
            pass
    except Exception as e:
        _err(bus, "write_health.json", e)
    try:
        with open(mp, "w", encoding="utf-8") as f:
            f.write(_md(rep))
        try:
            os.chmod(mp, 0o600)
        except Exception:
            pass
    except Exception as e:
        _err(bus, "write_health.md", e)
    return jp, mp, rep


class WPHealthAgent(Agent):
    name = "WPHealthAgent"

    def followup(self, bus, http):
        if bus.data.get("_wphealth_done"):
            return
        bus.data["_wphealth_done"] = True
        try:
            base = _root(bus) or getattr(bus, "target", "")
            known = bool(bus.data.get("wp"))
            if not known:
                try:
                    for f in (getattr(bus, "findings", None) or []):
                        blob = (str(f.get("category", "")) + " " + str(f.get("name", ""))).lower()
                        if "wp" in blob or "wordpress" in blob:
                            known = True
                            break
                except Exception:
                    pass
            checks = run_checks(http, base, full=(True if known else None))
            jp, mp, rep = write_health(bus, checks)
            su = rep.get("summary") or {}
            fails = [c.get("name") for c in checks if not c.get("ok")]
            try:
                bus.add_finding("WP saglik: %d/%d kontrol OK" % (su.get("checks_ok", 0), su.get("checks_total", 0)),
                                "Info", getattr(bus, "target", ""),
                                detail=("Basarisiz: " + ", ".join(fails[:10])) if fails else "Tum WP kontrolleri OK",
                                evidence="%s | %s" % (jp, mp), how="WPHealthAgent",
                                category="WP-Health", confidence="kesin", verification=["wp_health"])
            except Exception:
                pass
            try:
                bus.log(" [wp-health] %d/%d kontrol OK | hata=%d -> %s" % (
                    su.get("checks_ok", 0), su.get("checks_total", 0), su.get("errors", 0), jp))
            except Exception:
                pass
        except Exception as e:
            _err(bus, "WPHealthAgent.followup", e)
