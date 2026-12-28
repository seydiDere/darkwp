# agents/tier7.py — DarkWP otonomi: SessionManager + multi-session IDOR
import sys, threading, requests
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


class SessionManager:
    def __init__(self):
        self.sessions = {}
        self._lock = threading.Lock()

    def login(self, name, lf, user, pw):
        try:
            data = dict(lf.get("data") or {})
            if lf.get("user"): data[lf["user"]] = user
            if lf.get("pw"):   data[lf["pw"]] = pw
            s = requests.Session(); s.verify = False
            url = lf["url"]
            if (lf.get("method") or "POST").upper() == "GET":
                r = s.get(url, params=data, timeout=15, verify=False, allow_redirects=True)
            else:
                r = s.post(url, data=data, timeout=15, verify=False, allow_redirects=True)
            body = (r.text or "").lower()
            ok = False
            if r.status_code < 400:
                if any(w in body for w in ("logout","dashboard","welcome","hosgeldin","sign out","my account","profile","admin")):
                    ok = True
            urlnow = (r.url or "").lower()
            if any(x in urlnow for x in ("dashboard","account","profile","admin")) and "login" not in urlnow and "signin" not in urlnow:
                ok = True
            if ok:
                with self._lock:
                    self.sessions[name] = {"sess": s, "authenticated": True, "user": user}
                return True
        except Exception:
            pass
        return False

    def request(self, name, method, url, **kw):
        with self._lock:
            sess = self.sessions.get(name)
        if not sess: return None
        try:
            kw.setdefault("timeout", 15); kw.setdefault("verify", False)
            return sess["sess"].request(method, url, **kw)
        except Exception:
            return None

    def authenticated_names(self):
        with self._lock:
            return [n for n, s in self.sessions.items() if s.get("authenticated") or s.get("anon")]


def _from_http(http):
    s = requests.Session(); s.verify = False
    try:
        jar = getattr(http, "_shared_cookies", None)
        if jar is not None:
            try: s.cookies.update(jar)
            except Exception:
                for c in jar:
                    try: s.cookies.set(c.name, c.value, domain=c.domain, path=c.path)
                    except Exception: pass
    except Exception: pass
    return s


class MultiSessionIDORAgent(Agent):
    name = "MultiSessionIDORAgent"
    def followup(self, bus, http):
        if not bus.login_forms: return
        if bus.data.get("_ms_idor_ran"): return
        bus.data["_ms_idor_ran"] = True
        creds = list(getattr(dw, "DEFAULT_CREDS", []) or [])[:6]
        if not creds: return
        bus.log("\n[A54] MultiSessionIDORAgent")
        sm = SessionManager()
        # 1) mevcut oturum
        if bus.data.get("authenticated"):
            try: sm.sessions["auth"] = {"sess": _from_http(http), "authenticated": True}
            except Exception: pass
        # 2) default creds ile ek oturum dene (ilk login form)
        lf = bus.login_forms[0]
        opened = 0
        for ci, (u, p) in enumerate(creds):
            if getattr(bus, "stopping", None) and bus.stopping(): break
            if sm.login("cred%d" % ci, lf, u, p): opened += 1
            if opened >= 2: break
        # 3) anon
        if "anon" not in sm.sessions:
            try:
                s = requests.Session(); s.verify = False
                sm.sessions["anon"] = {"sess": s, "authenticated": False, "anon": True}
            except Exception: pass
        names = sm.authenticated_names()
        bus.log("  [sessions] %d oturum: %s" % (len(names), ", ".join(names) or "-"))
        if len(names) < 2: return
        tested = 0
        for pnt in (bus.points or [])[:12]:
            if getattr(bus, "stopping", None) and bus.stopping(): break
            url = pnt.get("url"); method = (pnt.get("method") or "GET").upper(); data = pnt.get("data") or {}
            if not url: continue
            outs = []
            for nm in names[:4]:
                try:
                    if method == "GET":
                        r = sm.request(nm, "GET", url, params=data)
                    else:
                        r = sm.request(nm, method, url, data=data)
                    if r is not None: outs.append((nm, r.status_code, r.text or ""))
                except Exception: pass
            if len(outs) >= 2:
                ok_outs = [o for o in outs if o[1] == 200 and len(o[2]) > 120]
                if len(ok_outs) >= 2:
                    base = ok_outs[0][2]
                    for o in ok_outs[1:]:
                        if dw.ratio(base, o[2]) < 0.85:
                            bus.add_finding("IDOR (multi-session)", "High", url,
                                detail="Farkli oturumlar farkli icerik goruyor",
                                evidence=("%s vs %s | len=%d/%d" % (ok_outs[0][0], o[0], len(base), len(o[2])))[:300],
                                exploited=True, confidence="olası",
                                how="multi-session karsilastirma", category="IDOR")
                            tested += 1
                            break
            if tested >= 5: break
        bus.log("  [sessions] %d IDOR adayi" % tested)
