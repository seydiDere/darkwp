# agents/tier32.py — PentestGPT tarzi PTT (Pentesting Task Tree) + TaskLease + evidence gate
# darkwp_ptt_<host>.json : gorev agaci (discover/enumerate/test/exploit/verify/recover)
# Gorevler: status (open/in_progress/done/blocked), attempts, evidence[], deps[], lease{}
import sys, os, re, json, time, threading

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent

_LOCK = threading.Lock()
TYPES = ("discover", "enumerate", "test", "exploit", "verify", "recover")


def _now():
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception:
        return ""


def _host(bus):
    try:
        h = getattr(bus, "host", None) or getattr(bus, "domain", None) or ""
        return re.sub(r"[^a-z0-9._-]", "_", str(h).lower()) or "target"
    except Exception:
        return "target"


def _path(bus):
    return "darkwp_ptt_%s.json" % _host(bus)


def _load(bus):
    p = _path(bus)
    try:
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("tasks"), list):
                return d
    except Exception:
        pass
    return {"host": _host(bus), "created": _now(), "updated": _now(), "revision": 0, "tasks": []}


def _save(bus, d):
    try:
        d["updated"] = _now()
        d["revision"] = int(d.get("revision", 0)) + 1
        p = _path(bus)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False, default=str)
        os.replace(tmp, p)
        try:
            os.chmod(p, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _next_id(d):
    n = 0
    for t in d.get("tasks", []):
        try:
            n = max(n, int(str(t.get("id", "T0")).lstrip("T") or 0))
        except Exception:
            pass
    return "T%d" % (n + 1)


def _find(d, ttype, title):
    for t in d.get("tasks", []):
        if t.get("type") == ttype and t.get("title") == title:
            return t
    return None


def _task(d, ttype, title, status="open"):
    t = _find(d, ttype, title)
    if t is not None:
        t["status"] = status
        t["updated"] = _now()
        return t
    t = {"id": _next_id(d), "type": ttype, "title": title, "status": status,
         "attempts": 0, "evidence": [], "deps": [], "note": "", "updated": _now()}
    d.setdefault("tasks", []).append(t)
    return t


def _lease(d, ttype, title, owner="supervisor", ttl=600):
    t = _task(d, ttype, title, status="in_progress")
    t["lease"] = {"owner": owner, "until": round(time.time() + ttl, 0)}
    t["attempts"] = int(t.get("attempts", 0)) + 1
    return t


def _release(d, ttype, title):
    t = _find(d, ttype, title)
    if t is not None:
        t.pop("lease", None)


def _finish(d, ttype, title, ok, evidence=None):
    t = _task(d, ttype, title)
    ev = [str(x) for x in (evidence or [])]
    t["evidence"] = ev
    t["attempts"] = int(t.get("attempts", 0)) + 1
    t["updated"] = _now()
    # EVIDENCE GATE: 'done' olabilmek icin en az 1 kanit sart
    if ok and ev:
        t["status"] = "done"
    else:
        t["status"] = "blocked"
        if not t.get("note"):
            t["note"] = "kanit yok"
    _release(d, ttype, title)
    return t


class PTTAgent(Agent):
    name = "PTTAgent"

    def discover(self, bus, http):
        with _LOCK:
            d = _load(bus)
            _lease(d, "discover", "recon + crawl")
            _save(bus, d)

    def followup(self, bus, http):
        with _LOCK:
            d = _load(bus)
            links = points = cands = finds = expl = verified = errs = 0
            try:
                links = len(getattr(bus, "links", None) or [])
            except Exception:
                pass
            try:
                points = len(getattr(bus, "points", None) or [])
            except Exception:
                pass
            try:
                cands = len(getattr(bus, "candidates", None) or [])
            except Exception:
                pass
            try:
                for f in (getattr(bus, "findings", None) or []):
                    if isinstance(f, dict):
                        finds += 1
                        if f.get("exploited"):
                            expl += 1
                        if f.get("verified"):
                            verified += 1
            except Exception:
                pass
            try:
                errs = len(getattr(bus, "errors", None) or [])
            except Exception:
                pass

            _finish(d, "discover", "recon + crawl", (links + points) > 0,
                    ["links=%d points=%d" % (links, points)])
            _finish(d, "enumerate", "endpoint + parametre kesfi", links > 0,
                    ["links=%d points=%d" % (links, points), "candidates=%d" % cands])
            _finish(d, "test", "vuln testleri", finds > 0,
                    ["findings=%d verified=%d" % (finds, verified)])
            _finish(d, "exploit", "somuru zinciri", expl > 0, ["exploited=%d" % expl])
            _finish(d, "verify", "kanit dogrulama", verified > 0,
                    ["verified=%d/%d" % (verified, finds)])
            _finish(d, "recover", "hata toparlama", errs == 0, ["errors=%d" % errs])
            _save(bus, d)
            try:
                st = {}
                for t in d.get("tasks", []):
                    st[t.get("status")] = st.get(t.get("status"), 0) + 1
                bus.log(" [ptt] %d gorev | %s | %s" % (len(d.get("tasks", [])), st, _path(bus)))
            except Exception:
                pass
