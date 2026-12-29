# agents/tier34.py — v23/4: Soft404Agent + soft404_hit() (kalibre fuzzing imzasi)
# 3 rastgele yol -> (status, uzunluk, title, hash) imzasi -> bus.data["soft404_sig"]
import sys, os, re, json, time, random, hashlib
from urllib.parse import urljoin, urlsplit

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _root(bus):
    try:
        sp = urlsplit(getattr(bus, "target", "") or "")
        return (sp.scheme or "https") + "://" + (getattr(bus, "host", None) or sp.netloc) + "/"
    except Exception:
        return ""


def _title(text):
    try:
        m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
        if m:
            return re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    except Exception:
        pass
    return ""


def _sigm(r):
    if not r:
        return None
    t = r.text or ""
    return {"status": int(getattr(r, "status_code", 0) or 0), "len": len(t),
            "title": _title(t), "hash": hashlib.md5(t[:2000].encode("utf-8", "ignore")).hexdigest()}


def soft404_hit(bus, r):
    """True: r bir soft-404 (rastgele yol) yaniti gibi gorunuyor."""
    try:
        sig = (getattr(bus, "data", {}) or {}).get("soft404_sig") or {}
        if not sig or not sig.get("soft"):
            return False
        m = _sigm(r)
        if not m:
            return True
        if m["status"] != sig.get("status"):
            return False
        if sig.get("title") and m["title"] == sig.get("title"):
            if abs(m["len"] - int(sig.get("len", 0) or 0)) <= max(30, int(sig.get("len", 0) or 0) // 50):
                return True
        if m["hash"] == sig.get("hash"):
            return True
        if abs(m["len"] - int(sig.get("len", 0) or 0)) <= 20:
            return True
    except Exception:
        pass
    return False


class Soft404Agent(Agent):
    name = "Soft404Agent"

    def discover(self, bus, http):
        if bus.data.get("_soft404_done"):
            return
        bus.data["_soft404_done"] = True
        base = _root(bus)
        if not base:
            return
        try:
            rnd = "%08x" % random.getrandbits(32)
        except Exception:
            rnd = "9f3k2x"
        paths = ["dwp-%s" % rnd, "dwp-%s.html" % rnd, "dwp-%s/?probe=1" % rnd]
        sigs = []
        for p in paths:
            try:
                r = http.request(urljoin(base, p), allow_redirects=False, timeout=10)
            except Exception:
                r = None
            if r is not None:
                sigs.append(_sigm(r))
                if sigs[-1] is None:
                    sigs.pop()
        if not sigs:
            return
        soft = any(s.get("status") == 200 for s in sigs)
        lens = sorted(s.get("len", 0) for s in sigs if s.get("status") == 200) or sorted(s.get("len", 0) for s in sigs)
        med = lens[len(lens) // 2] if lens else 0
        one = sigs[0]
        sig = {"soft": bool(soft), "len": int(med), "status": int(one.get("status", 0)),
               "title": one.get("title", ""), "hash": one.get("hash", "")}
        bus.data["soft404_sig"] = sig
        if soft:
            try:
                bus.data["soft404_len"] = int(med)
            except Exception:
                pass
        try:
            hp = re.sub(r"[^a-z0-9._-]", "_", (getattr(bus, "host", "") or "target").lower())
            pth = "soft404_%s.json" % hp
            with open(pth, "w", encoding="utf-8") as f:
                json.dump({"host": hp, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                           "soft": bool(soft), "probes": sigs, "sig": sig}, f,
                          indent=2, ensure_ascii=False)
            try:
                os.chmod(pth, 0o600)
            except Exception:
                pass
        except Exception:
            pass
        try:
            bus.log(" [soft404] soft=%s len=%d status=%s title=%r" % (
                soft, med, one.get("status"), (one.get("title") or "")[:40]))
        except Exception:
            pass
