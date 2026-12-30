# agents/tier35.py — v23/6: AIPlannerAgent — LLM (Refuseless) durum -> JSON plan -> PTT + probes
import sys, os, re, json, time
from urllib.parse import urlsplit

dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent

try:
    import llm as _llm
except Exception:
    _llm = None

MAX_CALLS = 1
TASK_TYPES = ("discover", "enumerate", "test", "exploit", "verify", "recover")
SYSTEM = ("Sen DarkWP adli otonom web pentest sisteminin beynisin. "
          "Sadece JSON dondur: {\"decision\":\"continue|stop\","
          "\"tasks\":[{\"type\":\"test\",\"title\":\"...\",\"why\":\"...\"}],"
          "\"probes\":[{\"url\":\"https://...\",\"why\":\"...\"}],"
          "\"notes\":\"...\"} "
          "Gorev tipleri: discover, enumerate, test, exploit, verify, recover. "
          "En fazla 3 gorev, 3 probe. Emin degilsen bos liste ver. Uydurma URL yazma.")


def _host(bus):
    h = getattr(bus, "host", None) or getattr(bus, "domain", None) or "target"
    return re.sub(r"[^a-z0-9._-]", "_", str(h).lower())


def _state(bus):
    data = getattr(bus, "data", None) or {}
    try:
        links = list(getattr(bus, "links", None) or [])[:200]
    except Exception:
        links = []
    try:
        points = len(getattr(bus, "points", None) or [])
    except Exception:
        points = 0
    try:
        cands = [{"type": c.get("type"), "url": c.get("url"), "param": c.get("param")}
                 for c in (getattr(bus, "candidates", None) or [])[:10] if isinstance(c, dict)]
    except Exception:
        cands = []
    finds = []
    try:
        for f in (getattr(bus, "findings", None) or [])[-15:]:
            if isinstance(f, dict):
                finds.append("%s | %s | %s" % (f.get("severity"), f.get("name"), f.get("url")))
    except Exception:
        pass
    w = data.get("wp")
    wpv = {"version": w.get("version")} if isinstance(w, dict) else None
    return {"target": getattr(bus, "target", ""),
            "tech": (data.get("tech") or [])[:8], "waf": data.get("waf"),
            "links": len(links), "points": points, "sample_links": links[:15],
            "candidates": cands, "findings": finds, "wp": wpv,
            "errors": len(getattr(bus, "errors", None) or [])}


def _clean_json(txt):
    if not txt:
        return None
    t = txt.strip()
    t = re.sub(r"^```(?:json)?", "", t, flags=re.I).strip()
    t = re.sub(r"```$", "", t).strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    m = re.search(r"\{.*\}", t, re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except Exception:
            pass
    return None


def _netloc(u):
    try:
        return urlsplit(u).netloc
    except Exception:
        return ""


class AIPlannerAgent(Agent):
    name = "AIPlannerAgent"

    def followup(self, bus, http):
        if os.environ.get("DARKWP_AI", "1") in ("0", "false", "off", "False"):
            return
        if _llm is None:
            return
        try:
            if int(bus.data.get("_ai_calls", 0)) >= MAX_CALLS:
                return
        except Exception:
            pass
        try:
            st = _state(bus)
            prompt = ("DURUM (JSON):\n" + json.dumps(st, ensure_ascii=False)[:6000]
                      + "\n\nSoru: Bu taramada siradaki en degerli adim ne? JSON plan dondur.")
            bus.data["_ai_calls"] = int(bus.data.get("_ai_calls", 0)) + 1
            txt = _llm.chat([{"role": "user", "content": prompt}], system=SYSTEM,
                            json_mode=True, max_tokens=800, reasoning="off")
            plan = _clean_json(txt)
            if not isinstance(plan, dict):
                plan = {"decision": "continue", "tasks": [], "probes": [], "notes": (txt or "")[:300]}
            self._apply(bus, plan)
            bus.data["ai_plan"] = plan
            try:
                bus.log(" [ai] karar=%s | gorev=%d | probe=%d" % (
                    plan.get("decision"), len(plan.get("tasks") or []), len(plan.get("probes") or [])))
            except Exception:
                pass
        except Exception as e:
            try:
                bus.log(" [ai] hata: %s" % str(e)[:120])
            except Exception:
                pass

    def _apply(self, bus, plan):
        for p in (plan.get("probes") or [])[:5]:
            u = p.get("url") if isinstance(p, dict) else str(p)
            if not u or not isinstance(u, str) or not u.startswith("http"):
                continue
            try:
                if _netloc(u) == getattr(bus, "host", None):
                    bus.add_link(u)
            except Exception:
                pass
        try:
            hp = _host(bus)
            pth = "darkwp_ptt_%s.json" % hp
            d = {"host": hp, "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
                 "updated": "", "revision": 0, "tasks": []}
            if os.path.exists(pth):
                try:
                    with open(pth, encoding="utf-8") as f:
                        d = json.load(f)
                except Exception:
                    pass
            n2 = 0
            for x in d.get("tasks", []):
                try:
                    n2 = max(n2, int(str(x.get("id", "T0")).lstrip("T") or 0))
                except Exception:
                    pass
            added = 0
            for t in (plan.get("tasks") or [])[:5]:
                if not isinstance(t, dict):
                    continue
                tt = str(t.get("type") or "test").lower()
                if tt not in TASK_TYPES:
                    tt = "recover"
                n2 += 1
                d.setdefault("tasks", []).append({
                    "id": "T%d" % n2, "type": tt,
                    "title": str(t.get("title") or t.get("why") or "ai gorevi")[:120],
                    "status": "open", "attempts": 0, "evidence": [], "deps": [],
                    "note": str(t.get("why") or "")[:200],
                    "updated": time.strftime("%Y-%m-%dT%H:%M:%S"), "src": "ai"})
                added += 1
            if added:
                d["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                d["revision"] = int(d.get("revision", 0)) + 1
                tmp = pth + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(d, f, indent=2, ensure_ascii=False)
                os.replace(tmp, pth)
                try:
                    os.chmod(pth, 0o600)
                except Exception:
                    pass
        except Exception:
            pass
