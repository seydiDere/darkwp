#!/usr/bin/env python3
# darkwp_ai.py — DarkWP otonom dongu: tara -> durum -> LLM (Refuseless) plan -> sonraki tur
#   python darkwp_ai.py -u https://site --engine wpfast --rounds 2
import argparse, glob, json, os, subprocess, sys, time
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

import llm
import darkwp as dw          # tier35'in dw.Agent'i bulmasi icin once
from agents import tier35 as t35
import darkdiff


def _newest(pat):
    fs = sorted(glob.glob(os.path.join(ROOT, pat)), key=os.path.getmtime)
    return fs[-1] if fs else None


def _ptt_path(target):
    h = urlsplit(target if "://" in target else "https://" + target).netloc
    return os.path.join(ROOT, "darkwp_ptt_%s.json" % h.replace(":", "_").lower())


def _append_ptt(path, plan):
    d = {"host": os.path.basename(path)[11:-5], "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
         "updated": "", "revision": 0, "tasks": []}
    if os.path.exists(path):
        try:
            d = json.load(open(path, encoding="utf-8"))
        except Exception:
            pass
    n = 0
    for t in d.get("tasks", []):
        try:
            n = max(n, int(str(t.get("id", "T0")).lstrip("T") or 0))
        except Exception:
            pass
    added = 0
    for t in (plan.get("tasks") or [])[:5]:
        if not isinstance(t, dict):
            continue
        n += 1
        d.setdefault("tasks", []).append({
            "id": "T%d" % n, "type": str(t.get("type") or "test")[:20],
            "title": str(t.get("title") or t.get("why") or "ai gorevi")[:120],
            "status": "open", "attempts": 0, "evidence": [], "deps": [],
            "note": str(t.get("why") or "")[:200], "updated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "src": "ai"})
        added += 1
    if added:
        d["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        d["revision"] = int(d.get("revision", 0)) + 1
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)
        os.replace(path + ".tmp", path)
    return added


def main():
    ap = argparse.ArgumentParser(prog="darkwp_ai.py")
    ap.add_argument("-u", "--target", required=True)
    ap.add_argument("--engine", default="wpfast")
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--extra", default=None)
    a = ap.parse_args()
    t = a.target if "://" in a.target else "https://" + a.target
    for rnd in range(1, a.rounds + 1):
        print("\n" + "=" * 66)
        print("AI ROUND %d/%d | engine=%s | %s" % (rnd, a.rounds, a.engine, time.strftime("%H:%M:%S")))
        print("=" * 66)
        cmd = [sys.executable, os.path.join(ROOT, "engines.py"), "run", a.engine, "-u", t]
        if rnd > 1:
            cmd += ["--set", "resume=1"]
        if a.extra:
            cmd += ["--extra", a.extra]
        subprocess.call(cmd, cwd=ROOT)
        rep = _newest("rapor_*.json")
        if not rep:
            print("[!] rapor yok, dur")
            break
        fs = darkdiff._load(rep)
        finds = ["%s | %s | %s" % (f.get("severity"), f.get("name"), f.get("url")) for f in fs[-15:]]
        pth = _ptt_path(t)
        ptt = {}
        if os.path.exists(pth):
            try:
                ptt = json.load(open(pth, encoding="utf-8"))
            except Exception:
                ptt = {}
        tasks_brief = ["%s %s %s" % (x.get("type"), x.get("status"), x.get("title"))
                       for x in ptt.get("tasks", [])][-12:]
        st = {"target": t, "round": rnd, "findings": finds, "ptt_tasks": tasks_brief,
              "ptt_revision": ptt.get("revision")}
        p = ("DURUM (JSON):\n" + json.dumps(st, ensure_ascii=False)[:6000]
             + "\n\nSoru: Bu turdan sonra siradaki en degerli adim ne? JSON plan dondur.")
        txt = llm.chat([{"role": "user", "content": p}], system=t35.SYSTEM,
                       json_mode=True, max_tokens=800, reasoning="off")
        plan = t35._clean_json(txt) or {}
        if not isinstance(plan, dict):
            plan = {}
        print("\nAI PLAN:", json.dumps(plan, ensure_ascii=False)[:800])
        added = _append_ptt(pth, plan)
        print("PTT: +%d ai gorevi -> %s" % (added, os.path.basename(pth)))
        if str(plan.get("decision", "")).lower() == "stop":
            print("AI: stop -> dongu bitti")
            break
        if rnd < a.rounds:
            print("sonraki tur: 3 sn sonra...")
            time.sleep(3)
    print("\nBITTI. PTT:", _ptt_path(t))
    return 0


if __name__ == "__main__":
    sys.exit(main())
