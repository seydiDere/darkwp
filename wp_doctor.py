#!/usr/bin/env python3
# wp_doctor.py — DarkWP WP tani (tek hedef): ne calisti / ne calismadi + wp_errors + wp_health
import argparse, os, sys
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
try:
    os.chdir(ROOT)
except Exception:
    pass

import darkwp as dw
from agents import tier30 as wp30


def _note(c):
    try:
        code = int(c.get("status") or 0)
    except Exception:
        code = 0
    det = str(c.get("detail", "") or "").lower()
    if "timeout" in det or "zaman" in det:
        return "(timeout)"
    if code == 0:
        return "(yanit yok)"
    if code == 404:
        return "(yok)"
    if code == 403:
        return "(engel/WAF?)"
    if code in (301, 302, 303, 307, 308):
        return "(yonlendirme)"
    if code in (429, 434):
        return "(WAF/limit?)"
    return ""


def main():
    ap = argparse.ArgumentParser(prog="wp_doctor.py")
    ap.add_argument("-u", "--target", required=True)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--full", action="store_true", help="otomatik tespiti beklemeden tum kontrolleri calistir")
    ap.add_argument("--quick", action="store_true", help="sadece ilk 3 tespit kontrolu")
    a = ap.parse_args()
    t = a.target if "://" in a.target else "https://" + a.target
    sp = urlsplit(t)
    base = (sp.scheme or "https") + "://" + sp.netloc
    host = (sp.hostname or "target").replace(":", "_")
    cfg = {"target": t, "threads": 1, "timeout": a.timeout, "max_pages": 1, "depth": 0,
           "max_points": 1, "logpath": "wp_doctor_%s.log" % host, "max_requests": 200,
           "jitter": 0, "proxy": None, "oob": None, "webhook": None, "headers": {},
           "qtable": {}, "exclude": None, "epss": False, "max_seconds": 0}
    bus = dw.Bus(cfg)
    try:
        http = dw.Http(bus, a.timeout)
    except Exception:
        http = dw.Http(bus)
    full = False if a.quick else (True if a.full else None)
    checks = wp30.run_checks(http, base, full=full)
    jp, mp, rep = wp30.write_health(bus, checks)
    print("")
    for c in checks:
        st = "OK  " if c.get("ok") else "FAIL"
        det = str(c.get("detail", "") or "").replace("\n", " ")[:52]
        nt = "" if c.get("ok") else _note(c)
        print("[%s] %-18s %-4s %5sms %s %s" % (
            st, str(c.get("name", ""))[:18], c.get("status", 0), c.get("ms", 0), nt, det))
    su = rep.get("summary") or {}
    print("-" * 60)
    print("OZET: %d/%d kontrol OK | hata=%d | wp bulgusu=%d" % (
        su.get("checks_ok", 0), su.get("checks_total", 0), su.get("errors", 0), su.get("wp_findings", 0)))
    print("JSON:", jp)
    print("MD  :", mp)
    print("ERR :", wp30._sess(bus).get("err_path"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
