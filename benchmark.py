#!/usr/bin/env python3
# benchmark.py — DarkWP çoklu hedef koşu + özet (FP ölçümü için)
import argparse, subprocess, re, sys, os, time, datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TARGETS = [
    "https://public-firing-range.appspot.com",
    "http://testphp.vulnweb.com",
    "http://demo.testfire.net",
    "https://ginandjuice.shop",
]

def run_target(target, args):
    cmd = [sys.executable, os.path.join(ROOT, "darkwp.py"), "-u", target,
           "--skip", args.skip, "--threads", str(args.threads),
           "--max-seconds", str(args.seconds), "--max-requests", str(args.max_requests),
           "--timeout", str(args.timeout)]
    if args.min_confidence:
        cmd += ["--min-confidence", args.min_confidence]
    if args.hide_info:
        cmd += ["--hide-info"]
    t0 = time.time()
    rc = 0
    out = ""
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                           timeout=args.seconds + 240)
        out = (p.stdout or "") + "\n" + (p.stderr or "")
        rc = p.returncode
    except Exception as e:
        out = "HATA: %s" % e
        rc = -1
    el = time.time() - t0
    m = re.search(r"Bulgu:\s*(\d+)\s*\|\s*Exploited:\s*(\d+)\s*\|\s*Yeni:\s*(\d+)\s*\|\s*Risk:\s*(\d+)/100\s*\|\s*Istek:\s*(\d+)", out)
    if m:
        return {"bulgu": int(m.group(1)), "exploited": int(m.group(2)),
                "yeni": int(m.group(3)), "risk": int(m.group(4)),
                "istek": int(m.group(5)), "sure": el, "rc": rc}
    return {"bulgu": 0, "exploited": 0, "yeni": 0, "risk": 0, "istek": 0,
            "sure": el, "rc": rc}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="*", default=None)
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--max-requests", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--skip", default="browser,tool")
    ap.add_argument("--min-confidence", default=None)
    ap.add_argument("--hide-info", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    targets = args.targets or DEFAULT_TARGETS
    rows = []
    print("DarkWP benchmark — %d hedef" % len(targets))
    for t in targets:
        print("→ taranıyor:", t)
        r = run_target(t, args)
        rows.append((t, r))
        print("   Bulgu:%d Exploited:%d Yeni:%d Risk:%d Istek:%d Sure:%.0fs rc=%d" % (
            r["bulgu"], r["exploited"], r["yeni"], r["risk"], r["istek"], r["sure"], r["rc"]))

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    outpath = args.out or os.path.join(ROOT, "benchmark_%s.md" % ts)
    with open(outpath, "w", encoding="utf-8") as f:
        f.write("# DarkWP Benchmark %s\n\n" % ts)
        f.write("| Hedef | Bulgu | Exploited | Yeni | Risk | Istek | Sure(s) | rc |\n")
        f.write("|---|---:|---:|---:|---:|---:|---:|---:|\n")
        for t, r in rows:
            f.write("| %s | %d | %d | %d | %d | %d | %.0f | %d |\n" % (
                t, r["bulgu"], r["exploited"], r["yeni"], r["risk"], r["istek"], r["sure"], r["rc"]))
    print("\nOzet dosyasi:", outpath)

if __name__ == "__main__":
    main()
