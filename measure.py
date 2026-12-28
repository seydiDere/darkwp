#!/usr/bin/env python3
# measure.py — DarkWP: hedef tara + rapordaki bulguları ground_truth ile puanla
import argparse, subprocess, re, os, sys, glob, time, datetime
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.abspath(__file__))
TRUTH_DIR = os.path.join(ROOT, "ground_truth")
DEFAULT_TARGETS = [
    "https://public-firing-range.appspot.com",
    "http://testphp.vulnweb.com",
]


def latest_report(host):
    pat = os.path.join(ROOT, "rapor_%s_*.json" % host.replace(":", "_"))
    fs = glob.glob(pat)
    return max(fs, key=os.path.getmtime) if fs else None


def truth_for(host):
    p = os.path.join(TRUTH_DIR, host.replace(":", "_") + ".json")
    return p if os.path.exists(p) else None


def score(report, truth):
    try:
        r = subprocess.run([sys.executable, os.path.join(ROOT, "fp_score.py"),
                            "--report", report, "--truth", truth],
                           cwd=ROOT, capture_output=True, text=True, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"Precision:\s*([0-9.]+)\s*\|\s*Recall:\s*([0-9.]+)\s*\|\s*F1:\s*([0-9.]+)", out)
        if m:
            return float(m.group(1)), float(m.group(2)), float(m.group(3))
    except Exception:
        pass
    return None, None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="*", default=None)
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--max-requests", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--skip", default="browser,tool")
    ap.add_argument("--min-confidence", default=None)
    ap.add_argument("--hide-info", action="store_true")
    args = ap.parse_args()

    targets = args.targets or DEFAULT_TARGETS
    rows = []
    for t in targets:
        print("→", t)
        cmd = [sys.executable, os.path.join(ROOT, "darkwp.py"), "-u", t,
               "--skip", args.skip, "--threads", str(args.threads),
               "--max-seconds", str(args.seconds), "--max-requests", str(args.max_requests),
               "--timeout", str(args.timeout)]
        if args.min_confidence: cmd += ["--min-confidence", args.min_confidence]
        if args.hide_info: cmd.append("--hide-info")
        t0 = time.time(); rc = 0; out = ""
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                               timeout=args.seconds + 240)
            out = (p.stdout or "") + "\n" + (p.stderr or ""); rc = p.returncode
        except Exception as e:
            out = "HATA: %s" % e; rc = -1
        el = time.time() - t0
        m = re.search(r"Bulgu:\s*(\d+)\s*\|\s*Exploited:\s*(\d+)\s*\|\s*Yeni:\s*(\d+)\s*\|\s*Risk:\s*(\d+)/100\s*\|\s*Istek:\s*(\d+)", out)
        bulgu = exploited = yeni = risk = istek = 0
        if m:
            bulgu, exploited, yeni, risk, istek = map(int, m.groups())
        host = urlsplit(t).netloc
        rep = latest_report(host); tr = truth_for(host)
        prec = rec = f1 = None
        if rep and tr:
            prec, rec, f1 = score(rep, tr)
        rows.append((t, bulgu, exploited, risk, istek, el, rc, prec, rec, f1, rep or "-", tr or "-"))
        print("   Bulgu:%d Exploited:%d Risk:%d Istek:%d Sure:%.0fs rc=%d | P:%s R:%s F1:%s" % (
            bulgu, exploited, risk, istek, el, rc, prec, rec, f1))

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    outpath = os.path.join(ROOT, "measure_%s.md" % ts)
    with open(outpath, "w", encoding="utf-8") as f:
        f.write("# DarkWP Measure %s\n\n" % ts)
        f.write("| Hedef | Bulgu | Exploited | Risk | Istek | Sure(s) | rc | Precision | Recall | F1 |\n")
        f.write("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in rows:
            f.write("| %s | %d | %d | %d | %d | %.0f | %d | %s | %s | %s |\n" % (
                r[0], r[1], r[2], r[3], r[4], r[5], r[6],
                r[7] if r[7] is not None else "-",
                r[8] if r[8] is not None else "-",
                r[9] if r[9] is not None else "-"))
    print("\nOzet:", outpath)


if __name__ == "__main__":
    main()
