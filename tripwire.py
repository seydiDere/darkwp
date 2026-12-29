#!/usr/bin/env python3
# tripwire.py — reNgine tarzi "tripwire": kayitli kural -> yeni bulgu -> bildirim / rescan
#   python tripwire.py list
#   python tripwire.py add --name kritik-yeni --severity High,Critical
#   python tripwire.py add --name wp-yeni --category WP --match "kullanici|plugin" --webhook https://...
#   python tripwire.py check                 (en yeni iki raporu karsilastirir)
#   python tripwire.py check --report rapor_X.json
#   python tripwire.py watch --every 3600 --cmd "python engines.py run wpfast -u https://site"
import argparse, glob, json, os, re, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(ROOT, "tripwires.json")
HITS = os.path.join(ROOT, "tripwire_hits.jsonl")


def _findings(d):
    if isinstance(d, list):
        return [x for x in d if isinstance(x, dict)]
    if isinstance(d, dict):
        for k in ("findings", "bulgular", "results"):
            v = d.get(k)
            if isinstance(v, list):
                return [x for x in v if isinstance(x, dict)]
        for v in d.values():
            if isinstance(v, dict):
                r = _findings(v)
                if r:
                    return r
    return []


def _load_report(path):
    try:
        with open(path, encoding="utf-8") as f:
            return _findings(json.load(f))
    except Exception:
        return []


def _key(f):
    return (str(f.get("name", "")).lower().strip(), str(f.get("url", "")).lower().strip())


def _latest_reports(n=2):
    fs = sorted(glob.glob(os.path.join(ROOT, "rapor_*.json")), key=os.path.getmtime)
    return fs[-n:]


def _cfg_load():
    try:
        with open(CFG, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("tripwires"), list):
            return d
    except Exception:
        pass
    d = {"tripwires": [{"name": "kritik-yeni", "severity": ["High", "Critical"], "category": "",
                        "match": "", "new_only": True, "webhook": "", "rescan": ""}]}
    _cfg_save(d)
    return d


def _cfg_save(d):
    try:
        with open(CFG, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)
        try:
            os.chmod(CFG, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _match(rule, f):
    sev = str(f.get("severity", "")).lower()
    if rule.get("severity"):
        want = [str(x).lower() for x in rule["severity"]]
        if sev not in want:
            return False
    cat = str(rule.get("category", "") or "").lower()
    if cat and cat not in str(f.get("category", "")).lower():
        return False
    rx = rule.get("match") or ""
    if rx:
        blob = " ".join(str(f.get(k, "") or "") for k in ("name", "url", "detail", "evidence"))
        try:
            if not re.search(rx, blob, re.I):
                return False
        except Exception:
            pass
    return True


def _notify(rule, rec):
    url = (rule.get("webhook") or "").strip()
    if not url:
        return
    try:
        import requests
        requests.post(url, json=rec, timeout=10)
    except Exception:
        pass


def cmd_check(args):
    cfg = _cfg_load()
    if getattr(args, "report", None):
        reps = [args.report]
    else:
        reps = _latest_reports(2)
    if not reps:
        print("[!] rapor_*.json bulunamadi")
        return 1
    cur_path = reps[-1]
    cur = _load_report(cur_path)
    prev_keys = set()
    if len(reps) >= 2:
        prev = _load_report(reps[-2])
        prev_keys = set(_key(f) for f in prev)
    new = [f for f in cur if _key(f) not in prev_keys] if prev_keys else list(cur)
    hits = 0
    for rule in cfg.get("tripwires", []):
        pool = new if rule.get("new_only", True) else cur
        for f in pool:
            if _match(rule, f):
                hits += 1
                rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "rule": rule.get("name", ""),
                       "severity": f.get("severity"), "name": f.get("name"),
                       "url": f.get("url"), "report": cur_path}
                print("  [HIT] %-14s %s | %s" % (rule.get("name", ""), f.get("name"), f.get("url")))
                try:
                    with open(HITS, "a", encoding="utf-8") as hf:
                        hf.write(json.dumps(rec, ensure_ascii=False) + "\n")
                except Exception:
                    pass
                _notify(rule, rec)
                if rule.get("rescan"):
                    try:
                        subprocess.call(rule["rescan"], shell=True, cwd=ROOT)
                    except Exception:
                        pass
    print("tripwire: %d kural | %d hit | rapor=%s | yeni=%d/%d" % (
        len(cfg.get("tripwires", [])), hits, os.path.basename(cur_path), len(new), len(cur)))
    return 0


def cmd_add(a):
    cfg = _cfg_load()
    rule = {"name": a.name,
            "severity": [s.strip() for s in (a.severity or "").split(",") if s.strip()],
            "category": a.category or "", "match": a.match or "",
            "new_only": bool(getattr(a, "new_only", True)),
            "webhook": a.webhook or "", "rescan": a.rescan or ""}
    cfg["tripwires"] = [t for t in cfg.get("tripwires", []) if t.get("name") != a.name] + [rule]
    _cfg_save(cfg)
    print("tripwire eklendi:", a.name)
    return 0


def cmd_list(args):
    cfg = _cfg_load()
    for t in cfg.get("tripwires", []):
        print("- %-14s sev=%s cat=%s rx=%s new_only=%s webhook=%s rescan=%s" % (
            t.get("name"), t.get("severity"), t.get("category") or "-", t.get("match") or "-",
            t.get("new_only", True), (t.get("webhook") or "-"), (t.get("rescan") or "-")))
    return 0


def cmd_rm(a):
    cfg = _cfg_load()
    cfg["tripwires"] = [t for t in cfg.get("tripwires", []) if t.get("name") != a.name]
    _cfg_save(cfg)
    print("silindi:", a.name)
    return 0


def cmd_watch(a):
    n = 0
    while True:
        n += 1
        print("\n=== watch #%d  %s ===" % (n, time.strftime("%Y-%m-%d %H:%M:%S")))
        rc = getattr(a, "run_cmd", "")
        if rc:
            try:
                subprocess.call(rc, shell=True, cwd=ROOT)
            except Exception as e:
                print("  cmd hata:", e)
        try:
            cmd_check(argparse.Namespace(report=None))
        except Exception as e:
            print("  check hata:", e)
        if getattr(a, "once", False):
            break
        print("  sonraki: %d sn sonra (Ctrl+C ile durdur)" % a.every)
        try:
            time.sleep(max(10, a.every))
        except KeyboardInterrupt:
            break
    return 0


def main():
    ap = argparse.ArgumentParser(prog="tripwire.py")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("check")
    p.add_argument("--report", default=None)
    p = sub.add_parser("add")
    p.add_argument("--name", required=True)
    p.add_argument("--severity", default="High,Critical")
    p.add_argument("--category", default="")
    p.add_argument("--match", default="")
    p.add_argument("--webhook", default="")
    p.add_argument("--rescan", default="")
    p.add_argument("--all", dest="new_only", action="store_false", help="eski bulgulari da degerlendir")
    p.set_defaults(new_only=True)
    sub.add_parser("list")
    p = sub.add_parser("rm")
    p.add_argument("--name", required=True)
    p = sub.add_parser("watch")
    p.add_argument("--every", type=int, default=3600)
    p.add_argument("--cmd", dest="run_cmd", default="")
    p.add_argument("--once", action="store_true")
    a = ap.parse_args()
    if a.cmd in (None, "check"):
        return cmd_check(a)
    if a.cmd == "add":
        return cmd_add(a)
    if a.cmd == "list":
        return cmd_list(a)
    if a.cmd == "rm":
        return cmd_rm(a)
    if a.cmd == "watch":
        return cmd_watch(a)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
