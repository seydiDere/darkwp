#!/usr/bin/env python3
# darkdiff.py — DarkWP: iki rapor arasindaki farki bulur (reNgine Compare / Osmedeus diff)
import argparse, glob, json, os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))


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


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return _findings(json.load(f))
    except Exception:
        return []


def _key(f):
    return (str(f.get("name", "") or "").strip().lower(),
            str(f.get("url", "") or "").strip().lower())


def _sig(f):
    return (str(f.get("severity", "") or "").lower(), bool(f.get("exploited")),
            str(f.get("detail", "") or "")[:160], str(f.get("evidence", "") or "")[:160])


def diff(old, new):
    om = {}
    for f in old:
        om.setdefault(_key(f), f)
    nm = {}
    for f in new:
        nm.setdefault(_key(f), f)
    added = [nm[k] for k in nm if k not in om]
    removed = [om[k] for k in om if k not in nm]
    changed = []
    for k in nm:
        if k in om and _sig(om[k]) != _sig(nm[k]):
            changed.append((om[k], nm[k]))
    return added, removed, changed


def _fmt(f):
    return "[%s] %s | %s" % (str(f.get("severity", "?")).upper(), f.get("name", ""), f.get("url", ""))


def _md(added, removed, changed, oldp, newp):
    L = ["# DarkWP Diff", "", "- Eski: `%s`" % oldp, "- Yeni: `%s`" % newp, "",
         "- Yeni: **%d** | Kaldirilan: **%d** | Degisen: **%d**" % (
             len(added), len(removed), len(changed)), ""]
    if added:
        L += ["## Yeni Bulgular", ""] + ["- " + _fmt(f) for f in added] + [""]
    if removed:
        L += ["## Kaldirilan Bulgular", ""] + ["- " + _fmt(f) for f in removed] + [""]
    if changed:
        L += ["## Degisen Bulgular", ""]
        for a, b in changed:
            L.append("- %s | %s -> %s" % (a.get("name", ""), a.get("severity", "?"), b.get("severity", "?")))
        L.append("")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(prog="darkdiff.py")
    ap.add_argument("old", nargs="?")
    ap.add_argument("new", nargs="?")
    ap.add_argument("--auto", action="store_true", help="en yeni iki rapor_*.json")
    ap.add_argument("--json", dest="json_out", default=None)
    ap.add_argument("--md", dest="md_out", default=None)
    a = ap.parse_args()
    oldp, newp = a.old, a.new
    if a.auto or not oldp or not newp:
        fs = sorted(glob.glob(os.path.join(ROOT, "rapor_*.json")), key=os.path.getmtime)
        if len(fs) < 2:
            print("[!] en az 2 rapor_*.json gerekli")
            return 1
        oldp, newp = fs[-2], fs[-1]
    old, new = _load(oldp), _load(newp)
    added, removed, changed = diff(old, new)
    print("Diff: %s -> %s" % (os.path.basename(oldp), os.path.basename(newp)))
    print("Yeni: %d | Kaldirilan: %d | Degisen: %d" % (len(added), len(removed), len(changed)))
    for f in added:
        print("  + " + _fmt(f))
    for f in removed:
        print("  - " + _fmt(f))
    for a_, b_ in changed:
        print("  ~ %s | %s -> %s" % (a_.get("name", ""), a_.get("severity", "?"), b_.get("severity", "?")))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump({"old": oldp, "new": newp, "added": added, "removed": removed,
                       "changed": [{"old": x, "new": y} for x, y in changed]},
                      f, indent=2, ensure_ascii=False)
    if a.md_out:
        with open(a.md_out, "w", encoding="utf-8") as f:
            f.write(_md(added, removed, changed, oldp, newp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
