#!/usr/bin/env python3
# fp_score.py — DarkWP rapor JSON ↔ ground truth karşılaştırma (FP/Recall)
import argparse, json, os, sys, glob, re

def _findings(d):
    if isinstance(d, list): return [x for x in d if isinstance(x, dict)]
    if isinstance(d, dict):
        for k in ("findings", "bulgular", "results"):
            v = d.get(k)
            if isinstance(v, list): return [x for x in v if isinstance(x, dict)]
        for v in d.values():
            if isinstance(v, dict):
                r = _findings(v)
                if r: return r
    return []

def _blob(f):
    return " ".join(str(f.get(k, "") or "") for k in
                    ("name", "category", "url", "detail", "evidence", "how")).lower()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=False, default=None, help="rapor_*.json yolu")
    ap.add_argument("--truth", required=False, default=None, help="ground truth json")
    ap.add_argument("--auto", action="store_true", help="en yeni rapor_*.json'u sec")
    args = ap.parse_args()

    rep = args.report
    if args.auto or not rep:
        files = sorted(glob.glob("rapor_*.json"), key=os.path.getmtime)
        if not files:
            print("[!] rapor_*.json bulunamadi"); sys.exit(1)
        rep = files[-1]
    print("Rapor:", rep)

    try:
        data = json.load(open(rep, encoding="utf-8"))
    except Exception as e:
        print("[!] rapor okunamadi:", e); sys.exit(1)

    fs = _findings(data)
    print("Bulgu sayisi:", len(fs))
    if not args.truth:
        return
    try:
        truth = json.load(open(args.truth, encoding="utf-8"))
    except Exception as e:
        print("[!] truth okunamadi:", e); sys.exit(1)

    expected = truth.get("expected") or []
    tp = 0; fn = 0; matched_idx = set()
    print("\nBeklenen -> Eslestirme:")
    for exp in expected:
        toks = exp.get("match") or ([exp.get("name")]
               if exp.get("name") else [])
        found = None
        for i, f in enumerate(fs):
            b = _blob(f)
            if any(str(t).lower() in b for t in toks):
                found = (i, f); break
        if found:
            tp += 1; matched_idx.add(found[0])
            print("  [TP ] %-32s -> %s" % (exp.get("name", toks[0]), found[1].get("name")))
        else:
            fn += 1
            print("  [FN ] %-32s (bulunamadi)" % exp.get("name", toks[0]))

    extra = [f for i, f in enumerate(fs) if i not in matched_idx and
             (f.get("severity") or "") in ("Low","Medium","High","Critical")]
    print("\nEslestirilemeyen bulgular (FP adayi / ekstra): %d" % len(extra))
    for f in extra[:20]:
        print("  - [%s] %s | %s" % (f.get("severity"), f.get("name"), f.get("url")))

    prec = tp / (tp + len(extra)) if (tp + len(extra)) else 0.0
    rec  = tp / (tp + fn) if (tp + fn) else 0.0
    f1   = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    print("\n=== OZET ===")
    print("Beklenen: %d | TP: %d | FN: %d | FP adayi: %d" % (len(expected), tp, fn, len(extra)))
    print("Precision: %.2f | Recall: %.2f | F1: %.2f" % (prec, rec, f1))

if __name__ == "__main__":
    main()
