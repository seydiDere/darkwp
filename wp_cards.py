#!/usr/bin/env python3
# wp_cards.py — Kivy/CLI icin WP Health + PTT ozet kartlari (dosyalardan okur)
import glob, json, os

ROOT = os.path.dirname(os.path.abspath(__file__))


def _newest(pat):
    fs = sorted(glob.glob(os.path.join(ROOT, pat)), key=os.path.getmtime)
    return fs[-1] if fs else None


def wp_health_text():
    p = _newest("wp_health_*.json")
    if not p:
        return "WP Health: henuz rapor yok (wp_health_*.json bulunamadi)."
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception as e:
        return "WP Health okunamadi: %s" % e
    su = d.get("summary") or {}
    lines = ["=== WP HEALTH ===", "Host: %s" % d.get("host", "?"), "Tarih: %s" % d.get("ts", "?"),
             "Kontrol: %d/%d OK | Hata: %d | WP bulgusu: %d" % (
                 su.get("checks_ok", 0), su.get("checks_total", 0), su.get("errors", 0),
                 su.get("wp_findings", 0))]
    for c in d.get("checks", []):
        if not c.get("ok"):
            lines.append("  FAIL %-16s %s %s" % (c.get("name", ""), c.get("status", 0),
                                                 str(c.get("detail", ""))[:60]))
    return "\n".join(lines)


def ptt_text():
    p = _newest("darkwp_ptt_*.json")
    if not p:
        return "PTT: henuz gorev agaci yok (darkwp_ptt_*.json bulunamadi)."
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception as e:
        return "PTT okunamadi: %s" % e
    lines = ["=== PTT (Pentesting Task Tree) ===",
             "Host: %s | rev=%s" % (d.get("host", "?"), d.get("revision", "?")), "Gorevler:"]
    for t in d.get("tasks", []):
        lines.append("  %-3s %-10s %-8s %s" % (t.get("id", ""), t.get("type", ""),
                                               t.get("status", ""), t.get("title", "")))
        ev = t.get("evidence") or []
        if ev:
            lines.append("        kanit: %s" % ", ".join(str(x) for x in ev)[:120])
    return "\n".join(lines)


def cards_text():
    return wp_health_text() + "\n\n" + ptt_text()


if __name__ == "__main__":
    print(cards_text())
