import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak10")
s = rd("darkwp.py")

pat = re.compile(r'([ \t]*)for p in pend:\n.*?category="OOB"\)', re.S)
def rpl(m):
    i = m.group(1)
    return (i + 'resolved=[p for p in pend if bus.oob.got(p["token"])]\n'
            + i + 'for p in resolved:\n'
            + i + '    _lbl = p.get("label") or p["type"]\n'
            + i + '    if "(OOB)" not in _lbl: _lbl += " (OOB)"\n'
            + i + '    bus.add_finding(_lbl,"High",p["url"],"callback alindi",p["token"],\n'
            + i + '                    exploited=True,confidence="kesin",how=p.get("how","OOB"),category="OOB")\n'
            + i + 'bus.data["oob_pending"]=[p for p in pend if not bus.oob.got(p["token"])]')
s, n = pat.subn(rpl, s, count=1)
rep(n > 0, "B-3 OOB pending cleanup")

wr("darkwp.py", s)

print("\n--- py_compile ---")
ok = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
