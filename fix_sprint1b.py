import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak9")
s = rd("darkwp.py")

pat = re.compile(
    r'([ \t]*)for k,\(msg,sev\) in need\.items\(\):\n'
    r'[ \t]*if k not in r\.headers: bus\.add_finding\(msg,sev,bus\.target,"Eksik: "\+k,category="Headers"\)')

def rpl(m):
    i = m.group(1)
    return (i + 'miss=[(k,msg,sev) for k,(msg,sev) in need.items() if k not in r.headers]\n'
            + i + 'if miss:\n'
            + i + '    _sev="Medium" if any(s=="Medium" for _,_,s in miss) else "Low"\n'
            + i + '    bus.add_finding("Eksik Guvenlik Basliklari (%d adet)" % len(miss), _sev, bus.target,\n'
            + i + '                    detail=", ".join(m for _,m,_ in miss), evidence=", ".join(k for k,_,_ in miss)[:300],\n'
            + i + '                    how="Header kontrolu", category="Headers")')

s, n = pat.subn(rpl, s, count=1)
rep(n > 0, "header grouping (6 -> 1)")

wr("darkwp.py", s)

print("\n--- py_compile ---")
ok = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
