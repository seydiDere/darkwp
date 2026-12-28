import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

for f in ("darkwp.py","agents/tier2.py"):
    shutil.copy(f, f + ".bak6")

s = rd("darkwp.py")

# ---------- Y-3: HTML tablo Detay+Kanit ----------
old_rows = '''    rows="".join(f"<tr><td>{i}</td><td>{e(f['name'])}</td><td style='color:{cmap.get(f['severity'],'#000')};font-weight:bold'>{e(f['severity'])}</td>"
        f"<td>{'✔' if f['exploited'] else '–'}</td><td style='font:11px monospace'>{e(f['url'])}</td>"
        f"<td style='font:11px monospace'>{e(f['how'] or '')}</td></tr>" for i,f in enumerate(ordered,1))'''
new_rows = '''    rows="".join(f"<tr><td>{i}</td><td>{e(f['name'])}</td><td style='color:{cmap.get(f['severity'],'#000')};font-weight:bold'>{e(f['severity'])}</td>"
        f"<td>{'✔' if f['exploited'] else '–'}</td><td style='font:11px monospace'>{e(f['url'])}</td>"
        f"<td style='font:11px monospace'>{e(f['how'] or '')}</td>"
        f"<td style='font:11px monospace'>{e(f.get('detail') or '')}</td>"
        f"<td style='font:11px monospace'>{e((f.get('evidence') or '')[:200])}</td></tr>" for i,f in enumerate(ordered,1))'''
if old_rows in s: s=s.replace(old_rows,new_rows,1); rep(True,"Y-3a rows detail/evidence")
else: rep(False,"Y-3a rows block")

old_th = '<th>URL</th><th>Nasil</th></tr>{rows}</table>'
new_th = '<th>URL</th><th>Nasil</th><th>Detay</th><th>Kanit</th></tr>{rows}</table>'
if old_th in s: s=s.replace(old_th,new_th,1); rep(True,"Y-3b th basliklari")
else: rep(False,"Y-3b th basliklari")

# ---------- Y-5: exploit_all hata debug ----------
pat5 = re.compile(r'([ \t]*)except Exception as e: self\.bus\.log_error\(agent\.name,e\)')
def r5(m):
    i = m.group(1)
    return (i + 'except Exception as e:\n'
            + i + '    self.bus.log_error(agent.name,e)\n'
            + i + '''    self.bus.log(f"  [DBG] {c['type']} exploit {agent.name} hata: {e}")\n''')
s, n5 = pat5.subn(r5, s, count=1)
rep(n5>0, "Y-5 exploit_all debug log")

wr("darkwp.py", s)

# ---------- tier2: BlindXSS OOB -> allow_redirects=False ----------
t2 = rd("agents/tier2.py")
if 'dw.inject(http, p, param, pl)' in t2:
    t2 = t2.replace('dw.inject(http, p, param, pl)',
                    'dw.inject(http, p, param, pl, allow_redirects=False)', 1)
    rep(True, "Y-1e BlindXSS allow_redirects=False")
else:
    rep(False, "Y-1e BlindXSS inject satiri")
wr("agents/tier2.py", t2)

# ---------- kalan inject cagrilarini listele (goz ile bakalim) ----------
print("\n--- tier2/tier3 inject satirlari ---")
for fn in ("agents/tier2.py","agents/tier3.py"):
    for i,l in enumerate(rd(fn).splitlines(),1):
        if "inject(" in l or "oob.url(" in l:
            print(fn, i, l.strip())

print("\n--- py_compile ---")
okall=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ",f)
    except Exception as e: okall=False; print("FAIL",f,"->",e)
print("\nALL COMPILE OK" if okall else "\nDERLEME HATASI VAR")
