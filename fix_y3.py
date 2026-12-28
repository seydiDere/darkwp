import shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

for f in ("agents/tier2.py","agents/tier3.py"):
    shutil.copy(f, f + ".bak7")

# tier2 XXE OOB
t2 = rd("agents/tier2.py")
old = 'http.request(url, "POST", data=pl, headers={"Content-Type":"application/xml"})'
new = 'http.request(url, "POST", data=pl, headers={"Content-Type":"application/xml"}, allow_redirects=False)'
if old in t2: t2 = t2.replace(old, new, 1); rep(True, "XXE OOB allow_redirects=False")
else: rep(False, "XXE OOB satiri")
wr("agents/tier2.py", t2)

# tier3 Log4Shell OOB
t3 = rd("agents/tier3.py")
old = 'http.request(bus.target, headers={"User-Agent":pl,"X-Forwarded-For":pl,"Referer":pl})'
new = 'http.request(bus.target, headers={"User-Agent":pl,"X-Forwarded-For":pl,"Referer":pl}, allow_redirects=False)'
if old in t3: t3 = t3.replace(old, new, 1); rep(True, "Log4Shell UA-header allow_redirects=False")
else: rep(False, "Log4Shell http.request satiri")

old2 = 'dw.inject(http, p, param, pl)'
new2 = 'dw.inject(http, p, param, pl, allow_redirects=False)'
if old2 in t3: t3 = t3.replace(old2, new2, 1); rep(True, "Log4Shell param inject allow_redirects=False")
else: rep(False, "Log4Shell inject satiri")
wr("agents/tier3.py", t3)

print("\n--- py_compile ---")
ok = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
