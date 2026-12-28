import shutil, py_compile
p="darkwp.py"; s=open(p, encoding="utf-8").read()
shutil.copy(p, p+".bak12")

old = "        key=(name,url,detail,(evidence or \"\")[:100])"
new = ("        if verification and not confidence:\n"
       "            confidence = \"kesin\" if len(verification) >= 2 else \"olası\"\n"
       "        key=(name,url,detail,(evidence or \"\")[:100])")
if old in s and "if verification and not confidence:" not in s:
    s = s.replace(old, new, 1); print("[OK]  add_finding verification->confidence otomatik")
else:
    print("[YOK] add_finding verification blogu")

open(p, "w", encoding="utf-8").write(s)
ok=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py","agents/tier6.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok=False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
