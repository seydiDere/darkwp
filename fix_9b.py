import shutil, py_compile
p = "agents/tier2.py"
shutil.copy(p, p + ".bak4")
lines = open(p, encoding="utf-8").read().splitlines()
done = False
for i, l in enumerate(lines):
    if 'dw.requests.post(cand["url"]' in l:
        j = i
        while j < len(lines) and 'proxies=http.proxies)' not in lines[j]:
            j += 1
        if j >= len(lines):
            print("[YOK] kapanis parantezi bulunamadi"); break
        indent = l[:len(l) - len(l.lstrip())]
        new_call = indent + 'r = http.request(cand["url"], "POST", data=data, files=files, timeout=15, allow_redirects=True)'
        lines[i:j+1] = [new_call]
        if i - 1 >= 0 and '_req_lock' in lines[i-1] and 'req_count' in lines[i-1]:
            del lines[i-1]
        done = True
        break
open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("[OK]  FU-2 FileUpload -> http.request" if done else "[YOK] FU-2 FileUpload")

ok = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
