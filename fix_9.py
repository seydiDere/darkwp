import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

for f in ("darkwp.py","agents/tier2.py","agents/tier3.py"):
    shutil.copy(f, f+".bak3")

# ================= darkwp.py =================
s = rd("darkwp.py")

old = 'def request(self,url,method="GET",params=None,data=None,headers=None,allow_redirects=True,timeout=None):'
new = 'def request(self,url,method="GET",params=None,data=None,headers=None,allow_redirects=True,timeout=None,files=None,anon=False):'
if old in s: s=s.replace(old,new,1); rep(True,"H-1 Http.request signature")
else: rep(False,"H-1 signature")

old = '                    s=self._sess()\n'
new = '                    s=(requests.Session() if anon else self._sess())\n'
if old in s: s=s.replace(old,new,1); rep(True,"H-2 anon session")
else: rep(False,"H-2 _sess line")

old = 'r=s.request(method,url,params=params,data=data,headers=hdrs,timeout=timeout,verify=False,allow_redirects=allow_redirects,proxies=self.proxies)'
new = 'r=s.request(method,url,params=params,data=data,headers=hdrs,timeout=timeout,verify=False,allow_redirects=allow_redirects,proxies=self.proxies,files=files)'
if old in s: s=s.replace(old,new,1); rep(True,"H-3 files= pass")
else: rep(False,"H-3 requests call")

old = 'if r.cookies and self._shared_cookies is not None:'
new = 'if r.cookies and self._shared_cookies is not None and not anon:'
if old in s: s=s.replace(old,new,1); rep(True,"H-4 anon cookie izolasyonu")
else: rep(False,"H-4 cookie cond")

old = '    load_plugins(sup,bus)\n'
new = ('    load_plugins(sup,bus)\n'
       '    if skip:\n'
       '        sup.agents=[ag for ag in sup.agents if not any(s in ag.name.lower() for s in skip)]\n')
if old in s: s=s.replace(old,new,1); rep(True,"SK-1 skip eklentilere de uygulaniyor")
else: rep(False,"SK-1 load_plugins satiri")

wr("darkwp.py", s)

# ================= tier2.py (FileUpload) =================
t2 = rd("agents/tier2.py")
pat = re.compile(
    r'([ \t]*)with bus\._req_lock: bus\.req_count \+= 1\n'
    r'[ \t]*r = dw\.requests\.post\(cand\["url"\], data=data, files=files, timeout=15,\n'
    r'[ \t]*verify=False, allow_redirects=True, proxies=http\.proxies\)')
def rp(m):
    i = m.group(1)
    return i + 'r = http.request(cand["url"], "POST", data=data, files=files, timeout=15, allow_redirects=True)'
t2, n = pat.subn(rp, t2, count=1)
rep(n>0, "FU-1 FileUpload -> http.request(files=)")

# ================= tier3.py (AuthDiff) =================
t3 = rd("agents/tier3.py")
pat = re.compile(
    r'([ \t]*)if p\["method"\]\.upper\(\) == "GET":\n'
    r'\1    auth = http\.request\(url, "GET", params=data\)\n'
    r'\1    try:\n'
    r'\1        with bus\._req_lock: bus\.req_count \+= 1\n'
    r'\1        anon = dw\.requests\.get\(url, params=data, timeout=10, verify=False, proxies=http\.proxies\)\n'
    r'\1    except Exception: continue\n'
    r'\1else:\n'
    r'\1    auth = http\.request\(url, "POST", data=data\)\n'
    r'\1    try:\n'
    r'\1        with bus\._req_lock: bus\.req_count \+= 1\n'
    r'\1        anon = dw\.requests\.post\(url, data=data, timeout=10, verify=False, proxies=http\.proxies\)\n'
    r'\1    except Exception: continue')
def ra(m):
    i = m.group(1)
    return (i + 'if p["method"].upper() == "GET":\n'
            + i + '    auth = http.request(url, "GET", params=data)\n'
            + i + '    try:\n'
            + i + '        anon = http.request(url, "GET", params=data, anon=True, timeout=10)\n'
            + i + '    except Exception: continue\n'
            + i + 'else:\n'
            + i + '    auth = http.request(url, "POST", data=data)\n'
            + i + '    try:\n'
            + i + '        anon = http.request(url, "POST", data=data, anon=True, timeout=10)\n'
            + i + '    except Exception: continue')
t3, n = pat.subn(ra, t3, count=1)
rep(n>0, "AD-1 AuthDiff -> http.request(anon=True)")

wr("agents/tier3.py", t3)

# ================= derleme =================
print("\n--- py_compile ---")
okall = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: okall = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if okall else "\nDERLEME HATASI VAR")
