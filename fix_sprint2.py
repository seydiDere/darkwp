import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak11")
s = rd("darkwp.py")

# ---------- helpers: mask_secrets + _chmod_private + _collect_cookies ----------
helper = '''_SECRET_KEYS=("PASS","SECRET","KEY","TOKEN","PASSWORD","APIKEY","API_KEY")
def mask_secrets(text):
    try:
        t=str(text)
        for k in _SECRET_KEYS:
            t=re.sub(r'('+k+r'[A-Z_]*\\s*[=:]\\s*)([^\\s,;\\n]{2,})', r'\\1***REDACTED***', t, flags=re.I)
        return t
    except Exception:
        return text

def _chmod_private(path):
    try: os.chmod(path, 0o600)
    except Exception: pass

def _collect_cookies(bus):
    out=[]
    try:
        h=getattr(bus,"http",None)
        if h is not None and getattr(h,"_shared_cookies",None) is not None:
            for c in h._shared_cookies:
                out.append({"name":c.name,"value":c.value,"domain":c.domain,
                            "path":c.path,"secure":bool(getattr(c,"secure",False))})
    except Exception: pass
    return out
'''
m = re.search(r'^class Bus\b', s, re.M)
if m:
    s = s[:m.start()] + helper + "\n" + s[m.start():]
    rep(True, "helpers eklendi")
else:
    rep(False, "class Bus bulunamadi")

# ---------- D-3: Bus.log maskeleme ----------
old = "    def log(self,msg):\n        print(msg)\n"
new = "    def log(self,msg):\n        msg=mask_secrets(msg)\n        print(msg)\n"
if old in s: s=s.replace(old,new,1); rep(True,"D-3 log secret mask")
else: rep(False,"D-3 Bus.log")

# ---------- D-4: DB dosya izni ----------
old = "        self.conn.commit()\n    def known(self,target):"
new = "        self.conn.commit()\n        _chmod_private(path)\n    def known(self,target):"
if old in s: s=s.replace(old,new,1); rep(True,"D-4 DB chmod")
else: rep(False,"D-4 DB init")

old = "    sarif(bus,sf)\n"
new = "    sarif(bus,sf)\n    _chmod_private(md); _chmod_private(jf); _chmod_private(hf); _chmod_private(sf)\n"
if old in s: s=s.replace(old,new,1); rep(True,"D-4 rapor chmod")
else: rep(False,"D-4 report sarif")

# ---------- B-1: cookies resume ----------
old = '"qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{})}}'
new = '"qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{}),"cookies":_collect_cookies(bus)}}'
if old in s: s=s.replace(old,new,1); rep(True,"B-1 _state_dict cookies")
else: rep(False,"B-1 _state_dict")

old = "        self.resume_loaded=True"
new = '        self._pending_cookies=st.get("cookies",[]) or []\n        self.resume_loaded=True'
if old in s: s=s.replace(old,new,1); rep(True,"B-1 load_resume pending_cookies")
else: rep(False,"B-1 load_resume")

old = "    http=Http(bus,a.timeout); bus.oracle=Oracle(http)"
new = ('    http=Http(bus,a.timeout); bus.http=http; bus.oracle=Oracle(http)\n'
       '    try:\n'
       '        for _c in (getattr(bus,"_pending_cookies",None) or []):\n'
       '            http._shared_cookies.set(_c.get("name"), _c.get("value"), domain=_c.get("domain",""), path=_c.get("path","/"))\n'
       '    except Exception: pass')
if old in s: s=s.replace(old,new,1); rep(True,"B-1 http cookies restore")
else: rep(False,"B-1 http restore")

# ---------- B-2: urljoin(bus.target+"/") -> query-safe ----------
c = s.count('urljoin(bus.target+"/",')
s = s.replace('urljoin(bus.target+"/",', 'urljoin(bus.target.split("?")[0].split("#")[0]+"/",')
rep(c>0, f"B-2 urljoin query fix ({c})")

# ---------- D-5: link limiti ----------
s = s.replace('bus.links.add(', 'bus.add_link(')
old = '    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence="",verification=None):\n'
addlink = ('    def add_link(self,u):\n'
           '        if len(self.links) < getattr(self,"max_links",5000):\n'
           '            self.links.add(u); return True\n'
           '        if not getattr(self,"_links_warned",False):\n'
           '            self._links_warned=True; self.log("  [!] link limiti (5000) doldu -> yeni linkler eklenmiyor")\n'
           '        return False\n')
if old in s:
    s = s.replace(old, addlink + old, 1); rep(True,"D-5 add_link + limit")
else:
    rep(False,"D-5 add_finding signature")

wr("darkwp.py", s)

print("\n--- py_compile ---")
ok=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok=False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
