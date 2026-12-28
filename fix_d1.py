import shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak13")
s = rd("darkwp.py")

early = '''    def _early_auth(self):
        bus=self.bus; http=self.http
        bus.data["_early_auth_done"]=True
        if not bus.login_forms: return
        if bus.data.get("authenticated"): return
        auth=next((x for x in self.agents if getattr(x,"name","")=="AuthAgent"), None)
        if not auth: return
        bus.log(C.BOLD+"\\n[>] ERKEN GIRIS (login-first)"+C.W)
        for lf in bus.login_forms[:3]:
            if bus.stopping(): break
            cand={"type":"auth","url":lf["url"],"form":lf,"score":7}
            try:
                if auth.exploit(cand,bus,http): break
            except Exception as e:
                bus.log_error("early_auth",e)
        if bus.data.get("authenticated"):
            bus.data["_auth_crawled"]=True
            bus.log("  [login-first] oturum acildi -> oturumlu yeniden crawl")
            for nm in ("CrawlAgent","JSAnalyzerAgent","OpenAPIAgent"):
                if bus.stopping(): break
                ag=next((x for x in self.agents if getattr(x,"name","")==nm),None)
                if ag:
                    try: ag.discover(bus,http)
                    except Exception as e: bus.log_error("auth_recrawl:"+nm,e)
        else:
            bus.log("  [login-first] varsayilan kimlikle giris olmadi -> normal akis")

'''

old = '    def discover(self):\n        resume=getattr(self.bus,"resume_loaded",False)'
new = early + old
if old in s: s = s.replace(old, new, 1); rep(True, "_early_auth eklendi")
else: rep(False, "discover basi")

old2 = '''            self.bus.data["coverage"]["agents"].add(a.name)
            self.bus.current_agent=a.name
            try: a.discover(self.bus,self.http)
            except Exception as e:'''
new2 = '''            if a.name=="AuthAgent" and self.bus.data.get("_early_auth_done") and self.bus.data.get("authenticated"):
                continue
            self.bus.data["coverage"]["agents"].add(a.name)
            self.bus.current_agent=a.name
            try:
                a.discover(self.bus,self.http)
                if a.name=="CrawlAgent" and not self.bus.data.get("_early_auth_done"):
                    self._early_auth()
            except Exception as e:'''
if old2 in s: s = s.replace(old2, new2, 1); rep(True, "discover loop early_auth tetigi")
else: rep(False, "discover loop")

wr("darkwp.py", s)

ok=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py","agents/tier5.py","agents/tier6.py","agents/tier7.py","agents/tier8.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok=False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
