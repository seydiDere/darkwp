import io, sys
p="darkwp.py"; s=open(p,encoding="utf-8").read(); orig=s
def rep(old,new,label=""):
    global s
    if old not in s:
        print("YOK (zaten olabilir):", label or old[:45].replace("\n","\\n")); return
    s=s.replace(old,new,1); print("OK:", label or old[:35].replace("\n","\\n"))

# ---------- K1: set -> JSON safe + save_state ----------
if "_to_jsonable" not in s:
    rep("class DB:\n", '''def _to_jsonable(o):
    if isinstance(o,set): return list(o)
    if isinstance(o,dict): return {str(k): _to_jsonable(v) for k,v in o.items()}
    if isinstance(o,(list,tuple)): return [_to_jsonable(x) for x in o]
    return o

class DB:\n''', "K1 _to_jsonable")
rep('''    def save_state(self,target,obj):
        with self.lock:
            self.conn.execute("INSERT INTO state(target,data) VALUES(?,?) ON CONFLICT(target) DO UPDATE SET data=excluded.data",(target,json.dumps(obj,default=str)))
            self.conn.commit()''',
'''    def save_state(self,target,obj):
        obj=_to_jsonable(obj)
        with self.lock:
            self.conn.execute("INSERT INTO state(target,data) VALUES(?,?) ON CONFLICT(target) DO UPDATE SET data=excluded.data",(target,json.dumps(obj,default=str)))
            self.conn.commit()''', "K1 save_state")

# ---------- Bus.stopping() ----------
if "def stopping(self)" not in s:
    rep('    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence=""):\n',
'''    def stopping(self):
        if STOP_EVENT.is_set(): return True
        if self.deadline and time.time() > self.deadline: return True
        return False
    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence=""):\n''', "Bus.stopping")

# ---------- K2: log lock ----------
rep('''    def log(self,msg):
        print(msg)
        try:
            with open(self.logpath,"a",encoding="utf-8") as f: f.write(ANSI.sub("",msg)+"\\n")
        except Exception: pass''',
'''    def log(self,msg):
        print(msg)
        try:
            with self._lock:
                with open(self.logpath,"a",encoding="utf-8") as f: f.write(ANSI.sub("",msg)+"\\n")
        except Exception: pass''', "K2 log lock")

# ---------- O2: log_error lock ----------
rep('''    def log_error(self,who,e):
        key=(who,str(e)); self.errors.append(key)
        if getattr(self,"_last_err",None)==key:
            self._err_repeat=getattr(self,"_err_repeat",0)+1; return
        if getattr(self,"_err_repeat",0)>0:
            self.log(f"  {C.Y}[HATA:{who}]{C.W} onceki hata {self._err_repeat} kez daha tekrarlandi")
        self._last_err=key; self._err_repeat=0
        self.log(f"  {C.Y}[HATA:{who}]{C.W} {e}")''',
'''    def log_error(self,who,e):
        key=(who,str(e))
        with self._lock:
            self.errors.append(key)
            if getattr(self,"_last_err",None)==key:
                self._err_repeat=getattr(self,"_err_repeat",0)+1; return
            prev=getattr(self,"_err_repeat",0)
            self._last_err=key; self._err_repeat=0
        if prev>0:
            self.log(f"  {C.Y}[HATA:{who}]{C.W} onceki hata {prev} kez daha tekrarlandi")
        self.log(f"  {C.Y}[HATA:{who}]{C.W} {e}")''', "O2 log_error lock")

# ---------- O4: OOB.got lock ----------
rep('''    def got(self,tok):
        if self.hits.get(tok): return True
        with self._lock:
            return any(tok in line for line in self._lines)''',
'''    def got(self,tok):
        with self._lock:
            if self.hits.get(tok): return True
            return any(tok in line for line in self._lines)''', "O4 OOB.got lock")

# ---------- OOB interactsh cleanup ----------
rep('''            deadline=time.time()+6
            while time.time()<deadline and not self._domain: time.sleep(0.2)
            if self._domain: self.base="http://"+self._domain
        except Exception: self.proc=None''',
'''            deadline=time.time()+6
            while time.time()<deadline and not self._domain: time.sleep(0.2)
            if self._domain: self.base="http://"+self._domain
            else:
                try: self.proc.terminate()
                except Exception: pass
                self.proc=None
        except Exception: self.proc=None''', "OOB interactsh cleanup")

# ---------- O3: Http._fail lock ----------
rep('''                except Exception as e:
                    with self.bus._req_lock:
                        self._fail+=1; trig=self._fail>=3
                    if trig: self.use_urllib=True
                    self.bus.log_error("requests",e)
                    return self._urllib(url,method,params,data,hdrs,allow_redirects,timeout)''',
'''                except Exception as e:
                    with self.bus._req_lock:
                        self._fail+=1
                        if self._fail>=3: self.use_urllib=True
                    self.bus.log_error("requests",e)
                    return self._urllib(url,method,params,data,hdrs,allow_redirects,timeout)''', "O3 _fail lock")

# ---------- qtable/stats resume ----------
rep('        for k in ("secrets","creds","authenticated","lfi_hits","oob_pending","shots","soft404_len","open_ports","tech","waf"):',
    '        for k in ("secrets","creds","authenticated","lfi_hits","oob_pending","shots","soft404_len","open_ports","tech","waf","qtable","stats"):', "qtable/stats load_resume")
rep('"tech":bus.data["tech"],"waf":bus.data["waf"],"soft404_len":bus.data["soft404_len"]}}',
    '"tech":bus.data["tech"],"waf":bus.data["waf"],"soft404_len":bus.data["soft404_len"],"qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{})}}', "qtable/stats state")

# ---------- XSS false positive ----------
rep('if r and (pl in r.text or \'"><svg/onload=alert(1)>\' in r.text or "darkwpXSS\'><script>" in r.text):',
    'if r and pl in r.text:', "XSS FP")

# ---------- ReconAgent.subs http uzerinden ----------
rep('self.tech(bus,r); self.waf(bus,r); self.ports(bus); self.subs(bus);',
    'self.tech(bus,r); self.waf(bus,r); self.ports(bus); self.subs(bus,http);', "subs call")
rep('''    def subs(self,bus):
        subs=set()
        try:
            r=requests.get(f"https://crt.sh/?q=%25.{bus.domain}&output=json",timeout=20,verify=False)
            if r.status_code==200:
                for e in r.json():''',
'''    def subs(self,bus,http=None):
        subs=set()
        try:
            if http is not None:
                r=http.request(f"https://crt.sh/?q=%25.{bus.domain}&output=json",timeout=20)
                data=r.json() if (r and hasattr(r,"json")) else (json.loads(r.text) if r else [])
                status=r.status_code if r else 0
            else:
                r=requests.get(f"https://crt.sh/?q=%25.{bus.domain}&output=json",timeout=20,verify=False)
                data=r.json(); status=r.status_code
            if status==200:
                for e in data:''', "subs body")

# ---------- O1: ajan ici deadline/stop ----------
rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                r,used=inject_waf(http,point,param,"'",bus)''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                r,used=inject_waf(http,point,param,"'",bus)''', "O1 SQLi")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                if not any(h in param.lower() for h in self.HINTS): continue
                for pl in [";id;#","|id"]:''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                for pl in [";id;#","|id"]:''', "O1 CMdi")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                if not any(h in param.lower() for h in self.HINTS): continue
                r=inject(http,point,param,"../../../../etc/passwd")''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                r=inject(http,point,param,"../../../../etc/passwd")''', "O1 LFI")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                if not any(h in param.lower() for h in self.HINTS): continue
                matched=False''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                matched=False''', "O1 SSRF")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                if not any(h in param.lower() for h in self.HINTS): continue
                data=dict(point["data"]); data[param]="https://evil.com"''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                data=dict(point["data"]); data[param]="https://evil.com"''', "O1 Redirect")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                for pl in self.PAYLOADS:''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in self.PAYLOADS:''', "O1 XSS")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                for pl in self.PAY:''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in self.PAY:''', "O1 SSTI")

rep('''        for point in bus.points[:bus.max_points]:
            for param in list(point["data"].keys()):
                for pl in ["'","\\"","{\\"$ne\\":null}"]:''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in ["'","\\"","{\\"$ne\\":null}"]:''', "O1 NoSQL")

rep('''        for point in bus.points[:bus.max_points]:
            for param,val in list(point["data"].items()):''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param,val in list(point["data"].items()):
                if bus.stopping(): break''', "O1 IDOR")

rep('''        for point in bus.points[:bus.max_points]:
            if point["method"].upper()!="GET": continue
            for param in list(point["data"].keys()):''',
'''        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            if point["method"].upper()!="GET": continue
            for param in list(point["data"].keys()):
                if bus.stopping(): break''', "O1 CRLF")

rep('''        def chk(p):
            url=urljoin(bus.target+"/",p.lstrip("/")); r=http.request(url,allow_redirects=False)''',
'''        def chk(p):
            if bus.stopping(): return None
            url=urljoin(bus.target+"/",p.lstrip("/")); r=http.request(url,allow_redirects=False)''', "O1 FileAgent")

# ---------- K3: exploiter yoksa sessiz gecme ----------
rep('''            done=False
            for agent in self.exploiters.get(c["type"],[]):
                try:''',
'''            done=False
            _agents=self.exploiters.get(c["type"],[])
            if not _agents:
                self.bus.log(f"  {C.Y}[!]{C.W} {c['type']} icin exploiter yok -> atlandi")
                continue
            for agent in _agents:
                try:''', "K3 exploiter yok")

open(p,"w",encoding="utf-8").write(s)
print("BITTI. Degisti:", s!=orig)
