import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

def class_span(src, name):
    m = re.search(r'(^class ' + re.escape(name) + r'\b.*?)(?=^class |\Z)', src, re.M | re.S)
    return (m.start(1), m.end(1)) if m else None

def replace_method(src, cls, meth, new_src):
    sp = class_span(src, cls)
    if not sp: return src, False
    a, b = sp
    block = src[a:b]
    m = re.search(r'(^[ \t]+def ' + re.escape(meth) + r'\b.*?)(?=^[ \t]+def |\Z)', block, re.M | re.S)
    if not m: return src, False
    nb = block[:m.start(1)] + new_src + block[m.end(1):]
    return src[:a] + nb + src[b:], True

shutil.copy("darkwp.py", "darkwp.py.bak5")
s = rd("darkwp.py")

# ---------- Y-1 ----------
old = '''def inject(http,point,param,payload):
    data=dict(point["data"]); data[param]=payload
    if point["method"].upper()=="GET": return http.request(point["url"],"GET",params=data)
    return http.request(point["url"],"POST",data=data)'''
new = '''def inject(http,point,param,payload,allow_redirects=True):
    data=dict(point["data"]); data[param]=payload
    if point["method"].upper()=="GET": return http.request(point["url"],"GET",params=data,allow_redirects=allow_redirects)
    return http.request(point["url"],"POST",data=data,allow_redirects=allow_redirects)'''
if old in s: s=s.replace(old,new,1); rep(True,"Y-1a inject allow_redirects")
else: rep(False,"Y-1a inject")

old='inject(http,point,param,u); oob_sent+=1'
new='inject(http,point,param,u,allow_redirects=False); oob_sent+=1'
if old in s: s=s.replace(old,new,1); rep(True,"Y-1b SSRF OOB allow_redirects=False")
else: rep(False,"Y-1b SSRF OOB call")

old='self.server.oob.hits.setdefault(tok,[]).append({"path":self.path})'
new='self.server.oob.hits.setdefault(tok,[]).append({"path":self.path,"ip":self.client_address[0]})'
if old in s: s=s.replace(old,new,1); rep(True,"Y-1c OOB handler client ip")
else: rep(False,"Y-1c OOB handler")

new_got = '''    def got(self,tok):
        local={"127.0.0.1","::1"}
        try: local.add(self._ip())
        except Exception: pass
        try: local.add(socket.gethostbyname(socket.gethostname()))
        except Exception: pass
        with self._lock:
            hs=self.hits.get(tok,[])
            if hs:
                return any(((h.get("ip") or "") not in local) for h in hs)
            return any(tok in line for line in self._lines)
'''
s, ok = replace_method(s, "OOB", "got", new_got)
rep(ok, "Y-1d OOB.got local IP filtre")

# ---------- Y-2 ----------
new_ports = '''    def ports(self,bus,http=None):
        def tcp(p):
            s=socket.socket(); s.settimeout(1.5)
            try: return s.connect_ex((bus.domain,p))==0
            except Exception: return False
            finally:
                try: s.close()
                except Exception: pass
        def verify(p):
            if bus.jitter and not getattr(bus,"_nojitter",0): time.sleep(random.uniform(0,bus.jitter))
            if not tcp(p): return None
            if p in (80,8080,8000,10000) and http is not None:
                r=http.request(f"http://{bus.domain}:{p}/", timeout=3)
                return p if r is not None else None
            if p in (443,8443):
                try:
                    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
                    with socket.create_connection((bus.domain,p),timeout=3) as ss:
                        with ctx.wrap_socket(ss,server_hostname=bus.domain) as tls:
                            return p if tls.version() else None
                except Exception: return None
            s=None
            try:
                s=socket.socket(); s.settimeout(2); s.connect((bus.domain,p))
                if p==6379:
                    s.sendall(b"PING\\r\\n"); d=s.recv(64); return p if b"+PONG" in d else None
                if p==3306:
                    d=s.recv(128); dl=d.lower(); return p if (b"mysql" in dl or b"mariadb" in dl) else None
                if p==5432:
                    s.sendall(b"\\x00\\x00\\x00\\x08\\x04\\xd2\\x16\\x2f"); d=s.recv(64)
                    return p if (d and d[0:1] in (b"S",b"N")) else None
                if p==22:
                    d=s.recv(64); return p if d.startswith(b"SSH-") else None
                if p in (21,25,110,143):
                    d=s.recv(128); return p if d.startswith((b"220",b"+OK",b"* OK")) else None
                if p==9200:
                    s.sendall(b"GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n")
                    d=s.recv(256); return p if b"HTTP/1." in d else None
                if p==5900:
                    d=s.recv(16); return p if d.startswith(b"RFB ") else None
                if p==3389:
                    s.sendall(b"\\x03\\x00\\x00\\x13\\x0e\\xe0\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x08\\x00\\x03\\x00\\x00\\x00")
                    d=s.recv(32); return p if b"\\x03\\x00\\x00" in d else None
                if p==445:
                    s.sendall(b"\\x00\\x00\\x00\\x45\\xffSMBr" + b"\\x00"*59)
                    d=s.recv(64); return p if (b"SMB" in d or d.startswith(b"\\x00\\x00\\x00")) else None
                return None
            except Exception:
                return None
            finally:
                try: s.close()
                except Exception: pass
        op=[]
        with ThreadPoolExecutor(max_workers=min(max(4,bus.threads),20)) as ex:
            for res in ex.map(verify,PORTS.keys()):
                if res: op.append(res)
        bus.data["open_ports"]=op
        if op: bus.log(f"  Acik portlar: {C.G}{', '.join(map(str,sorted(op)))}{C.W}")
        risky=[p for p in op if p in (3306,5432,6379,27017,9200,3389,5900,445)]
        if risky: bus.add_finding("Hassas portlar acik","Medium",bus.target,", ".join(f"{p}({PORTS[p]})" for p in sorted(risky)),category="Ports")
'''
s, ok = replace_method(s, "ReconAgent", "ports", new_ports)
rep(ok, "Y-2a Recon.ports verify")

old='self.tech(bus,r); self.waf(bus,r); self.ports(bus); self.subs(bus,http);'
new='self.tech(bus,r); self.waf(bus,r); self.ports(bus,http); self.subs(bus,http);'
if old in s: s=s.replace(old,new,1); rep(True,"Y-2b ports(bus,http) cagrisi")
else: rep(False,"Y-2b ports cagrisi")

# ---------- Y-4 ----------
pat = re.compile(
    r'([ \t]*)if bus\.oob\.got\(p\["token"\]\):\n'
    r'[ \t]*bus\.add_finding\(p\.get\("label",p\["type"\]\)\+" \(OOB\)","High",p\["url"\],"callback alindi",p\["token"\],\n'
    r'[ \t]*exploited=True,confidence="kesin",how=p\.get\("how","OOB"\),category="OOB"\)')
def rpl4(m):
    i=m.group(1)
    return (i+'if bus.oob.got(p["token"]):\n'
            + i+'    _lbl = p.get("label") or p["type"]\n'
            + i+'    if "(OOB)" not in _lbl: _lbl += " (OOB)"\n'
            + i+'    bus.add_finding(_lbl,"High",p["url"],"callback alindi",p["token"],\n'
            + i+'                    exploited=True,confidence="kesin",how=p.get("how","OOB"),category="OOB")')
s, n4 = pat.subn(rpl4, s, count=1)
rep(n4>0, "Y-4 OOBFollowup cift suffix")

# ---------- Y-6 ----------
old6 = '{len(bus.points)} nokta, {len(params)} parametre test edildi.'
new6 = '{len(bus.points)} nokta kesfedildi, ilk {min(len(bus.points), bus.max_points)} test edildi (max_points={bus.max_points}), {len(params)} parametre.'
if old6 in s: s=s.replace(old6,new6,1); rep(True,"Y-6 nokta ifadesi")
else: rep(False,"Y-6 nokta ifadesi")

wr("darkwp.py", s)

print("\n--- py_compile ---")
okall=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ",f)
    except Exception as e: okall=False; print("FAIL",f,"->",e)
print("\nALL COMPILE OK" if okall else "\nDERLEME HATASI VAR")
