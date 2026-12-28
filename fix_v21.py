import re, shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

FILES = ("darkwp.py","webapp.py","main.py","agents/tier1.py","agents/tier2.py","agents/tier3.py",
         "agents/tier4.py","agents/tier5.py","agents/tier6.py","agents/tier7.py","agents/tier8.py",
         "agents/tier9.py","agents/tier10.py","agents/tier11.py","agents/tier12.py","agents/tier13.py")
for f in ("darkwp.py","webapp.py","main.py","agents/tier4.py","agents/tier6.py","agents/tier7.py",
          "agents/tier8.py","agents/tier9.py","agents/tier10.py","agents/tier11.py","agents/tier12.py","agents/tier13.py"):
    shutil.copy(f, f + ".bak16")

# ================= K1: ReconAgent.ports temiz yeniden yaz =================
s = rd("darkwp.py")
new_ports = r'''    def ports(self,bus,http=None):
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
                    s.sendall(b"PING\r\n"); d=s.recv(64); return p if b"+PONG" in d else None
                if p==3306:
                    d=s.recv(128); dl=d.lower(); return p if (b"mysql" in dl or b"mariadb" in dl) else None
                if p==5432:
                    s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"); d=s.recv(64)
                    return p if (d and d[0:1] in (b"S",b"N")) else None
                if p==22:
                    d=s.recv(64); return p if d.startswith(b"SSH-") else None
                if p in (21,25,110,143):
                    d=s.recv(128); return p if d.startswith((b"220",b"+OK",b"* OK")) else None
                if p==9200:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    d=s.recv(256); return p if b"HTTP/1." in d else None
                if p==5900:
                    d=s.recv(16); return p if d.startswith(b"RFB ") else None
                if p==3389:
                    s.sendall(b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")
                    d=s.recv(32); return p if b"\x03\x00\x00" in d else None
                if p==445:
                    s.sendall(b"\x00\x00\x00\x45\xffSMBr" + b"\x00"*59)
                    d=s.recv(64); return p if (b"SMB" in d or d.startswith(b"\x00\x00\x00")) else None
                return None
            except Exception: return None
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
pat = re.compile(r'^    def ports\(self,bus,http=None\):.*?(?=^    def |\Z)', re.M | re.S)
s, n = pat.subn(lambda m: new_ports, s, count=1)
rep(n > 0, "K1 ports() temiz")

# ================= K3 (darkwp): custom_headers anon =================
old = '        if self.bus.custom_headers: hdrs.update(self.bus.custom_headers)'
new = '        if (not anon) and self.bus.custom_headers: hdrs.update(self.bus.custom_headers)'
if old in s: s=s.replace(old,new,1); rep(True,"K3 darkwp custom_headers anon")
else: rep(False,"K3 darkwp custom_headers")

# ================= M8: report filter beyanı + db.upsert argümanı =================
old = '    _mc=(getattr(bus,"min_confidence",None) or "").strip().lower()'
new = '    bus._findings_all=list(bus.findings)\n    _mc=(getattr(bus,"min_confidence",None) or "").strip().lower()'
if old in s: s=s.replace(old,new,1); rep(True,"M8 _findings_all kaydi")
else: rep(False,"M8 _mc satiri")
mm = re.search(r'db\.upsert\(bus\.target,\s*bus\.findings\)', s)
if mm:
    s = s[:mm.start()] + 'db.upsert(bus.target, getattr(bus,"_findings_all",bus.findings))' + s[mm.end():]
    rep(True,"M8 db.upsert all findings")
else:
    rep(False,"M8 db.upsert cagrisi")

# ================= M9: AuthAgent.followup authenticated check =================
old = "    def followup(self,bus,http):\n        if not bus.login_forms: return\n"
new = "    def followup(self,bus,http):\n        if not bus.login_forms: return\n        if bus.data.get(\"authenticated\"): return\n"
if old in s: s=s.replace(old,new,1); rep(True,"M9 AuthAgent auth check")
else: rep(False,"M9 AuthAgent followup")

# ================= M10 + M6: skip exploiters + supervisor_agents =================
old = ("    load_plugins(sup,bus)\n"
       "    if skip:\n"
       "        sup.agents=[ag for ag in sup.agents if not any(s in ag.name.lower() for s in skip)]\n")
new = ("    load_plugins(sup,bus)\n"
       "    if skip:\n"
       "        sup.agents=[ag for ag in sup.agents if not any(s in ag.name.lower() for s in skip)]\n"
       "        for _t in list(sup.exploiters.keys()):\n"
       "            sup.exploiters[_t]=[ag for ag in sup.exploiters[_t] if ag in sup.agents]\n"
       "            if not sup.exploiters[_t]:\n"
       "                del sup.exploiters[_t]\n"
       "    bus._supervisor_agents=sup.agents\n")
if old in s: s=s.replace(old,new,1); rep(True,"M10 skip exploiters + supervisor_agents")
else: rep(False,"M10 skip blogu")

# ================= M12: sensitive persist =================
old = '"qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{}),"cookies":_collect_cookies(bus)}}'
new = '"qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{}),"sensitive":bus.data.get("sensitive",{}),"cookies":_collect_cookies(bus)}}'
if old in s: s=s.replace(old,new,1); rep(True,"M12 sensitive state")
else: rep(False,"M12 state dict")

wr("darkwp.py", s)

# ================= K2: webapp/main mask_secrets =================
w = rd("webapp.py")
old = 'clean=dw.ANSI.sub("",str(msg))'
new = 'clean=dw.ANSI.sub("",dw.mask_secrets(str(msg)))'
if old in w: w=w.replace(old,new,1); rep(True,"K2 webapp mask")
else: rep(False,"K2 webapp mask satiri")
wr("webapp.py", w)

m = rd("main.py")
old = 'clean = dw.ANSI.sub("", str(msg))'
new = 'clean = dw.ANSI.sub("", dw.mask_secrets(str(msg)))'
if old in m: m=m.replace(old,new,1); rep(True,"K2 main mask")
else: rep(False,"K2 main mask satiri")
wr("main.py", m)

# ================= tier4: K3/K7/K8/M2 =================
t4 = rd("agents/tier4.py")
if 'urlparse' not in t4.splitlines()[2] and 'urlparse' not in t4[:400]:
    t4 = t4.replace('from urllib.parse import urlsplit, urljoin', 'from urllib.parse import urlsplit, urljoin, urlparse, parse_qsl, urlunsplit')
# K7 _add_link
old_add = '''def _add_link(bus, u):
    try:
        ls = bus.links
        if u in ls: return False
        if hasattr(ls, "add"): ls.add(u)
        else: ls.append(u)
        return True
    except Exception:
        return False'''
new_add = '''def _add_link(bus, u):
    try:
        if hasattr(bus, "in_scope") and not bus.in_scope(u): return False
        if hasattr(bus, "add_link"): return bus.add_link(u)
        ls = bus.links
        if u in ls: return False
        if hasattr(ls, "add"): ls.add(u)
        else: ls.append(u)
        return True
    except Exception:
        return False'''
if old_add in t4: t4=t4.replace(old_add,new_add,1); rep(True,"K7 _add_link")
else: rep(False,"K7 _add_link")

# K8 host match
old_h = 'if host not in h and not h.endswith("." + host): continue'
new_h = 'if h.lower() != host.lower() and not h.lower().endswith("." + host.lower()): continue'
if old_h in t4: t4=t4.replace(old_h,new_h,1); rep(True,"K8 host match")
else: rep(False,"K8 host match")

# K3 Wayback/CommonCrawl anon=True
old_w1 = '&fl=original&limit=400" % host, timeout=25)'
new_w1 = '&fl=original&limit=400" % host, timeout=25, anon=True)'
if old_w1 in t4: t4=t4.replace(old_w1,new_w1,1); rep(True,"K3 wayback anon")
else: rep(False,"K3 wayback anon")
old_w2 = '&output=json&limit=200" % host, timeout=25)'
new_w2 = '&output=json&limit=200" % host, timeout=25, anon=True)'
if old_w2 in t4: t4=t4.replace(old_w2,new_w2,1); rep(True,"K3 commoncrawl anon")
else: rep(False,"K3 commoncrawl anon")

# K3 SourceMap rm anon
old_rm = 'rm = http.request(mu, timeout=15)'
new_rm = 'rm = http.request(mu, timeout=15, anon=(urlsplit(mu).netloc != bus.host))'
if old_rm in t4: t4=t4.replace(old_rm,new_rm,1); rep(True,"K3 sourcemap anon")
else: rep(False,"K3 sourcemap anon")

# M2 wayback query points
old_log = '        bus.log("  [wayback] %d yeni URL eklendi" % added)\n'
new_log = old_log + '''        for u in seen:
            try:
                sp=urlsplit(u)
                if sp.query:
                    _d=dict(parse_qsl(sp.query, keep_blank_values=True))
                    if _d: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",_d)
            except Exception: pass
'''
if old_log in t4: t4=t4.replace(old_log,new_log,1); rep(True,"M2 wayback query points")
else: rep(False,"M2 wayback log")
wr("agents/tier4.py", t4)

# ================= tier6: M6 yeniden yaz =================
t6 = '''# agents/tier6.py — DarkWP otonomi: auth sonrasi yeniden crawl (D-2)
import sys
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _find_agent(bus, name):
    for a in getattr(bus, "_supervisor_agents", []):
        if getattr(a, "name", "") == name:
            return type(a)
    return getattr(dw, name, None)


class AuthCrawlAgent(Agent):
    name = "AuthCrawlAgent"
    def followup(self, bus, http):
        if not bus.data.get("authenticated"): return
        if bus.data.get("_auth_crawled"): return
        bus.data["_auth_crawled"] = True
        bus.log("\\n[A53] AuthCrawlAgent (oturumlu yeniden crawl)")
        before = len(bus.links)
        for clsname in ("CrawlAgent", "JSAnalyzerAgent", "OpenAPIAgent", "ParamMinerAgent"):
            if bus.stopping(): break
            cls = _find_agent(bus, clsname)
            if cls is None: continue
            try: cls().discover(bus, http)
            except Exception as e:
                try: bus.log_error("authcrawl:" + clsname, e)
                except Exception: pass
        bus.log("  [authcrawl] %d yeni link, oturumlu kesif bitti" % max(0, len(bus.links) - before))
'''
wr("agents/tier6.py", t6); rep(True,"M6 AuthCrawlAgent yeniden yazildi")

# ================= tier7: M5 anon semantik =================
t7 = rd("agents/tier7.py")
old = 'sm.sessions["anon"] = {"sess": s, "authenticated": True}'
new = 'sm.sessions["anon"] = {"sess": s, "authenticated": False, "anon": True}'
if old in t7: t7=t7.replace(old,new,1); rep(True,"M5 anon oturum")
else: rep(False,"M5 anon oturum")
old = 'return [n for n, s in self.sessions.items() if s.get("authenticated")]'
new = 'return [n for n, s in self.sessions.items() if s.get("authenticated") or s.get("anon")]'
if old in t7: t7=t7.replace(old,new,1); rep(True,"M5 authenticated_names")
else: rep(False,"M5 authenticated_names")
wr("agents/tier7.py", t7)

# ================= tier8: M4 tech check =================
t8 = rd("agents/tier8.py")
old = '            if "sql" not in cat: continue\n'
new = ('            if "sql" not in cat: continue\n'
       '            _tech = (f.get("tech") or "").lower()\n'
       '            if _tech and _tech != "mysql":\n'
       '                bus.log("  [sqli-chain] %s icin MySQL payloadlari atlandi" % _tech)\n'
       '                continue\n')
if old in t8: t8=t8.replace(old,new,1); rep(True,"M4 sqli tech check")
else: rep(False,"M4 cat satiri")
wr("agents/tier8.py", t8)

# ================= tier9: K4 authenticated check =================
t9 = rd("agents/tier9.py")
old = '        if bus.data.get("_chain_done"): return\n        bus.data["_chain_done"] = True\n'
new = old + '        if bus.data.get("authenticated"): return\n'
if old in t9: t9=t9.replace(old,new,1); rep(True,"K4 AttackChain auth check")
else: rep(False,"K4 chain_done")
wr("agents/tier9.py", t9)

# ================= tier10: M7 open with =================
t10 = rd("agents/tier10.py")
old = '''            data = {}
            if os.path.exists(path):
                data = json.load(open(path, encoding="utf-8"))
            data[str(prof["target"])] = prof
            json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)'''
new = '''            data = {}
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            data[str(prof["target"])] = prof
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)'''
if old in t10: t10=t10.replace(old,new,1); rep(True,"M7 open with")
else: rep(False,"M7 open blok")
wr("agents/tier10.py", t10)

# ================= tier11: M3 tasks sort =================
t11 = rd("agents/tier11.py")
old = '        for name, prio in tasks:'
new = ('        _ORD = {"critical": 0, "high": 1, "medium": 2, "low": 3}\n'
       '        tasks = sorted(tasks, key=lambda t: _ORD.get(t[1], 9))\n'
       '        for name, prio in tasks:')
if old in t11: t11=t11.replace(old,new,1); rep(True,"M3 planner sort")
else: rep(False,"M3 tasks loop")
wr("agents/tier11.py", t11)

# ================= tier12: K5 wp test cookie GET =================
t12 = rd("agents/tier12.py")
old = '        lf_url = base + "/wp-login.php"\n'
new = ('        lf_url = base + "/wp-login.php"\n'
       '        try: http.request(lf_url, "GET", timeout=15)\n'
       '        except Exception: pass\n')
if old in t12: t12=t12.replace(old,new,1); rep(True,"K5 tier12 test cookie")
else: rep(False,"K5 tier12 wp-login")
wr("agents/tier12.py", t12)

# ================= tier13: K5 + K6 + M11 =================
t13 = rd("agents/tier13.py")
t13 = t13.replace("import sys, re, json, random", "import sys, re, json, random, os", 1)
old = '        url = base + "/wp-login.php"\n        tries = 0'
new = ('        url = base + "/wp-login.php"\n'
       '        try: http.request(url, "GET", timeout=15)\n'
       '        except Exception: pass\n'
       '        tries = 0')
if old in t13: t13=t13.replace(old,new,1); rep(True,"K5 tier13 test cookie")
else: rep(False,"K5 tier13 wp-login")

old = '''            json.dump(data, open(hp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
            bus.log("  [wp] harvest -> " + hp)'''
new = '''            with open(hp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            try: os.chmod(hp, 0o600)
            except Exception: pass
            bus.log("  [wp] harvest -> " + hp)'''
if old in t13: t13=t13.replace(old,new,1); rep(True,"K6 harvest chmod")
else: rep(False,"K6 harvest write")

old = '    def _scan(self, bus, url, text):'
new = '''    def _tckn_ok(self, s):
        d = [int(c) for c in re.sub(r'\\D', '', s)]
        if len(d) != 11 or d[0] == 0: return False
        odd = sum(d[0:9:2]); even = sum(d[1:8:2])
        if (odd * 7 - even) % 10 != d[9]: return False
        if sum(d[:10]) % 10 != d[10]: return False
        return True

    def _scan(self, bus, url, text):'''
if old in t13: t13=t13.replace(old,new,1); rep(True,"M11 _tckn_ok ekle")
else: rep(False,"M11 _scan")

old = 'try: add("tckn", [m.group(0) for m in self.TCKN.finditer(text)])'
new = 'try: add("tckn", [m.group(0) for m in self.TCKN.finditer(text) if self._tckn_ok(m.group(0))])'
if old in t13: t13=t13.replace(old,new,1); rep(True,"M11 tckn checksum")
else: rep(False,"M11 tckn satiri")
wr("agents/tier13.py", t13)

print("\n--- py_compile ---")
ok=True
for f in FILES:
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok=False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
