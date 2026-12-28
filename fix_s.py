import re, shutil, py_compile

def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

def class_span(src, name):
    m = re.search(r'(^class ' + re.escape(name) + r'\b.*?)(?=^class |\Z)', src, re.M | re.S)
    return (m.start(1), m.end(1)) if m else None
def scope_apply(src, name, fn):
    sp = class_span(src, name)
    if not sp: return src, 0
    a, b = sp
    nb, n = fn(src[a:b])
    if n == 0: return src, 0
    return src[:a] + nb + src[b:], n

for f in ("darkwp.py", "webapp.py"):
    shutil.copy(f, f + ".bak2")

# ================= darkwp.py =================
s = rd("darkwp.py")

# S-1 boş hedef listesi kontrolü
pat = re.compile(r'(^[ \t]*)(if a\.browser and len\(targets\)>1 and a\.workers>1[^\n]*\n)', re.M)
def repl1(m):
    i = m.group(1)
    return (i + "if not targets:\n"
            + i + '    print(f"{C.Y}[!] Hedef listesi bos -> cikiliyor{C.W}")\n'
            + i + "    return\n" + m.group(0))
s, n = pat.subn(repl1, s, count=1)
rep(n > 0, "S-1 bos hedef listesi")

# S-3 workers/threads cap
pat3 = re.compile(r'^[ \t]*elif a\.no_autoinstall: AUTOINSTALL=False\n', re.M)
def repl3(m):
    i = re.match(r'[ \t]*', m.group(0)).group(0)
    return m.group(0) + i + "a.workers = max(1, min(64, a.workers))\n" + i + "a.threads = max(1, min(200, a.threads))\n"
s, n = pat3.subn(repl3, s, count=1)
rep(n > 0, "S-3 workers/threads ust sinir")

# S-4 nojitter kilitli okuma
pat4 = re.compile(
    r'([ \t]*)if self\.bus\.jitter and not getattr\(self\.bus,"_nojitter",0\): time\.sleep\(random\.uniform\(0,self\.bus\.jitter\)\)\n'
    r'\1if self\.bus\._throttle>0: time\.sleep\(random\.uniform\(0,self\.bus\._throttle\)\)')
def repl4(m):
    i = m.group(1)
    return (i + "with self.bus._lock:\n"
            + i + '    nojit = getattr(self.bus,"_nojitter",0)\n'
            + i + "    throttle = self.bus._throttle\n"
            + i + "if self.bus.jitter and not nojit: time.sleep(random.uniform(0,self.bus.jitter))\n"
            + i + "if throttle>0: time.sleep(random.uniform(0,throttle))")
s, n = pat4.subn(repl4, s, count=1)
rep(n > 0, "S-4 nojitter kilitli")

# S-5 in_scope domain kontrolü
pat5 = re.compile(r'([ \t]*)def in_scope\(self,url\):\n[ \t]*if self\.exclude and re\.search\(self\.exclude,url\): return False\n[ \t]*return True')
def repl5(m):
    i = m.group(1)
    return (i + "def in_scope(self,url):\n"
            + i + "    u = urlparse(url)\n"
            + i + "    if u.netloc and u.netloc != self.host: return False\n"
            + i + "    if self.exclude and re.search(self.exclude,url): return False\n"
            + i + "    return True")
s, n = pat5.subn(repl5, s, count=1)
rep(n > 0, "S-5 in_scope domain")

# S-8 DOMXSSAgent iç döngü stopping
def _s8(block):
    pat = re.compile(r'([ \t]*)(for param in list\(point\["data"\]\.keys\(\)\)\[:3\]:)[ \t]*\n([ \t]*)')
    def repl(m):
        return (m.group(1)+m.group(2)+"\n"+m.group(3)+"if bus.stopping(): break\n"+m.group(3))
    return pat.subn(repl, block)
s, n = scope_apply(s, "DOMXSSAgent", _s8)
rep(n > 0, "S-8 DOMXSS ic dongu stopping")

# S-2 _PIP_LOCK + ensure_pkg
if "_PIP_LOCK" not in s:
    m = re.search(r'^_PIP_TRIED\s*=\s*set\(\)', s, re.M)
    if m:
        s = s[:m.start()] + "_PIP_LOCK = threading.Lock()\n" + s[m.start():]
        rep(True, "S-2 _PIP_LOCK tanimi")
    else:
        rep(False, "S-2 _PIP_TRIED bulunamadi")
else:
    rep(True, "S-2 _PIP_LOCK zaten var")

pat2 = re.compile(r'([ \t]*)if not AUTOINSTALL or import_name in _PIP_TRIED: return False\n[ \t]*_PIP_TRIED\.add\(import_name\); pip_name = pip_name or import_name')
def repl2(m):
    i = m.group(1)
    return (i + "if not AUTOINSTALL: return False\n"
            + i + "with _PIP_LOCK:\n"
            + i + "    if import_name in _PIP_TRIED: return False\n"
            + i + "    _PIP_TRIED.add(import_name)\n"
            + i + "pip_name = pip_name or import_name")
s, n = pat2.subn(repl2, s, count=1)
rep(n > 0, "S-2 ensure_pkg kilitli")

wr("darkwp.py", s)

# ================= webapp.py =================
w = rd("webapp.py")

# S-6 /state
b = '''@app.route("/state")
def state():
    with LOCK: total=len(LOGS)
    return jsonify({"state":STATE,"total":total})'''
a = '''@app.route("/state")
def state():
    with LOCK:
        total=len(LOGS); snap=dict(STATE)
    return jsonify({"state":snap,"total":total})'''
if b in w: w = w.replace(b, a); rep(True, "S-6 /state")
else: rep(False, "S-6 /state")

# S-6 /logs
b = '''@app.route("/logs")
def logs():
    since=int(request.args.get("since","0"))
    with LOCK: chunk=LOGS[since:]; total=len(LOGS)
    return jsonify({"logs":chunk,"total":total,"running":STATE["running"],
                    "done":STATE["done"],"error":STATE["error"]})'''
a = '''@app.route("/logs")
def logs():
    since=int(request.args.get("since","0"))
    with LOCK:
        chunk=LOGS[since:]; total=len(LOGS)
        running=STATE["running"]; done=STATE["done"]; error=STATE["error"]
    return jsonify({"logs":chunk,"total":total,"running":running,
                    "done":done,"error":error})'''
if b in w: w = w.replace(b, a); rep(True, "S-6 /logs")
else: rep(False, "S-6 /logs")

# S-6 /result
b = '''@app.route("/result")
def result():
    return jsonify({"findings":STATE["findings"],"summary":STATE["summary"],"reports":STATE["reports"],
                    "errors":STATE["errors"],"running":STATE["running"],"done":STATE["done"],"error":STATE["error"]})'''
a = '''@app.route("/result")
def result():
    with LOCK: snap=dict(STATE)
    return jsonify({"findings":snap["findings"],"summary":snap["summary"],"reports":snap["reports"],
                    "errors":snap["errors"],"running":snap["running"],"done":snap["done"],"error":snap["error"]})'''
if b in w: w = w.replace(b, a); rep(True, "S-6 /result")
else: rep(False, "S-6 /result")

# S-7 run_scan (full literal, yoksa minimal fallback)
b = '''def run_scan(cfg):
    try:
        a=argparse.Namespace(**cfg)
        oob=dw.OOB(None,False)
        db=dw.DB(os.path.join(BASE,"darkwp.sqlite3"))
        qt=dw.load_qtable(os.path.join(BASE,"darkwp_qtable.json"))
        dw.do_scan(a,oob,db,cfg["url"],qt)
        try: dw.save_qtable(qt, os.path.join(BASE,"darkwp_qtable.json"))
        except Exception: pass
        oob.stop()
        bus=LAST_BUS.get("bus")
        if bus:
            STATE["findings"]=bus.findings
            STATE["errors"]=[f"{w}: {e}" for w,e in bus.errors][:80]
            STATE["summary"]={"count":len(bus.findings),
                "exploited":sum(1 for f in bus.findings if f.get("exploited")),
                "risk":min(100,sum(dw.SCORE.get(f.get("severity",""),0) for f in bus.findings)),
                "tech":bus.data.get("tech",[]),"waf":bus.data.get("waf"),
                "errors":len(bus.errors),"reqs":bus.req_count}
        files=sorted(glob.glob(os.path.join(BASE,"rapor_*")), key=os.path.getmtime)
        STATE["reports"]=[os.path.basename(f) for f in files[-4:]]
        STATE["done"]=True
    except Exception as e:
        STATE["error"]=str(e)
    finally:
        STATE["running"]=False
        _save_last()'''
a = '''def run_scan(cfg):
    try:
        a=argparse.Namespace(**cfg)
        oob=dw.OOB(None,False)
        db=dw.DB(os.path.join(BASE,"darkwp.sqlite3"))
        qt=dw.load_qtable(os.path.join(BASE,"darkwp_qtable.json"))
        newc=dw.do_scan(a,oob,db,cfg["url"],qt)
        try: dw.save_qtable(qt, os.path.join(BASE,"darkwp_qtable.json"))
        except Exception: pass
        oob.stop()
        bus=LAST_BUS.get("bus")
        if bus:
            with LOCK:
                STATE["findings"]=bus.findings
                STATE["errors"]=[f"{w}: {e}" for w,e in bus.errors][:80]
                STATE["summary"]={"count":len(bus.findings),
                    "exploited":sum(1 for f in bus.findings if f.get("exploited")),
                    "risk":min(100,sum(dw.SCORE.get(f.get("severity",""),0) for f in bus.findings)),
                    "tech":bus.data.get("tech",[]),"waf":bus.data.get("waf"),
                    "errors":len(bus.errors),"reqs":bus.req_count,
                    "new":newc}
        files=sorted(glob.glob(os.path.join(BASE,"rapor_*")), key=os.path.getmtime)
        with LOCK:
            STATE["reports"]=[os.path.basename(f) for f in files[-4:]]
            STATE["done"]=True
    except Exception as e:
        with LOCK:
            STATE["error"]=str(e)
    finally:
        with LOCK:
            STATE["running"]=False
        _save_last()'''
if b in w:
    w = w.replace(b, a); rep(True, "S-7 run_scan (tam)")
else:
    old = w
    w = w.replace('dw.do_scan(a,oob,db,cfg["url"],qt)', 'newc=dw.do_scan(a,oob,db,cfg["url"],qt)')
    rep(w != old, "S-7 newc (minimal)")
    old = w
    w = w.replace('"reqs":bus.req_count}', '"reqs":bus.req_count, "new":newc}')
    rep(w != old, 'S-7 "new" alani (minimal)')

wr("webapp.py", w)

# ================= derleme =================
print("\n--- py_compile ---")
okall = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: okall = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if okall else "\nDERLEME HATASI VAR")
