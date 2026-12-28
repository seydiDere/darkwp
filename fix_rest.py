import os,re
def rd(p): return open(p,encoding="utf-8").read()
def wr(p,s): open(p,"w",encoding="utf-8").write(s)
def rep(s,old,new,label=""):
    if old in s: return s.replace(old,new,1), True
    print("  [YOK]", label); return s, False
def slc(s,start,end,new,label=""):
    i=s.find(start)
    if i<0: print("  [YOK start]",label); return s
    j=s.find(end,i)
    if j<0: print("  [YOK end]",label); return s
    return s[:i]+new+s[j:]

# webapp.py
p="webapp.py"; w=rd(p)
w=slc(w, '@app.route("/start",methods=["POST"])', '@app.route("/stop"', r'''@app.route("/start",methods=["POST"])
def start():
    with LOCK:
        if STATE["running"]:
            return jsonify({"ok":False,"msg":"Tarama zaten calisiyor"})
        STATE["running"]=True
    try:
        d=request.get_json(force=True) or {}
        url=(d.get("url") or "").strip()
        if not url:
            with LOCK: STATE["running"]=False
            return jsonify({"ok":False,"msg":"URL bos"})
        skip=d.get("skip") or "browser,tool"
        if d.get("browser"):
            skip=",".join([t for t in skip.split(",") if t.strip() and t.strip().lower()!="browser"])
        hdr=(d.get("header") or "").strip()
        cfg={"url":url,"list":None,"header":[hdr] if hdr else None,
             "workers":1,"threads":int(d.get("threads") or 12),"timeout":int(d.get("timeout") or 10),
             "max_pages":int(d.get("max_pages") or 25),"depth":int(d.get("depth") or 2),
             "max_points":int(d.get("max_points") or 40),"max_requests":int(d.get("max_requests") or 2000),
             "jitter":float(d.get("jitter") or 0.1),"proxy":None,"webhook":None,"oob":None,"exclude":None,
             "skip":skip or None,"browser":bool(d.get("browser")),"watch":0,
             "resume":bool(d.get("resume")),"rediscover":False,"selftest":False,
             "interactsh":False,"epss":bool(d.get("epss")),
             "max_seconds":int(d.get("max_seconds") or 240),
             "autoinstall":False,"no_autoinstall":False}
        with LOCK: LOGS.clear()
        STATE.update({"done":False,"error":None,"target":url,"findings":[],
                      "summary":{},"reports":[],"errors":[],"started":time.time()})
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        threading.Thread(target=run_scan,args=(cfg,),daemon=True).start()
    except Exception as e:
        with LOCK: STATE["running"]=False
        return jsonify({"ok":False,"msg":str(e)})
    return jsonify({"ok":True})

''', "webapp /start")
w=slc(w, '@app.route("/file/<path:name>")', "\nHTML = r'''", r'''@app.route("/file/<path:name>")
def files(name):
    bn=os.path.basename(name)
    if not (bn.startswith("rapor_") or bn.startswith("shot_")):
        return jsonify({"error":"forbidden"}), 403
    if not os.path.isfile(os.path.join(BASE,bn)):
        return jsonify({"error":"not found"}), 404
    return send_from_directory(BASE,bn)
''', "webapp /file")
w,_=rep(w, r'''        dw.do_scan(a,oob,db,cfg["url"],qt)
        oob.stop()''',
r'''        dw.do_scan(a,oob,db,cfg["url"],qt)
        try: dw.save_qtable(qt, os.path.join(BASE,"darkwp_qtable.json"))
        except Exception: pass
        oob.stop()''', "webapp save_qtable")
w,_=rep(w, r'''  tr.innerHTML="<td class='"+f.severity+"'>"+f.severity+"</td><td>"+(f.name||"")+"</td><td style='font-size:11px'>"+(f.url||"")+"</td><td style='font-size:11px'>"+(f.how||"")+"</td>";''',
r'''  var td=document.createElement("td"); td.className=f.severity||""; td.textContent=f.severity||""; tr.appendChild(td);
  td=document.createElement("td"); td.textContent=f.name||""; tr.appendChild(td);
  td=document.createElement("td"); td.style.fontSize="11px"; td.textContent=f.url||""; tr.appendChild(td);
  td=document.createElement("td"); td.style.fontSize="11px"; td.textContent=f.how||""; tr.appendChild(td);''', "webapp innerHTML")
wr(p,w); print("webapp.py PATCHED")

# tier1.py
p="agents/tier1.py"; a=rd(p)
bad='def _hidden(html):\nd = {}'
if bad in a: a=a.replace(bad,'def _hidden(html):\n    d = {}',1); print("tier1 _hidden fixed")
if "_dwp_patched" not in a:
    a,_=rep(a, r'''try:
    _orig_tamper = dw.tamper_variants
    def _tamper2(payload):
        vs = list(_orig_tamper(payload))
        try:
            for word in ("SELECT","UNION","SLEEP","OR","AND","WAITFOR"):
                if word in payload:
                    vs.append(payload.replace(word, word[0] + "".join(c.lower() if i % 2 else c for i, c in enumerate(word[1:]))))
            if " " in payload:
                vs.append(payload.replace(" ", "%09"))
        except Exception: pass
        out = []
        for v in vs:
            if v not in out: out.append(v)
        return out
    dw.tamper_variants = _tamper2
except Exception: pass''',
r'''if not getattr(dw.tamper_variants, "_dwp_patched", False):
    _orig_tamper = dw.tamper_variants
    def _tamper2(payload):
        vs = list(_orig_tamper(payload))
        try:
            for word in ("SELECT","UNION","SLEEP","OR","AND","WAITFOR"):
                if word in payload:
                    vs.append(payload.replace(word, word[0] + "".join(c.lower() if i % 2 else c for i, c in enumerate(word[1:]))))
            if " " in payload:
                vs.append(payload.replace(" ", "%09"))
        except Exception: pass
        out = []
        for v in vs:
            if v not in out: out.append(v)
        return out
    _tamper2._dwp_patched = True
    dw.tamper_variants = _tamper2''', "K3 tamper guard")
wr(p,a); print("tier1.py PATCHED")

# tier2.py
p="agents/tier2.py"; b=rd(p)
b,_=rep(b, r'''                try:
                    files = {fname: ("dwp" + ext, "<?php echo 99; ?>", "text/plain")}
                    r = dw.requests.post(cand["url"], data=data, files=files, timeout=15, verify=False, allow_redirects=True)
                except Exception:
                    continue''',
r'''                try:
                    files = {fname: ("dwp" + ext, "<?php echo 99; ?>", "text/plain")}
                    with bus._req_lock: bus.req_count += 1
                    r = dw.requests.post(cand["url"], data=data, files=files, timeout=15,
                                         verify=False, allow_redirects=True, proxies=http.proxies)
                except Exception:
                    continue''', "FileUpload budget")
b,_=rep(b, r'''            out = dw.subprocess.run([exe,"url",target,"--silence","--no-color"],
                                    capture_output=True,text=True,timeout=120).stdout or ""''',
r'''            try:
                out = dw.subprocess.run([exe,"url",target,"--silence","--no-color"],
                                        capture_output=True,text=True,timeout=120).stdout or ""
            except Exception:
                bus.log("  [dalfox] timeout -> atlandi"); return''', "dalfox timeout")
wr(p,b); print("tier2.py PATCHED")

# tier3.py
p="agents/tier3.py"; c=rd(p)
c,_=rep(c, r'''    def discover(self, bus, http):
        try:
            if not bus.oob or not bus.oob.base: return
        except Exception: return
        tok = bus.oob.token(); u = bus.oob.url(tok)''',
r'''    def discover(self, bus, http):
        try:
            if not bus.oob or not bus.oob.base: return
            if bus.oob.base.startswith("http://") and not getattr(bus.oob, "_domain", None):
                bus.log("  [log4shell] local HTTP OOB ile LDAP callback alinamaz -> atlandi (--interactsh gerekli)")
                return
        except Exception: return
        tok = bus.oob.token(); u = bus.oob.url(tok)''', "Log4Shell local")
c,_=rep(c, r'''                    if p["method"].upper() == "GET":
                        r = http.request(p["url"], "GET", params={param + "[$ne]": "x"})
                    else:''',
r'''                    if p["method"].upper() == "GET":
                        _b = dict(p.get("data") or {}); _b[param + "[$ne]"] = "x"
                        r = http.request(p["url"], "GET", params=_b)
                    else:''', "NoSQL GET")
c,_=rep(c, r'''            if p["method"].upper() == "GET":
                auth = http.request(url, "GET", params=data)
                try: anon = dw.requests.get(url, params=data, timeout=10, verify=False)
                except Exception: continue
            else:
                auth = http.request(url, "POST", data=data)
                try: anon = dw.requests.post(url, data=data, timeout=10, verify=False)
                except Exception: continue
            if not auth or anon is None: continue''',
r'''            if p["method"].upper() == "GET":
                auth = http.request(url, "GET", params=data)
                try:
                    with bus._req_lock: bus.req_count += 1
                    anon = dw.requests.get(url, params=data, timeout=10, verify=False, proxies=http.proxies)
                except Exception: continue
            else:
                auth = http.request(url, "POST", data=data)
                try:
                    with bus._req_lock: bus.req_count += 1
                    anon = dw.requests.post(url, data=data, timeout=10, verify=False, proxies=http.proxies)
                except Exception: continue
            if auth is None or anon is None: continue''', "AuthDiff budget")
wr(p,c); print("tier3.py PATCHED")
