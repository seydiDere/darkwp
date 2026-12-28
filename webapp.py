#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# webapp.py v2 — kalici durum, Durdur, ek ayarlar, gecmis
import os, sys, json, time, glob, threading, argparse
from flask import Flask, request, jsonify, send_from_directory

BASE=os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE); sys.path.insert(0,BASE)
import darkwp as dw

app=Flask(__name__)
LOCK=threading.Lock()
LOGS=[]
STATE={"running":False,"done":False,"error":None,"target":"","findings":[],
       "summary":{},"reports":[],"errors":[],"started":0}
LAST_BUS={}
LASTFILE=os.path.join(BASE,"web_last.json")

def _save_last():
    try:
        with LOCK: snap={"state":dict(STATE),"logs":LOGS[-3000:]}
        with open(LASTFILE,"w",encoding="utf-8") as f: json.dump(snap,f,ensure_ascii=False,default=str)
    except Exception: pass

def _load_last():
    try:
        if os.path.exists(LASTFILE):
            snap=json.load(open(LASTFILE,encoding="utf-8")); st=snap.get("state") or {}
            with LOCK:
                LOGS[:]=list(snap.get("logs") or [])
                for k in STATE:
                    if k in st: STATE[k]=st[k]
            STATE["running"]=False
    except Exception: pass
_load_last()

_orig_log=dw.Bus.log
def _hook_log(self,msg):
    try:
        clean=dw.ANSI.sub("",dw.mask_secrets(str(msg)))
        with LOCK:
            LOGS.append(clean)
            if len(LOGS)>4000: del LOGS[:1000]
    except Exception: pass
    _orig_log(self,msg)
dw.Bus.log=_hook_log

_orig_report=dw.report
def _hook_report(bus,db):
    LAST_BUS["bus"]=bus
    return _orig_report(bus,db)
dw.report=_hook_report

def run_scan(cfg):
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
        _save_last()

@app.route("/")
def index(): return HTML

@app.route("/manifest.json")
def manifest():
    return jsonify({"name":"DarkWP","short_name":"DarkWP","start_url":"/","display":"standalone",
                    "background_color":"#111111","theme_color":"#00ffff"})

@app.route("/state")
def state():
    with LOCK:
        total=len(LOGS); snap=dict(STATE)
    return jsonify({"state":snap,"total":total})

@app.route("/start",methods=["POST"])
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

@app.route("/stop",methods=["POST"])
def stop():
    try: dw.STOP_EVENT.set()
    except Exception: pass
    return jsonify({"ok":True})

@app.route("/logs")
def logs():
    since=int(request.args.get("since","0"))
    with LOCK:
        chunk=LOGS[since:]; total=len(LOGS)
        running=STATE["running"]; done=STATE["done"]; error=STATE["error"]
    return jsonify({"logs":chunk,"total":total,"running":running,
                    "done":done,"error":error})

@app.route("/result")
def result():
    with LOCK: snap=dict(STATE)
    return jsonify({"findings":snap["findings"],"summary":snap["summary"],"reports":snap["reports"],
                    "errors":snap["errors"],"running":snap["running"],"done":snap["done"],"error":snap["error"]})

@app.route("/history")
def history():
    out=[]
    for f in sorted(glob.glob(os.path.join(BASE,"rapor_*")), key=os.path.getmtime, reverse=True)[:25]:
        try: out.append({"name":os.path.basename(f),"size":os.path.getsize(f),"mtime":int(os.path.getmtime(f))})
        except Exception: pass
    return jsonify({"files":out})

@app.route("/file/<path:name>")
def files(name):
    bn=os.path.basename(name)
    if not (bn.startswith("rapor_") or bn.startswith("shot_")):
        return jsonify({"error":"forbidden"}), 403
    if not os.path.isfile(os.path.join(BASE,bn)):
        return jsonify({"error":"not found"}), 404
    return send_from_directory(BASE,bn)

HTML = r'''<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#111"><link rel="manifest" href="/manifest.json">
<title>DarkWP</title>
<style>
 body{font-family:system-ui,Arial,sans-serif;background:#0f1216;color:#e6e6e6;margin:0;padding:12px}
 h1{color:#00ffff;font-size:20px;margin:6px 0 12px}
 label{font-size:13px;color:#9ad}
 input[type=text],input[type=number]{width:100%;box-sizing:border-box;background:#161b22;color:#eee;
   border:1px solid #2b3440;border-radius:8px;padding:10px;font-size:15px;margin:4px 0 8px}
 .row{display:flex;gap:8px}.row>div{flex:1}
 .btnrow{display:flex;gap:8px;margin-top:6px}.btnrow button{flex:1}
 button{background:#00b3b3;color:#04131a;border:0;border-radius:10px;padding:14px;font-weight:700;font-size:16px}
 button:disabled{opacity:.45}
 #stopb{background:#e05555;color:#fff}
 .chk{display:flex;align-items:center;gap:8px;margin:6px 0;font-size:14px}
 pre{background:#0b0e12;border:1px solid #22303c;border-radius:8px;padding:10px;height:250px;overflow:auto;
   white-space:pre-wrap;font-size:12px;line-height:1.35}
 .card{background:#141a21;border:1px solid #22303c;border-radius:10px;padding:10px;margin-top:12px}
 table{width:100%;border-collapse:collapse;font-size:12px}
 th,td{border:1px solid #22303c;padding:6px;text-align:left;vertical-align:top}
 .Critical{color:#ff4d4d;font-weight:700}.High{color:#ff6b6b}.Medium{color:#f2b632}.Low{color:#4da6ff}.Info{color:#9aa}
 a{color:#00e0e0}.muted{color:#8a98a8;font-size:12px}
 details{margin-top:8px}
</style></head><body>
<h1>DarkWP — Otonom Pentest</h1>
<label>Hedef URL</label><input id="url" type="text" placeholder="https://hedef.com">
<div class="row"><div><label>Threads</label><input id="threads" type="number" value="12"></div>
<div><label>Max istek</label><input id="max_requests" type="number" value="2000"></div></div>
<div class="row"><div><label>Max saniye</label><input id="max_seconds" type="number" value="600"></div>
<div><label>Timeout</label><input id="timeout" type="number" value="10"></div></div>
<div class="row"><div><label>depth</label><input id="depth" type="number" value="1"></div>
<div><label>max_points</label><input id="max_points" type="number" value="25"></div></div>
<div class="row"><div><label>max_pages</label><input id="max_pages" type="number" value="15"></div>
<div><label>Skip</label><input id="skip" type="text" value="browser,tool"></div></div>
<label>Header (opsiyonel: Cookie: a=1)</label><input id="header" type="text" placeholder="Cookie: session=abc">
<div class="chk"><input id="resume" type="checkbox"><span>resume (kaldigin yerden devam)</span></div>
<div class="chk"><input id="browser" type="checkbox"><span>browser (DOM XSS/flow; kuruluysa)</span></div>
<div class="chk"><input id="epss" type="checkbox"><span>epss (CVE EPSS zenginlestirme)</span></div>
<div class="btnrow"><button id="go" onclick="startScan()">Taramayi Baslat</button>
<button id="stopb" onclick="stopScan()" disabled>Durdur</button></div>
<div id="status" class="muted" style="margin:8px 0">Hazir.</div>
<pre id="log">— loglar burada —</pre>
<div class="card" id="rescard" style="display:none">
  <div id="summary"></div><div id="reports" style="margin:8px 0"></div>
  <table id="tbl"><thead><tr><th>Seviye</th><th>Bulgu</th><th>URL</th><th>Nasil</th></tr></thead><tbody></tbody></table>
  <details id="errbox" style="display:none"><summary>Ajan hatalari</summary><pre id="errtext" style="height:140px"></pre></details>
</div>
<div class="card"><b>Gecmis raporlar</b><div id="hist" style="margin-top:6px;font-size:12px"></div></div>
<script>
var FIDS=["url","threads","max_requests","max_seconds","depth","max_points","max_pages","timeout","skip","header"];
var since=0, timer=null;
function $(id){return document.getElementById(id);}
function chk(id){return $(id).checked;}
function val(id){return $(id).value;}
function saveForm(){var o={};FIDS.forEach(function(i){o[i]=$(i).value;});o.resume=chk("resume");o.browser=chk("browser");o.epss=chk("epss");localStorage.setItem("dw_form2",JSON.stringify(o));}
function loadForm(){try{var o=JSON.parse(localStorage.getItem("dw_form2")||"{}");FIDS.forEach(function(i){if(o[i]!==undefined)$(i).value=o[i];});["resume","browser","epss"].forEach(function(i){if(o[i]!==undefined)$(i).checked=!!o[i];});}catch(e){}}
function setRunning(r){$("go").disabled=!!r;$("stopb").disabled=!r;}
function startPolling(){if(!timer)timer=setInterval(poll,800);}
async function startScan(){
 var b={url:val("url"),threads:val("threads"),max_requests:val("max_requests"),max_seconds:val("max_seconds"),
  depth:val("depth"),max_points:val("max_points"),max_pages:val("max_pages"),timeout:val("timeout"),
  skip:val("skip"),header:val("header"),resume:chk("resume"),browser:chk("browser"),epss:chk("epss")};
 if(!b.url){alert("URL gir");return;}
 saveForm();setRunning(true);$("status").innerText="Tarama baslatiliyor...";$("log").innerText="";
 $("rescard").style.display="none";since=0;
 var r=await fetch("/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)});
 var j=await r.json(); if(!j.ok){alert(j.msg);setRunning(false);return;} startPolling();
}
async function stopScan(){await fetch("/stop",{method:"POST"});$("status").innerText="Durdurma istendi...";}
async function poll(){
 var r=await fetch("/logs?since="+since);var j=await r.json();var el=$("log");
 if(j.logs.length){el.innerText+=j.logs.join("\n")+"\n";since=j.total;el.scrollTop=el.scrollHeight;}
 if(!j.running&&j.done){clearInterval(timer);timer=null;setRunning(false);$("status").innerText="Bitti.";loadResult();}
 if(!j.running&&j.error){clearInterval(timer);timer=null;setRunning(false);$("status").innerText="Hata: "+j.error;}
}
async function loadResult(){
 var r=await fetch("/result");var j=await r.json();var s=j.summary||{};
 $("summary").innerHTML="<b>Bulgu:</b> "+(s.count||0)+" &nbsp; <b>Exploited:</b> "+(s.exploited||0)+
  " &nbsp; <b>Risk:</b> "+(s.risk||0)+"/100 &nbsp; <b>WAF:</b> "+(s.waf||"-")+" &nbsp; <b>Hata:</b> "+(s.errors||0);
 $("reports").innerHTML=(j.reports||[]).map(function(f){return "<a href='/file/"+encodeURIComponent(f)+"' target='_blank'>"+f+"</a>";}).join(" &nbsp;|&nbsp; ");
 var tb=document.querySelector("#tbl tbody");tb.innerHTML="";
 (j.findings||[]).forEach(function(f){var tr=document.createElement("tr");
  var td=document.createElement("td"); td.className=f.severity||""; td.textContent=f.severity||""; tr.appendChild(td);
  td=document.createElement("td"); td.textContent=f.name||""; tr.appendChild(td);
  td=document.createElement("td"); td.style.fontSize="11px"; td.textContent=f.url||""; tr.appendChild(td);
  td=document.createElement("td"); td.style.fontSize="11px"; td.textContent=f.how||""; tr.appendChild(td);
  tb.appendChild(tr);});
 var er=j.errors||[];
 if(er.length){$("errtext").innerText=er.join("\n");$("errbox").style.display="block";}else{$("errbox").style.display="none";}
 $("rescard").style.display="block";
}
async function loadHistory(){
 var r=await fetch("/history");var j=await r.json();
 $("hist").innerHTML=(j.files||[]).map(function(f){return "<a href='/file/"+encodeURIComponent(f.name)+"' target='_blank'>"+f.name+"</a>";}).join("<br>");
}
async function init(){
 loadForm();
 try{
  var r=await fetch("/state");var j=await r.json();var s=j.state||{};
  if(j.total>0){var lr=await fetch("/logs?since=0");var lj=await lr.json();$("log").innerText=lj.logs.join("\n");since=lj.total;}
  setRunning(!!s.running);
  if(s.running){$("status").innerText="Tarama devam ediyor...";startPolling();}
  else if(s.done){$("status").innerText="Son tarama bitti.";loadResult();}
  else if(s.error){$("status").innerText="Hata: "+s.error;}
 }catch(e){}
 loadHistory();
}
window.addEventListener("load",init);
</script></body></html>'''

if __name__=="__main__":
    print("DarkWP Web UI v2 -> http://127.0.0.1:5000")
    app.run(host="127.0.0.1",port=5000,threaded=True)
