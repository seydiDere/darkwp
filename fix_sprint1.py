import shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak8")
s = rd("darkwp.py")

# 1) add_finding: verification param
old = '    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence=""):'
new = '    def add_finding(self,name,sev,url="",detail="",evidence="",exploited=False,how="",category="",confidence="",verification=None):'
if old in s: s = s.replace(old, new, 1); rep(True, "add_finding signature +verification")
else: rep(False, "add_finding signature")

# findings dict: agent + verification
old = '"cvss":cvss_estimate(sev,exploited,confidence),"epss":None}'
new = '"cvss":cvss_estimate(sev,exploited,confidence),"epss":None,"agent":getattr(self,"current_agent",""),"verification":list(verification or [])}'
if old in s: s = s.replace(old, new, 1); rep(True, "finding dict agent+verification")
else: rep(False, "finding dict")

# 2) Supervisor current_agent
old = 'self.bus.data["coverage"]["agents"].add(a.name)\n            try: a.discover(self.bus,self.http)'
new = 'self.bus.data["coverage"]["agents"].add(a.name)\n            self.bus.current_agent=a.name\n            try: a.discover(self.bus,self.http)'
if old in s: s = s.replace(old, new, 1); rep(True, "discover current_agent")
else: rep(False, "discover current_agent")

old = 'self.bus.data["coverage"]["agents"].add(a.name)\n            try: a.followup(self.bus,self.http)'
new = 'self.bus.data["coverage"]["agents"].add(a.name)\n            self.bus.current_agent=a.name\n            try: a.followup(self.bus,self.http)'
if old in s: s = s.replace(old, new, 1); rep(True, "followups current_agent")
else: rep(False, "followups current_agent")

old = 'for agent in _agents:\n                try:'
new = 'for agent in _agents:\n                self.bus.current_agent=agent.name\n                try:'
if old in s: s = s.replace(old, new, 1); rep(True, "exploit_all current_agent")
else: rep(False, "exploit_all current_agent")

# 3) report filter (min-confidence / hide-info) right after epss
old = '    if getattr(bus,"epss",False): enrich_epss(bus)\n'
if old in s:
    ins = ('    if getattr(bus,"epss",False): enrich_epss(bus)\n'
           '    _mc=(getattr(bus,"min_confidence",None) or "").strip().lower()\n'
           '    if _mc or getattr(bus,"hide_info",False):\n'
           '        _order={"kesin":3,"olasi":2,"olası":2,"spekülatif":1,"spekulatif":1}\n'
           '        _need=_order.get(_mc,0) if _mc else 0\n'
           '        def _keep(f):\n'
           '            if getattr(bus,"hide_info",False) and f.get("severity")=="Info": return False\n'
           '            if _need and _order.get((f.get("confidence") or "").strip().lower(),0)<_need: return False\n'
           '            return True\n'
           '        bus.findings=[f for f in bus.findings if _keep(f)]\n'
           '        bus.log("  [filtre] min_confidence=%s hide_info=%s -> %d bulgu" % (_mc or "-", getattr(bus,"hide_info",False), len(bus.findings)))\n')
    s = s.replace(old, ins, 1); rep(True, "report filter bloku")
else:
    rep(False, "report filter bloku")

# 4) HTML tabloya Kaynak kolonu
old = '''f"<td style='font:11px monospace'>{e((f.get('evidence') or '')[:200])}</td></tr>" for i,f in enumerate(ordered,1))'''
new = '''f"<td style='font:11px monospace'>{e((f.get('evidence') or '')[:200])}</td>"
        f"<td style='font:11px monospace'>{e(f.get('agent') or '')}</td></tr>" for i,f in enumerate(ordered,1))'''
if old in s: s = s.replace(old, new, 1); rep(True, "rows agent kolonu")
else: rep(False, "rows agent kolonu")

old = '<th>Detay</th><th>Kanit</th></tr>'
new = '<th>Detay</th><th>Kanit</th><th>Kaynak</th></tr>'
if old in s: s = s.replace(old, new, 1); rep(True, "th Kaynak")
else: rep(False, "th Kaynak")

# 5) argparse + two flags
old = '    ap.add_argument("--max-seconds",type=int,default=0)\n'
new = ('    ap.add_argument("--max-seconds",type=int,default=0)\n'
       '    ap.add_argument("--min-confidence",default=None)\n'
       '    ap.add_argument("--hide-info",action="store_true")\n')
if old in s: s = s.replace(old, new, 1); rep(True, "argparse --min-confidence/--hide-info")
else: rep(False, "argparse flags")

# 6) do_scan: bus.min_confidence / hide_info
old = '    bus=Bus(cfg); load_stats(bus,"darkwp_bandit.json"); bus.old_keys=db.known(target)\n'
new = (old +
       '    bus.min_confidence=getattr(a,"min_confidence",None); bus.hide_info=getattr(a,"hide_info",False)\n')
if old in s: s = s.replace(old, new, 1); rep(True, "do_scan min_confidence/hide_info")
else: rep(False, "do_scan attrs")

wr("darkwp.py", s)

print("\n--- py_compile ---")
ok = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
