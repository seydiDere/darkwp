import shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak15")
s = rd("darkwp.py")

# --- 1) Gate: cooldown + use adaptive min_interval ---
old = '''        with self.bus._lock:
            nojit = getattr(self.bus,"_nojitter",0)
            throttle = self.bus._throttle
        if self.bus.jitter and not nojit: time.sleep(random.uniform(0,self.bus.jitter))
        if throttle>0: time.sleep(random.uniform(0,throttle))'''
new = '''        with self.bus._lock:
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
        if wait_mi > 0: time.sleep(wait_mi)'''
if old in s: s=s.replace(old,new,1); rep(True,"gate: cooldown + min_interval")
else: rep(False,"gate blok")

# --- 2) Realistic headers ---
old = '        if headers: hdrs.update(headers)\n'
new = ('        if headers: hdrs.update(headers)\n'
       '        try:\n'
       '            if "Accept" not in hdrs: hdrs["Accept"]=random.choice(["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8","application/json, text/plain, */*","*/*"])\n'
       '            if "Accept-Language" not in hdrs: hdrs["Accept-Language"]=random.choice(["tr-TR,tr;q=0.9,en;q=0.8","en-US,en;q=0.9","tr,en;q=0.8"])\n'
       '            if "Connection" not in hdrs: hdrs["Connection"]="keep-alive"\n'
       '        except Exception: pass\n')
if old in s: s=s.replace(old,new,1); rep(True,"header randomizasyonu")
else: rep(False,"headers satiri")

# --- 3) Adaptive response handling ---
old = '''                    if r.status_code==429:
                        self.bus._throttle=min(2.0,self.bus._throttle+0.5)
                        if attempt<2:
                            ra=r.headers.get("Retry-After")
                            try: wait=float(ra)
                            except Exception: wait=2*(attempt+1)
                            time.sleep(min(wait,10)); continue
                    else:
                        self.bus._throttle=max(0.0,self.bus._throttle*0.98)'''
new = '''                    _body=(r.text or "")[:4000].lower()
                    _waf=any(k in _body for k in ("cloudflare","captcha","attention required","access denied","just a moment","too many requests","rate limit","blocked","checking your browser"))
                    if r.status_code==429 or (r.status_code in (403,503) and _waf):
                        with self.bus._lock:
                            _mi=getattr(self.bus,"min_interval",0.0)
                            _mi=min(3.0, max(0.5, _mi*1.6 if _mi else 0.5))
                            self.bus.min_interval=_mi
                            self.bus._throttle=min(2.0,self.bus._throttle+0.5)
                            _cd=2.0 if r.status_code==429 else 5.0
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
                                self.bus.min_interval=max(0.0,self.bus.min_interval*0.98)
                            self.bus._err_streak=0'''
if old in s: s=s.replace(old,new,1); rep(True,"adaptive 429/403/WAF")
else: rep(False,"429 blok")

# --- 4) Error streak (connection reset vb.) backoff ---
old = '''                except Exception as e:
                    with self.bus._req_lock:
                        self._fail+=1
                        if self._fail>=3: self.use_urllib=True
                    self.bus.log_error("requests",e)'''
new = '''                except Exception as e:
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
                                if not getattr(self.bus,"_adapt_warned2",False):
                                    self.bus._adapt_warned2=True
                                    try: self.bus.log("  [adapt] ardisik hata -> yavasliyor (min_interval=%.2fs)"%_mi)
                                    except Exception: pass
                    except Exception: pass
                    self.bus.log_error("requests",e)'''
if old in s: s=s.replace(old,new,1); rep(True,"error streak backoff")
else: rep(False,"exception blok")

# --- 5) do_scan: gentle default min_interval (0.03s => ~33 req/s) ---
old = '    bus.goal=getattr(a,"goal",None); bus.profile_path=getattr(a,"profile",None)\n'
new = old + '    try: bus.min_interval=float(getattr(bus,"min_interval",0) or 0.03)\n    except Exception: pass\n'
if old in s: s=s.replace(old,new,1); rep(True,"do_scan default min_interval=0.03")
else: rep(False,"do_scan goal satiri")

wr("darkwp.py", s)

print("\n--- py_compile ---")
ok=True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py","agents/tier4.py","agents/tier5.py","agents/tier6.py","agents/tier7.py","agents/tier8.py","agents/tier9.py","agents/tier10.py","agents/tier11.py"):
    try: py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e: ok=False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if ok else "\nDERLEME HATASI VAR")
