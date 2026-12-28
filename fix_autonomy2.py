import shutil, py_compile
def rd(p): return open(p, encoding="utf-8").read()
def wr(p, s): open(p, "w", encoding="utf-8").write(s)
def rep(ok, msg): print(("[OK]  " if ok else "[YOK] ") + msg)

shutil.copy("darkwp.py", "darkwp.py.bak14")
s = rd("darkwp.py")

old = '    ap.add_argument("--hide-info",action="store_true")\n'
new = (old
       + '    ap.add_argument("--goal",default=None)\n'
       + '    ap.add_argument("--profile",default=None)\n')
if old in s: s = s.replace(old, new, 1); rep(True, "argparse --goal/--profile")
else: rep(False, "argparse --hide-info satiri")

old = '    bus.min_confidence=getattr(a,"min_confidence",None); bus.hide_info=getattr(a,"hide_info",False)\n'
new = old + '    bus.goal=getattr(a,"goal",None); bus.profile_path=getattr(a,"profile",None)\n'
if old in s: s = s.replace(old, new, 1); rep(True, "do_scan bus.goal/profile_path")
else: rep(False, "do_scan min_confidence satiri")

wr("darkwp.py", s)
