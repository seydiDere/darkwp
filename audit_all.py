#!/usr/bin/env python3
# audit_all.py — DarkWP tam denetim: syntax, ajan cakismasi, engine lint, icerik, smoke test
import contextlib, glob, io, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

LINES = []
PROBLEMS = []


def out(s=""):
    print(s)
    LINES.append(str(s))


def problem(s):
    PROBLEMS.append(s)
    out("  [HATA] " + s)


def hr(t):
    out("\n" + "=" * 72)
    out(t)
    out("=" * 72)


# 1) syntax
hr("1) SYNTAX — tum .py dosyalari")
files = sorted(set(glob.glob("*.py")) | set(glob.glob("agents/tier*.py")) | set(glob.glob("tests/*.py")))
bad = 0
for f in files:
    try:
        compile(open(f, encoding="utf-8").read(), f, "exec")
    except Exception as e:
        bad += 1
        problem("syntax %s: %s" % (f, e))
out("  dosya: %d | hata: %d" % (len(files), bad))

# 2) tier sirasi
hr("2) agents/tier*.py sirasi")
nums = []
for f in glob.glob("agents/tier*.py"):
    m = re.match(r"tier(\d+)\.py$", os.path.basename(f))
    if m:
        nums.append(int(m.group(1)))
nums.sort()
out("  tier dosyalari: %s" % nums)
if nums and nums != list(range(1, max(nums) + 1)):
    problem("tier bosluk: %s" % [i for i in range(1, max(nums) + 1) if i not in nums])

# 3) ajan envanteri + cakisma
hr("3) AJAN ENVANTERI + ISIM CAKISMASI")
try:
    import darkwp as dw
except Exception as e:
    dw = None
    problem("darkwp import: %s" % e)

if dw is not None:
    cfg = {"target": "https://example.invalid", "threads": 1, "timeout": 5, "max_pages": 1,
           "depth": 0, "max_points": 1, "logpath": "audit_tmp.log", "max_requests": 10,
           "jitter": 0, "proxy": None, "oob": None, "webhook": None, "headers": {},
           "qtable": {}, "exclude": None, "epss": False, "max_seconds": 0}
    try:
        bus = dw.Bus(cfg)
        http = dw.Http(bus, 5)
        sup = dw.Supervisor(bus, http)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            dw.load_plugins(sup, bus)
        plug = [getattr(a, "name", "?") for a in sup.agents]
        out("  plugin ajan: %d" % len(plug))
        seen = {}
        for n in plug:
            seen[n] = seen.get(n, 0) + 1
        dups = sorted([n for n, c in seen.items() if c > 1])
        if dups:
            problem("plugin ajan adi cakismasi: %s" % dups)
        else:
            out("  plugin ad cakismasi: yok")
        src = open("darkwp.py", encoding="utf-8").read()
        m = re.search(r"all_agents=\[(.*?)\]", src, re.S)
        core = re.findall(r"([A-Za-z_]\w+)\(\)", m.group(1)) if m else []
        out("  cekirdek ajan (kaynak): %d" % len(core))
        inter = sorted(set(core) & set(plug))
        if inter:
            problem("cekirdek/plugin adi cakismasi: %s" % inter)
        out("  TOPLAM: %d" % (len(core) + len(plug)))
    except Exception as e:
        problem("plugin yukleme: %s" % e)

# 4) engines lint
hr("4) ENGINES lint")
try:
    import engines as eng
    for n, e in eng.list_engines():
        probs = eng.lint_engine(e)
        out("  %-9s %s" % (n, "OK" if not probs else "HATA " + "; ".join(probs)))
        if probs:
            problem("engine %s: %s" % (n, probs))
except Exception as e:
    problem("engines import: %s" % e)

# 5) kritik icerik
hr("5) KRITIK ICERIK KONTROLLERI")
src = open("darkwp.py", encoding="utf-8").read()
if 'bus.log(f" [!] --skip' in src:
    problem("darkwp.py: --skip uyarisi hala basiliyor (fix_wp4 yok)")
else:
    out("  darkwp.py: skip uyarisi susturulmus")
t30 = open("agents/tier30.py", encoding="utf-8").read() if os.path.exists("agents/tier30.py") else ""
if "_orig_log_error" not in t30:
    problem("tier30: closure fix (_orig_log_error) yok")
else:
    out("  tier30: closure fix tamam")
if "_install_log" not in t30:
    problem("tier30: _install_log yok")
t31 = open("agents/tier31.py", encoding="utf-8").read() if os.path.exists("agents/tier31.py") else ""
for need in ("AutoProxyPool", "AutoProxyAgent", "url=self.target"):
    if need not in t31:
        problem("tier31 eksik: %s" % need)
out("  tier31 kontrol edildi")
try:
    import proxy_auto as pa
    for fn in ("fetch_candidates", "validate", "check_one", "load_cache", "save"):
        if not hasattr(pa, fn):
            problem("proxy_auto eksik fonksiyon: %s" % fn)
    out("  proxy_auto fonksiyonlari tamam")
except Exception as e:
    problem("proxy_auto import: %s" % e)

# 6) smoke
hr("6) SMOKE TESTLER")
for args, expect in (([sys.executable, "darkwp.py", "--selftest"], "5/5"),
                     ([sys.executable, "-m", "pytest", "-q"], "passed")):
    try:
        r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=300)
        o = (r.stdout or "") + "\n" + (r.stderr or "")
        tail = [x for x in (r.stdout or "").strip().splitlines() if x.strip()][-1] if (r.stdout or "").strip() else ""
        out("  %s -> %s" % (" ".join(args[1:]), tail))
        if expect not in o:
            problem("beklenen '%s' yok: %s" % (expect, tail))
    except Exception as e:
        problem("calistirma: %s" % e)

hr("SONUC")
out("  toplam sorun: %d" % len(PROBLEMS))
for p in PROBLEMS:
    out("   - " + p)
try:
    open("AUDIT.md", "w", encoding="utf-8").write("\n".join(LINES) + "\n")
    out("\n  rapor: AUDIT.md")
except Exception:
    pass
sys.exit(1 if PROBLEMS else 0)
