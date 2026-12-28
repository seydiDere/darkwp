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

for f in ("darkwp.py","agents/tier1.py","agents/tier2.py"):
    shutil.copy(f, f + ".bak")

# ================= darkwp.py =================
s = rd("darkwp.py")

# N-4 docstring v10.1 -> v20.0
c = s.count("darkwp v10.1"); s = s.replace("darkwp v10.1", "darkwp v20.0")
rep(c > 0, f"N-4 docstring v10.1->v20.0 ({c})")

# N-1 TakeoverAgent: 'Subdomain Takeover' sonrası return True -> return bool(sign)
def _n1(block):
    i = block.find("Subdomain Takeover")
    if i < 0: return block, 0
    tail = block[i:]
    m = re.search(r'\breturn True\b', tail)
    if not m: return block, 0
    return block[:i] + tail[:m.start()] + "return bool(sign)" + tail[m.end():], 1
s, n = scope_apply(s, "TakeoverAgent", _n1)
rep(n > 0, "N-1 TakeoverAgent return bool(sign)")

# N-2 stopping() ekle
def mk_stop(hdr):
    def f(block):
        pat = re.compile(r'([ \t]*)(' + hdr + r')[ \t]*\n([ \t]*)')
        def repl(m):
            return m.group(1)+m.group(2)+"\n"+m.group(3)+"if bus.stopping(): break\n"+m.group(3)
        return pat.subn(repl, block)
    return f
for cls, hdr in [("XXEAgent", r'for url in list\(eps\)\[:6\]:'),
                 ("DOMXSSAgent", r'for point in bus\.points\[:6\]:'),
                 ("StoredXSSAgent", r'for p in posts:')]:
    s, n = scope_apply(s, cls, mk_stop(hdr))
    rep(n > 0, f"N-2 {cls} bus.stopping()")

# N-3 CrawlAgent.test STOP_EVENT
def _n3(block):
    pat = re.compile(r'(def test\(p\):\n)([ \t]*)')
    return pat.subn(lambda m: m.group(1)+m.group(2)+"if STOP_EVENT.is_set(): return None\n"+m.group(2), block, count=1)
s, n = scope_apply(s, "CrawlAgent", _n3)
rep(n > 0, "N-3 CrawlAgent.test STOP_EVENT")

wr("darkwp.py", s)

# ================= tier1.py =================
t1 = rd("agents/tier1.py")

# K-4 ParamMiner: query kaybını _qmap ile düzelt
def _k4(block):
    tot = 0
    block, c0 = re.subn(r"([ \t]*)eps\s*=\s*\[\]", r"\1eps = []\n\1_qmap = {}", block, count=1); tot += c0
    pat = re.compile(r'([ \t]*)e = l\.split\("\?"\)\[0\]\n\1if e not in eps: eps\.append\(e\)')
    def repl(m):
        i = m.group(1)
        return (i+'b, _, q = l.partition("?")\n'
                + i+'if b not in eps:\n'
                + i+'    eps.append(b); _qmap[b] = q')
    block, c1 = pat.subn(repl, block); tot += c1
    block, c2 = re.subn(r'urlparse\(ep\)\.query', '_qmap.get(ep, "")', block); tot += c2
    return block, tot
t1, n = scope_apply(t1, "ParamMinerAgent", _k4)
rep(n > 0, "K-4 ParamMiner query korunuyor (_qmap)")

# K-5 JWTDeepAgent: sec bulununca erken return True, sonda return False
def _k5jwt(block):
    tot = 0
    i = block.find("JWT zayif secret")
    if i >= 0:
        cp = block.rfind("bus.add_finding", 0, i)
        p = block.find("(", cp); depth = 0; j = p
        while j < len(block):
            c = block[j]
            if c == "(": depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0: break
            j += 1
        nl = block.find("\n", j)
        if nl == -1: nl = len(block)
        ls = block.rfind("\n", 0, cp) + 1
        indent = re.match(r"[ \t]*", block[ls:]).group(0)
        nxt = block[nl+1:].lstrip("\n \t")
        if not nxt.startswith("return True"):
            block = block[:nl] + "\n" + indent + "return True" + block[nl:]
            tot += 1
    ms = list(re.finditer(r'\breturn True\b', block))
    if ms:
        last = ms[-1]
        block = block[:last.start()] + "return False" + block[last.end():]
        tot += 1
    return block, tot
t1, n = scope_apply(t1, "JWTDeepAgent", _k5jwt)
rep(n > 0, "K-5 JWTDeepAgent return düzeltmesi")

wr("agents/tier1.py", t1)

# ================= tier2.py =================
t2 = rd("agents/tier2.py")

# K-5 DeserializationAgent return True -> return False
def _k5des(block):
    m = re.search(r'\breturn True\b', block)
    if not m: return block, 0
    return block[:m.start()] + "return False" + block[m.end():], 1
t2, n = scope_apply(t2, "DeserializationAgent", _k5des)
rep(n > 0, "K-5 DeserializationAgent return False")

# I-14 OAuthRedirectAgent'ı kaldır (tier3.OAuthDeepAgent zaten kapsıyor)
m = re.search(r'^class OAuthRedirectAgent\b', t2, re.M)
if m:
    start = m.start()
    m2 = re.search(r'\n(?=[^\s])', t2[m.end():])
    end = m.end() + m2.start() if m2 else len(t2)
    t2 = t2[:start] + t2[end:]
    rep(True, "I-14 OAuthRedirectAgent kaldırıldı")
else:
    rep(False, "I-14 OAuthRedirectAgent (bulunamadı)")

wr("agents/tier2.py", t2)

# ================= derleme =================
print("\n--- py_compile ---")
okall = True
for f in ("darkwp.py","webapp.py","agents/tier1.py","agents/tier2.py","agents/tier3.py"):
    try:
        py_compile.compile(f, doraise=True); print("OK  ", f)
    except Exception as e:
        okall = False; print("FAIL", f, "->", e)
print("\nALL COMPILE OK" if okall else "\nDERLEME HATASI VAR")
