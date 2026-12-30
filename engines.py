#!/usr/bin/env python3
# engines.py — DarkWP Parity Pack 1: YAML scan engine (reNgine / Osmedeus esintili)
# Kullanim:
#   python engines.py list
#   python engines.py show fast
#   python engines.py lint
#   python engines.py dry fast -u https://hedef
#   python engines.py run fast -u https://hedef [--set threads=8] [--extra "--epss"]
import argparse, json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
ENG_DIR = os.path.join(ROOT, "engines")

INTENSITY = {
    "passive": {"threads": 3, "min_interval": 0.40, "max_pages": 12, "depth": 1,
                "max_points": 30, "max_requests": 300, "jitter": 0.30},
    "normal": {"threads": 6, "min_interval": 0.20, "max_pages": 30, "depth": 2,
               "max_points": 70, "max_requests": 1200, "jitter": 0.15},
    "aggressive": {"threads": 10, "min_interval": 0.05, "max_pages": 60, "depth": 3,
                   "max_points": 140, "max_requests": 3000, "jitter": 0.05},
}

DEFAULT_ENGINES = {
    "full": '''name: full
description: Tam kapsam - tum ajanlar (intensity normal)
intensity: normal
epss: true
''',
    "fast": '''name: fast
description: Hizli - recon + crawl + content + vuln (exploit yok, 120 sn)
intensity: normal
stages: [recon, crawl, content, vuln]
overrides:
  max_seconds: 120
  max_requests: 600
  skip: [racecondition, deserialization, smuggling, log4shell, browser, tool]
''',
    "passive": '''name: passive
description: Pasif - sadece recon + content, dusuk istek
intensity: passive
stages: [recon, content]
overrides:
  skip: [browser, tool]
''',
    "wp": '''name: wp
description: WordPress odakli - wp + vuln + exploit
intensity: normal
stages: [wp, vuln, exploit]
''',
    "api": '''name: api
description: API/GraphQL odakli - sadece API ajanlari
intensity: normal
only: [CrawlAgent, FlowAgent, JSAnalyzerAgent, JSEndpointAgent, OpenAPIAgent, ApiDeepAgent, MobileApiAgent, GraphQLAgent, MassAssignmentAgent, PrototypeAgent, JWTAgent, JWTDeepAgent, AuthBypassAgent, AuthBypassDeepAgent, AuthSessionAgent, NoSQLAgent, NoSQLDeepAgent, IDORAgent, MultiSessionIDORAgent, OAuthDeepAgent, ParamMinerAgent, ContentDiggerAgent, GFAgent, SensitiveDataAgent]
overrides:
  skip: [browser, tool]
''',
    "exploit": '''name: exploit
description: Dogrulama + somuru zincirleri (vuln + exploit)
intensity: normal
stages: [vuln, exploit]
overrides:
  skip: [browser, tool]
''',
    "wpcred": '''name: wpcred
description: WordPress kimlik odakli - wp tespit + wpscan kullanici + XML-RPC sifre + shell
intensity: passive
only: [ReconAgent, WPAgent, WPPluginAgent, ToolAgent, WPWeakCredAgent, WPShellAgent]
overrides:
  max_pages: 10
  depth: 1
  max_seconds: 900
  max_requests: 600
  skip: [browser]
''',
}

AGENTS = [
    "ReconAgent", "CrawlAgent", "BrowserCrawlerAgent", "FlowAgent", "JSAnalyzerAgent", "OpenAPIAgent",
    "ToolAgent", "SubdomainAgent", "TemplateAgent", "SQLiAgent", "CMdiAgent", "LFIAgent",
    "SSRFAgent", "RedirectAgent", "XSSAgent", "DOMXSSAgent", "StoredXSSAgent", "SSTIAgent",
    "XXEAgent", "NoSQLAgent", "IDORAgent", "JWTAgent", "AuthBypassAgent", "TakeoverAgent",
    "CRLFAgent", "CachePoisonAgent", "FileAgent", "WPAgent", "GraphQLAgent", "MassAssignmentAgent",
    "PrototypeAgent", "PlannerAgent", "AuthAgent", "FallbackAgent", "OOBFollowupAgent", "ChainAgent",
    "AuthSessionAgent", "JWTDeepAgent", "ParamMinerAgent", "ApiDeepAgent", "ContentDiggerAgent",
    "PlannerGraphAgent", "BasicAuthAgent", "BlindXSSAgent", "CSRFAgent", "DefaultPanelAgent",
    "DeserializationAgent", "ExternalToolsAgent", "FileUploadAgent", "RaceConditionAgent",
    "WPPluginAgent", "WPWeakCredAgent", "WPLfiAgent", "WPShellAgent", "XXEOOBAgent", "AuthBypassDeepAgent", "AuthDiffAgent", "HPPAgent",
    "Log4ShellAgent", "NoSQLDeepAgent", "OAuthDeepAgent", "SSRFDeepAgent", "SmugglingAgent",
    "XXEDeepAgent", "DNSBruteAgent", "SourceMapAgent", "WaybackAgent", "ValidatorAgent",
    "AuthCrawlAgent", "MultiSessionIDORAgent", "SQLiChainAgent", "AttackChainAgent", "AutonomyAgent",
    "AdaptivePlannerAgent", "WordPressAutopwnAgent", "SensitiveDataAgent", "WPDeepAutopwnAgent",
    "PostExploitAgent", "CoordinationAgent", "WPPluginBackdoorAgent", "LFIChainAgent",
    "SQLiOutfileAgent", "SSRFGopherAgent", "MySQLPivotAgent", "HashCrackAgent", "RedisDeepAgent",
    "ReactorAgent", "LearningAgent", "JSEndpointAgent", "MobileApiAgent", "NotifyAgent",
    "WPPluginCVEAgent", "DeepVerifyAgent", "KnowledgeGraphAgent", "SubdomainExtraAgent",
    "WPUpdateCheckAgent", "HttpRetryAgent",
    "PostureAgent", "HygieneAgent", "CloudBucketAgent", "GFAgent", "KEVAgent",
]

STAGES = {
    "recon": ["ReconAgent", "SubdomainAgent", "SubdomainExtraAgent", "DNSBruteAgent", "WaybackAgent",
              "SourceMapAgent", "TakeoverAgent", "PostureAgent", "JSAnalyzerAgent", "OpenAPIAgent",
              "JSEndpointAgent", "MobileApiAgent", "ApiDeepAgent", "FlowAgent", "BrowserCrawlerAgent",
              "ToolAgent"],
    "crawl": ["CrawlAgent", "AuthCrawlAgent", "FlowAgent", "JSAnalyzerAgent", "SourceMapAgent",
              "JSEndpointAgent", "ApiDeepAgent", "MobileApiAgent", "OpenAPIAgent", "BrowserCrawlerAgent"],
    "content": ["ContentDiggerAgent", "ParamMinerAgent", "GFAgent", "CloudBucketAgent",
                "HygieneAgent", "TemplateAgent", "ExternalToolsAgent"],
    "vuln": ["TemplateAgent", "SQLiAgent", "CMdiAgent", "LFIAgent", "SSRFAgent", "RedirectAgent",
             "XSSAgent", "DOMXSSAgent", "StoredXSSAgent", "SSTIAgent", "XXEAgent", "NoSQLAgent",
             "IDORAgent", "JWTAgent", "AuthBypassAgent", "CRLFAgent", "CachePoisonAgent", "FileAgent",
             "WPAgent", "GraphQLAgent", "MassAssignmentAgent", "PrototypeAgent", "BasicAuthAgent",
             "BlindXSSAgent", "CSRFAgent", "DefaultPanelAgent", "DeserializationAgent",
             "FileUploadAgent", "RaceConditionAgent", "WPPluginAgent", "XXEOOBAgent",
             "AuthBypassDeepAgent", "AuthDiffAgent", "HPPAgent", "Log4ShellAgent", "NoSQLDeepAgent",
             "OAuthDeepAgent", "SSRFDeepAgent", "SmugglingAgent", "XXEDeepAgent", "JWTDeepAgent",
             "AuthSessionAgent", "SensitiveDataAgent", "WPPluginCVEAgent", "WPUpdateCheckAgent",
             "MultiSessionIDORAgent", "KEVAgent"],
    "exploit": ["SQLiChainAgent", "LFIChainAgent", "SQLiOutfileAgent", "SSRFGopherAgent",
                "MySQLPivotAgent", "HashCrackAgent", "RedisDeepAgent", "WordPressAutopwnAgent",
                "WPDeepAutopwnAgent", "WPPluginBackdoorAgent", "PostExploitAgent", "ChainAgent",
                "AttackChainAgent", "OOBFollowupAgent", "ReactorAgent"],
    "wp": ["WPAgent", "WPPluginAgent", "WPPluginCVEAgent", "WPUpdateCheckAgent",
           "WordPressAutopwnAgent", "WPDeepAutopwnAgent", "WPPluginBackdoorAgent"],
}

ALWAYS = ["PlannerAgent", "PlannerGraphAgent", "AdaptivePlannerAgent", "FallbackAgent", "AuthAgent",
          "ValidatorAgent", "DeepVerifyAgent", "AutonomyAgent", "CoordinationAgent", "LearningAgent",
          "KnowledgeGraphAgent", "HttpRetryAgent", "NotifyAgent"]

ALLOWED_KEYS = set([
    "name", "description", "intensity", "stages", "only", "overrides", "skip",
    "threads", "timeout", "max_pages", "depth", "max_points", "max_requests", "jitter",
    "min_interval", "max_seconds", "goal", "profile", "min_confidence", "oob", "webhook",
    "exclude", "proxy", "proxy_list", "watch", "epss", "tor", "proxy_auto", "stop_on_goal", "hide_info",
    "resume", "rediscover", "browser", "autoinstall",
])
OVERRIDE_KEYS = ALLOWED_KEYS - set(["name", "description", "intensity", "stages", "only", "overrides"])


def _ensure_defaults():
    try:
        if not os.path.isdir(ENG_DIR):
            os.makedirs(ENG_DIR, exist_ok=True)
        for n, txt in DEFAULT_ENGINES.items():
            p = os.path.join(ENG_DIR, n + ".yaml")
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(txt)
    except Exception:
        pass


def _strip_comment(line):
    out = []
    q = None
    for ch in line:
        if q:
            out.append(ch)
            if ch == q:
                q = None
        else:
            if ch in ('"', "'"):
                q = ch
                out.append(ch)
            elif ch == "#":
                break
            else:
                out.append(ch)
    return "".join(out).rstrip()


def _split_inline(s):
    out, cur, q = [], [], None
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in ('"', "'"):
            q = ch
            cur.append(ch)
        elif ch == ",":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def _scalar(v):
    v = (v or "").strip()
    if v == "":
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", "none"):
        return None
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in _split_inline(v[1:-1])]
    if re.match(r"^-?\d+$", v):
        return int(v)
    if re.match(r"^-?\d+\.\d+$", v):
        return float(v)
    return v


def _lines(text):
    out = []
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        out.append((indent, line.strip()))
    return out


def _parse(lines, idx, indent):
    if idx >= len(lines):
        return None, idx
    if lines[idx][1].startswith("- "):
        return _parse_list(lines, idx, indent)
    return _parse_map(lines, idx, indent)


def _parse_list(lines, idx, indent):
    out = []
    while idx < len(lines):
        ind, txt = lines[idx]
        if ind != indent or not txt.startswith("- "):
            break
        val = txt[2:].strip()
        idx += 1
        if val == "":
            if idx < len(lines) and lines[idx][0] > indent:
                v, idx = _parse(lines, idx, lines[idx][0])
                out.append(v)
            else:
                out.append(None)
        elif ":" in val and not val.startswith("[") and not val.startswith('"') and not val.startswith("'"):
            k, _, r = val.partition(":")
            d = {}
            d[k.strip()] = _scalar(r) if r.strip() else None
            if idx < len(lines) and lines[idx][0] > indent:
                sub, idx = _parse(lines, idx, lines[idx][0])
                if isinstance(sub, dict):
                    d.update(sub)
            out.append(d)
        else:
            out.append(_scalar(val))
    return out, idx


def _parse_map(lines, idx, indent):
    out = {}
    while idx < len(lines):
        ind, txt = lines[idx]
        if ind < indent:
            break
        if ind > indent:
            idx += 1
            continue
        if txt.startswith("- "):
            break
        k, sep, r = txt.partition(":")
        if not sep:
            idx += 1
            continue
        k = k.strip()
        r = r.strip()
        idx += 1
        if r == "":
            if idx < len(lines) and lines[idx][0] > indent:
                v, idx = _parse(lines, idx, lines[idx][0])
                out[k] = v
            else:
                out[k] = None
        else:
            out[k] = _scalar(r)
    return out, idx


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    lines = _lines(text)
    if not lines:
        return {}
    v, _ = _parse(lines, 0, lines[0][0])
    return v if isinstance(v, dict) else {}


def load_engine(name):
    n = name[:-5] if name.endswith(".yaml") else (name[:-4] if name.endswith(".yml") else name)
    p = os.path.join(ENG_DIR, n + ".yaml")
    if not os.path.exists(p):
        p2 = os.path.join(ENG_DIR, n + ".yml")
        if os.path.exists(p2):
            p = p2
        else:
            return None, None
    return n, load_yaml(p)


def list_engines():
    out = []
    if not os.path.isdir(ENG_DIR):
        return out
    for fn in sorted(os.listdir(ENG_DIR)):
        if fn.endswith(".yaml") or fn.endswith(".yml"):
            n, e = load_engine(fn)
            out.append((n, e or {}))
    return out


def lint_engine(e):
    probs = []
    if not isinstance(e, dict) or not e:
        return ["bos veya gecersiz YAML"]
    inten = str(e.get("intensity") or "normal").lower()
    if inten not in INTENSITY:
        probs.append("bilinmeyen intensity: %s" % inten)
    for s in (e.get("stages") or []):
        if str(s).lower() not in STAGES:
            probs.append("bilinmeyen stage: %s" % s)
    for n in (e.get("only") or []):
        if str(n) not in AGENTS:
            probs.append("bilinmeyen ajan (only): %s" % n)
    for k in e:
        if k not in ALLOWED_KEYS:
            probs.append("bilinmeyen anahtar: %s" % k)
    ov = e.get("overrides") or {}
    if isinstance(ov, dict):
        for k in ov:
            if k not in OVERRIDE_KEYS:
                probs.append("bilinmeyen override anahtari: %s" % k)
    elif ov:
        probs.append("overrides bir map olmali")
    return probs


def _skip_for(eng, cfg):
    keep = None
    only = eng.get("only")
    stages = eng.get("stages")
    if isinstance(only, list) and only:
        keep = set(str(x) for x in only)
    elif isinstance(stages, list) and stages:
        keep = set()
        for s in stages:
            keep |= set(STAGES.get(str(s).lower(), []))
    if keep is not None:
        keep |= set(ALWAYS)
    toks = []
    if keep is not None:
        for n in AGENTS:
            if n in keep:
                continue
            t = n.lower()
            if any(t in k.lower() for k in keep):
                continue
            toks.append(t)
    extra = []
    for src in (eng.get("skip"), cfg.get("skip")):
        if isinstance(src, str):
            extra += [x.strip().lower() for x in src.split(",") if x.strip()]
        elif isinstance(src, list):
            extra += [str(x).strip().lower() for x in src if str(x).strip()]
    for t in extra:
        if t not in toks:
            toks.append(t)
    return toks


def build_args(eng, target=None, listfile=None, sets=None, extra=None):
    cfg = {}
    inten = str(eng.get("intensity") or "normal").lower()
    cfg.update(INTENSITY.get(inten, INTENSITY["normal"]))
    for k, v in eng.items():
        if k in ("name", "description", "intensity", "stages", "only", "overrides", "skip"):
            continue
        cfg[k] = v
    ov = eng.get("overrides")
    if isinstance(ov, dict):
        for k, v in ov.items():
            cfg[k] = v
    if sets:
        for k, v in sets.items():
            cfg[k] = v
    args = []
    if target:
        args += ["-u", target]
    if listfile:
        args += ["-l", listfile]

    def add(flag, key, cast=None):
        v = cfg.get(key)
        if v is None or v == "":
            return
        try:
            args.extend([flag, str(cast(v) if cast else v)])
        except Exception:
            pass

    add("--threads", "threads", int)
    add("--timeout", "timeout", int)
    add("--max-pages", "max_pages", int)
    add("--depth", "depth", int)
    add("--max-points", "max_points", int)
    add("--max-requests", "max_requests", int)
    add("--jitter", "jitter", float)
    add("--min-interval", "min_interval", float)
    add("--max-seconds", "max_seconds", int)
    add("--goal", "goal")
    add("--profile", "profile")
    add("--min-confidence", "min_confidence")
    add("--oob", "oob")
    add("--webhook", "webhook")
    add("--exclude", "exclude")
    add("--proxy", "proxy")
    add("--proxy-list", "proxy_list")
    add("--watch", "watch", int)
    for key, flag in (("epss", "--epss"), ("tor", "--tor"), ("stop_on_goal", "--stop-on-goal"),
                      ("hide_info", "--hide-info"), ("resume", "--resume"),
                      ("rediscover", "--rediscover"), ("browser", "--browser"),
                      ("autoinstall", "--autoinstall")):
        if cfg.get(key) is True:
            args.append(flag)
    sk = _skip_for(eng, cfg)
    if sk:
        args += ["--skip", ",".join(sk)]
    if extra:
        args += [str(x) for x in extra]
    return args


def main():
    _ensure_defaults()
    ap = argparse.ArgumentParser(prog="engines.py")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("list")
    p = sub.add_parser("show")
    p.add_argument("engine")
    sub.add_parser("lint")
    for c in ("dry", "run"):
        p = sub.add_parser(c)
        p.add_argument("engine")
        p.add_argument("-u", "--target", default=None)
        p.add_argument("-l", "--list", dest="listfile", default=None)
        p.add_argument("--set", action="append", default=[])
        p.add_argument("--extra", default=None)
    a = ap.parse_args()
    if a.cmd == "list":
        for n, e in list_engines():
            print("%-9s %s | intensity=%s stages=%s" % (
                n, e.get("description", ""), e.get("intensity", "normal"),
                e.get("stages") or e.get("only") or "all"))
        return 0
    if a.cmd == "show":
        n, e = load_engine(a.engine)
        if not e:
            print("[!] engine yok:", a.engine)
            return 1
        print(json.dumps(e, indent=2, ensure_ascii=False))
        return 0
    if a.cmd == "lint":
        bad = 0
        for n, e in list_engines():
            probs = lint_engine(e)
            print(("OK   " if not probs else "HATA ") + n)
            for x in probs:
                print("   -", x)
            bad += len(probs)
        return 1 if bad else 0
    n, e = load_engine(a.engine)
    if not e:
        print("[!] engine yok:", a.engine)
        return 1
    sets = {}
    for kv in a.set:
        if "=" in kv:
            k, _, v = kv.partition("=")
            sets[k.strip()] = _scalar(v)
    args = build_args(e, target=a.target, listfile=a.listfile, sets=sets,
                      extra=(a.extra.split() if a.extra else None))
    try:
        if sets.get("proxy_auto") or e.get("proxy_auto"):
            os.environ["DARKWP_AUTO_PROXY"] = "1"
    except Exception:
        pass
    cmd = [sys.executable, os.path.join(ROOT, "darkwp.py")] + args
    if a.cmd == "dry":
        print(" ".join(cmd))
        return 0
    return subprocess.call(cmd, cwd=ROOT)


if __name__ == "__main__":
    sys.exit(main())
