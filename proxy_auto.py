#!/usr/bin/env python3
# proxy_auto.py — DarkWP: coklu kaynaktan calisan proxy bul + dogrula + cache
#   python proxy_auto.py fetch     -> aday topla, dogrula, proxies_auto.{json,txt} yaz
#   python proxy_auto.py check     -> cache'tekileri tekrar dogrula
#   python proxy_auto.py list      -> en hizli 20 proxy
import argparse, json, os, re, sys, time, warnings
warnings.filterwarnings("ignore")
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(ROOT, "proxies_auto.json")
TXT = os.path.join(ROOT, "proxies_auto.txt")

SOURCES = [
    ("iplocate",   "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt"),
    ("thespeedx",  "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("monosans",   "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("proxifly",   "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("vakhov",     "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt"),
    ("proxyscrape","https://api.proxyscrape.com/v4/free-proxy-list/get?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all&skip=0&limit=300"),
    ("geonode",    "https://proxylist.geonode.com/api/proxy-list?limit=200&page=1&sort_by=lastChecked&sort_type=desc"),
]

RX = re.compile(r"(?:(https?|socks5h?|socks4)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")
CHECK_URL = "http://api.ipify.org/"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"


def _get(url, timeout=25):
    try:
        import requests
        r = requests.get(url, timeout=timeout, headers={"User-Agent": UA})
        if r.status_code == 200:
            return r.text or ""
    except Exception:
        pass
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "ignore")
    except Exception:
        return ""


def parse_proxies(text):
    out = []
    if not text:
        return out
    if text.lstrip().startswith("{"):
        try:
            d = json.loads(text)
            for x in (d.get("data") or []):
                if not isinstance(x, dict):
                    continue
                ip, port = x.get("ip"), x.get("port")
                if not ip or not port:
                    continue
                prot = [str(p).lower() for p in (x.get("protocols") or [])]
                if prot and not any(p in ("http", "https") for p in prot):
                    continue
                out.append("%s:%s" % (ip, port))
            return out
        except Exception:
            pass
    for m in RX.finditer(text):
        scheme = m.group(1)
        if scheme and scheme.lower().startswith("socks"):
            continue
        ip, port = m.group(2), int(m.group(3))
        o1 = int(ip.split(".")[0])
        if o1 in (0, 10, 127) or port < 1 or port > 65535:
            continue
        out.append("%s:%d" % (ip, port))
    return out


def fetch_candidates(limit_per=400, verbose=True):
    seen, out = set(), []
    for name, url in SOURCES:
        t0 = time.time()
        txt = _get(url)
        ps = parse_proxies(txt)[:limit_per]
        n = 0
        for p in ps:
            if p not in seen:
                seen.add(p)
                out.append(p)
                n += 1
        if verbose:
            print("  [%-10s] %4d satir | +%d yeni | %.1fs" % (name, len(ps), n, time.time() - t0))
    return out


def check_one(p, timeout=5, url=None):
    try:
        import requests
        px = "http://" + p
        t0 = time.time()
        r = requests.get(url or CHECK_URL, proxies={"http": px, "https": px}, timeout=timeout,
                         headers={"User-Agent": UA}, verify=False)
        ms = int((time.time() - t0) * 1000)
        if r.status_code < 400:
            return {"p": p, "ms": ms}
    except Exception:
        return None
    return None


def validate(cands, workers=40, timeout=5, max_check=300, verbose=True, url=None):
    cands = list(dict.fromkeys(cands))[:max_check]
    good = []
    if not cands:
        return good
    if verbose:
        print("  dogrulanacak: %d (workers=%d, timeout=%ds)" % (len(cands), workers, timeout))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(check_one, p, timeout, url) for p in cands]
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception:
                r = None
            if r:
                good.append(r)
    good.sort(key=lambda x: x["ms"])
    if verbose:
        print("  calisan: %d / %d" % (len(good), len(cands)))
    return good


def save(good):
    data = {"ts": time.time(), "proxies": good}
    try:
        tmp = CACHE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, CACHE)
        with open(TXT, "w", encoding="utf-8") as f:
            for g in good:
                f.write(g["p"] + "\n")
        try:
            os.chmod(CACHE, 0o600)
            os.chmod(TXT, 0o600)
        except Exception:
            pass
    except Exception as e:
        print("  [!] cache yazilamadi:", e)


def load_cache(max_age=3600):
    try:
        with open(CACHE, encoding="utf-8") as f:
            d = json.load(f)
        if time.time() - float(d.get("ts", 0)) <= max_age:
            return d.get("proxies") or []
    except Exception:
        pass
    return []


def main():
    ap = argparse.ArgumentParser(prog="proxy_auto.py")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("fetch")
    p.add_argument("--workers", type=int, default=40)
    p.add_argument("--timeout", type=int, default=5)
    p.add_argument("--max-check", type=int, default=300)
    p.add_argument("--limit-per", type=int, default=400)
    p.add_argument("--url", default=None, help="dogrulama URL (hedef)")
    sub.add_parser("check")
    sub.add_parser("list")
    a = ap.parse_args()
    if a.cmd == "list":
        good = load_cache(10 ** 9)
        for g in good[:20]:
            print("%-22s %5dms" % (g["p"], g.get("ms", 0)))
        print("toplam:", len(good))
        return 0
    if a.cmd == "check":
        good = load_cache(10 ** 9)
        if not good:
            print("[!] cache bos, once: python proxy_auto.py fetch")
            return 1
        cands = [g["p"] for g in good]
        t0 = time.time()
        ok = validate(cands, workers=40, timeout=4, max_check=len(cands))
        save(ok)
        print("yenilenen: %d/%d (%.1fs)" % (len(ok), len(cands), time.time() - t0))
        return 0
    t0 = time.time()
    print("[1/2] kaynaklardan aday toplaniyor...")
    cands = fetch_candidates(limit_per=getattr(a, "limit_per", 400))
    print("toplam aday:", len(cands))
    print("[2/2] dogrulama...")
    good = validate(cands, workers=getattr(a, "workers", 40), timeout=getattr(a, "timeout", 4),
                    max_check=getattr(a, "max_check", 300), url=getattr(a, "url", None))
    save(good)
    print("BITTI: %d calisan proxy -> %s (%.1fs)" % (len(good), TXT, time.time() - t0))
    for g in good[:10]:
        print("   %-22s %5dms" % (g["p"], g["ms"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
