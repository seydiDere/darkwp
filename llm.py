#!/usr/bin/env python3
# llm.py — Refuseless (OpenAI-uyumlu) istemci: DarkWP'nin AI beyni icin tek kapi
#   python llm.py models
#   python llm.py ping
#   python llm.py ask "merhaba"
import argparse, json, os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_URL = "https://api.refuseless.com/v1"
DEFAULT_MODEL = "deepseek-v4.1-flash-abliterated"
LAST_ERR = None


def _keyfile():
    out = {}
    for p in (os.path.expanduser("~/.darkwp_llm"), os.path.join(ROOT, ".darkwp_llm")):
        try:
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    for ln in f:
                        ln = ln.strip()
                        if not ln or ln.startswith("#") or "=" not in ln:
                            continue
                        k, _, v = ln.partition("=")
                        out[k.strip().lower()] = v.strip()
                break
        except Exception:
            pass
    return out


def cfg():
    f = _keyfile()
    url = (os.environ.get("DARKWP_LLM_URL") or os.environ.get("REFUSELESS_BASE_URL")
           or f.get("url") or f.get("base_url") or DEFAULT_URL)
    key = (os.environ.get("DARKWP_LLM_KEY") or os.environ.get("REFUSELESS_API_KEY")
           or f.get("key") or f.get("api_key") or "")
    model = os.environ.get("DARKWP_LLM_MODEL") or f.get("model") or DEFAULT_MODEL
    return url.rstrip("/"), key, model


def list_models(timeout=30):
    url, key, _ = cfg()
    if not key:
        return []
    try:
        import requests
        r = requests.get(url + "/models", headers={"Authorization": "Bearer " + key}, timeout=timeout)
        if r.status_code == 200:
            d = r.json()
            return [m.get("id") for m in d.get("data", []) if isinstance(m, dict)]
    except Exception:
        pass
    return []


def chat(messages, model=None, system=None, max_tokens=700, temperature=0.2,
         json_mode=False, timeout=90, reasoning=None):
    global LAST_ERR
    url, key, dmodel = cfg()
    if not key:
        return None
    msgs = []
    if system:
        msgs.append({"role": "system", "content": system})
    for m in messages:
        msgs.append(m)
    body = {"model": model or dmodel, "messages": msgs,
            "max_tokens": max_tokens, "temperature": temperature}
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    if reasoning:
        body["reasoning_effort"] = reasoning
    try:
        import requests
        hdr = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
        r = requests.post(url + "/chat/completions", headers=hdr, json=body, timeout=timeout)
        if r.status_code == 400 and "response_format" in body:
            body.pop("response_format", None)
            r = requests.post(url + "/chat/completions", headers=hdr, json=body, timeout=timeout)
        if r.status_code == 400 and "reasoning_effort" in body:
            body.pop("reasoning_effort", None)
            r = requests.post(url + "/chat/completions", headers=hdr, json=body, timeout=timeout)
        if r.status_code == 200:
            d = r.json()
            msg = d["choices"][0]["message"]
            c = msg.get("content") or ""
            if not c:
                c = msg.get("reasoning_content") or ""
            return c
        LAST_ERR = "HTTP %s: %s" % (r.status_code, (r.text or "")[:300])
        return None
    except Exception as e:
        LAST_ERR = str(e)[:300]
        return None


def main():
    ap = argparse.ArgumentParser(prog="llm.py")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("models")
    sub.add_parser("ping")
    p = sub.add_parser("ask")
    p.add_argument("text", nargs="+")
    a = ap.parse_args()
    url, key, model = cfg()
    if a.cmd == "models":
        print("url:", url, "| model:", model, "| key:", ("var (%s...)" % key[:7]) if key else "YOK")
        ms = list_models()
        for m in ms:
            print(" -", m)
        if not ms:
            print("[!] model listesi alinamadi (key/url kontrol et)")
    elif a.cmd == "ping":
        r = chat([{"role": "user", "content": "Sadece OK yaz."}], max_tokens=20, reasoning="off")
        print("ping:", (r or "HATA").strip()[:120])
        if not r:
            print("hata:", LAST_ERR)
    elif a.cmd == "ask":
        r = chat([{"role": "user", "content": " ".join(a.text)}], max_tokens=300)
        print(r or "HATA")
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
