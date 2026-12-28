# agents/tier28.py — Http retry adapter (urllib3 Retry) + OWASP verified alanlari
import sys
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _mk_retry():
    from urllib3.util.retry import Retry
    kw = dict(total=3, backoff_factor=0.5,
              status_forcelist=[500, 502, 503, 504],
              respect_retry_after_header=True, raise_on_status=False)
    variants = (
        dict(allowed_methods=["GET", "HEAD", "OPTIONS"], backoff_jitter=0.5),
        dict(allowed_methods=["GET", "HEAD", "OPTIONS"]),
        dict(method_whitelist=["GET", "HEAD", "OPTIONS"]),
        {},
    )
    for extra in variants:
        try:
            return Retry(**kw, **extra)
        except TypeError:
            continue
    return Retry(total=3, backoff_factor=0.5)


def _install():
    if getattr(dw.Http, "_dwp_retry_patched", False):
        return
    try:
        from requests.adapters import HTTPAdapter
        _orig = dw.Http._sess

        def _sess(self):
            s = _orig(self)
            try:
                if not getattr(s, "_dwp_retry", False):
                    ad = HTTPAdapter(max_retries=_mk_retry())
                    s.mount("http://", ad)
                    s.mount("https://", ad)
                    s._dwp_retry = True
            except Exception:
                pass
            return s

        dw.Http._sess = _sess
        dw.Http._dwp_retry_patched = True
    except Exception:
        pass


_install()


class HttpRetryAgent(Agent):
    name = "HttpRetryAgent"
