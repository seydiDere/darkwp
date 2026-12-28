# agents/tier24.py — WP eklenti surum -> bilinen zafiyet eslesmesi (olası CVE)
import sys, re
dw = sys.modules.get("darkwp") or sys.modules.get("__main__")
Agent = dw.Agent


def _vt(v):
    try:
        return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])
    except Exception:
        return (0,)


def _lt(a, b):
    va, vb = _vt(a), _vt(b)
    a = va + (0,) * (3 - len(va)); b = vb + (0,) * (3 - len(vb))
    return a < b


def _le(a, b):
    va, vb = _vt(a), _vt(b)
    a = va + (0,) * (3 - len(va)); b = vb + (0,) * (3 - len(vb))
    return a <= b


class WPPluginCVEAgent(Agent):
    name = "WPPluginCVEAgent"
    KNOWN = {
        "wp-file-manager": ("6.9", "CVE-2020-25213 (< 6.9) dosya yukleme -> RCE"),
        "contact-form-7": ("5.3.1", "Unrestricted file upload / eski CVE'ler"),
        "elementor": ("3.5.5", "Dosya yukleme / bilgi sizintisi"),
        "duplicator": ("1.3.26", "Backup/installer.php dosya ifsasi"),
        "updraftplus": ("1.16.9", "Yedek indirme / ifsa"),
        "woocommerce": ("3.5.0", "Eski WC REST / XSS zafiyetleri"),
        "revslider": ("4.6.0", "Slider Revolution dosya yukleme (CVE-2014-9734)"),
        "LayerSlider": ("6.0", "Eski LayerSlider SQLi/dosya"),
    }
    def followup(self, bus, http):
        if bus.data.get("_wpcve_done"): return
        bus.data["_wpcve_done"] = True
        wp = bus.data.get("wp") or {}
        plugins = wp.get("plugins") or {}
        for slug, ver in plugins.items():
            sm = str(slug).lower()
            # LayerSlider büyük harfli anahtar -> lowercase eslestir
            key = None
            for k in self.KNOWN:
                if k.lower() == sm:
                    key = k; break
            if not key: continue
            maxv, desc = self.KNOWN[key]
            if str(key).lower() == "wp-file-manager":
                _vuln = _lt(ver, maxv); _cmp = "<"
            else:
                _vuln = _le(ver, maxv); _cmp = "<="
            if _vuln:
                bus.add_finding("WP eklenti zafiyeti (olasi): %s %s" % (slug, ver),
                    "High", getattr(bus, "target", ""),
                    detail="%s %s | %s" % (_cmp, maxv, desc),
                    evidence="plugin=%s version=%s" % (slug, ver),
                    exploited=False, confidence="olası",
                    how="surum karsilastirma", category="WP-CVE",
                    verification=["version_match"])
