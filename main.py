#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# main.py — DarkWP v21.0 (sekmeli, animasyonlu, canli ajan/progress arayuzu)
import os, sys, threading, argparse, json, glob, time
BASE = os.path.dirname(os.path.abspath(__file__))
try: os.chdir(BASE)
except Exception: pass
if BASE not in sys.path: sys.path.insert(0, BASE)

import darkwp as dw
try: dw.AUTOINSTALL = False
except Exception: pass

from kivy.app import App
from kivy.clock import Clock
from kivy.metrics import dp, sp
from kivy.core.window import Window
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.progressbar import ProgressBar
from kivy.uix.screenmanager import ScreenManager, Screen

Window.clearcolor = (0.06, 0.06, 0.08, 1)
def _share_text(text, subject="DarkWP"):
    try:
        from jnius import autoclass, cast
        PythonActivity = autoclass("org.kivy.android.PythonActivity")
        Intent = autoclass("android.content.Intent")
        String = autoclass("java.lang.String")
        activity = PythonActivity.mActivity
        intent = Intent()
        intent.setAction(Intent.ACTION_SEND)
        intent.putExtra(Intent.EXTRA_SUBJECT, String(subject))
        intent.putExtra(Intent.EXTRA_TEXT, String(str(text)[:12000]))
        intent.setType("text/plain")
        chooser = Intent.createChooser(intent, cast("java.lang.CharSequence", String("Paylas")))
        activity.startActivity(chooser)
        return True
    except Exception:
        return False


SETTINGS_FILE = os.path.join(BASE, "ui_settings.json")

LOGS = []
STATE = {
    "running": False, "done": False, "error": None, "summary": {},
    "phase": "", "pct_base": 0.0, "pct_span": 0.0,
    "agent": "", "agent_idx": 0, "agent_total": 0, "action": "",
    "start_ts": 0.0,
}
LAST_BUS = {}

def _clean(msg):
    s = str(msg)
    try: s = dw.ANSI.sub("", s)
    except Exception: pass
    try: s = dw.mask_secrets(s)
    except Exception: pass
    return s

# ---------- hooks ----------
try:
    _orig_log = dw.Bus.log
    def _hook_log(self, msg):
        try:
            LOGS.append(_clean(msg))
            if len(LOGS) > 4000: del LOGS[:1000]
        except Exception: pass
        try: _orig_log(self, msg)
        except Exception: pass
    dw.Bus.log = _hook_log
except Exception: pass

try:
    _orig_bus_init = dw.Bus.__init__
    def _hook_bus_init(self, cfg):
        _orig_bus_init(self, cfg); LAST_BUS["bus"] = self
    dw.Bus.__init__ = _hook_bus_init
except Exception: pass

try:
    _orig_report = dw.report
    def _hook_report(bus, db):
        LAST_BUS["bus"] = bus
        return _orig_report(bus, db)
    dw.report = _hook_report
except Exception: pass

try:
    _orig_sup_discover = dw.Supervisor.discover
    def _hook_sup_discover(self):
        try:
            STATE["phase"] = "discover"; STATE["pct_base"] = 0.0; STATE["pct_span"] = 35.0
            STATE["agent_total"] = len(self.agents); STATE["agent_idx"] = 0
            for ag in self.agents:
                if getattr(ag.discover, "_dw_wrap", False): continue
                _old = ag.discover
                def _mk(_old=_old, _ag=ag):
                    def _w(bus, http):
                        STATE["agent"] = _ag.name
                        STATE["agent_idx"] = STATE.get("agent_idx", 0) + 1
                        return _old(bus, http)
                    _w._dw_wrap = True
                    return _w
                try: ag.discover = _mk()
                except Exception: pass
        except Exception: pass
        return _orig_sup_discover(self)
    dw.Supervisor.discover = _hook_sup_discover
except Exception: pass

try:
    _orig_sup_exploit = dw.Supervisor.exploit_all
    def _hook_sup_exploit(self):
        try:
            STATE["phase"] = "exploit"; STATE["pct_base"] = 35.0; STATE["pct_span"] = 30.0
            STATE["agent_total"] = len(self.bus.candidates); STATE["agent_idx"] = 0
        except Exception: pass
        return _orig_sup_exploit(self)
    dw.Supervisor.exploit_all = _hook_sup_exploit
except Exception: pass

try:
    _orig_sup_follow = dw.Supervisor.followups
    def _hook_sup_follow(self):
        try:
            STATE["phase"] = "followup"; STATE["pct_base"] = 65.0; STATE["pct_span"] = 20.0
            STATE["agent_total"] = 0; STATE["agent_idx"] = 0
        except Exception: pass
        return _orig_sup_follow(self)
    dw.Supervisor.followups = _hook_sup_follow
except Exception: pass

try:
    _orig_sup_deep = dw.Supervisor.deep_escalation
    def _hook_sup_deep(self):
        try:
            STATE["phase"] = "deep"; STATE["pct_base"] = 85.0; STATE["pct_span"] = 10.0
        except Exception: pass
        return _orig_sup_deep(self)
    dw.Supervisor.deep_escalation = _hook_sup_deep
except Exception: pass

try:
    _orig_inject = dw.inject
    def _hook_inject(http, point, param, payload, allow_redirects=True):
        try:
            STATE["action"] = "Test: %s=%s @ %s" % (
                param, str(payload)[:24], str(point.get("url", ""))[:38])
        except Exception: pass
        return _orig_inject(http, point, param, payload, allow_redirects)
    dw.inject = _hook_inject
except Exception: pass


def load_settings():
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f: return json.load(f)
    except Exception: return {}

def save_settings(d):
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False, indent=2)
    except Exception: pass


def run_scan(cfg):
    try:
        a = argparse.Namespace(**cfg)
        oob = dw.OOB(None, False)
        db = dw.DB(os.path.join(BASE, "darkwp.sqlite3"))
        qt = dw.load_qtable(os.path.join(BASE, "darkwp_qtable.json"))
        newc = dw.do_scan(a, oob, db, cfg["url"], qt)
        try: dw.save_qtable(qt, os.path.join(BASE, "darkwp_qtable.json"))
        except Exception: pass
        try: oob.stop()
        except Exception: pass
        bus = LAST_BUS.get("bus")
        if bus:
            STATE["summary"] = {
                "count": len(bus.findings),
                "exploited": sum(1 for f in bus.findings if f.get("exploited")),
                "risk": min(100, sum(dw.SCORE.get(f.get("severity", ""), 0) for f in bus.findings)),
                "reqs": bus.req_count, "new": newc,
            }
        STATE["done"] = True; STATE["phase"] = "done"
    except Exception as e:
        STATE["error"] = str(e); STATE["phase"] = "error"
    finally:
        STATE["running"] = False


class Root(BoxLayout):
    def __init__(self, **kw):
        super().__init__(orientation="vertical", padding=dp(8), spacing=dp(4), **kw)
        self._tick = 0
        self._log_n = 0
        self._res_filled = False
        self._build_header()
        self._build_tabs()
        self.sm = ScreenManager()
        self.sm.add_widget(self._make_scan_screen())
        self.sm.add_widget(self._make_settings_screen())
        self.sm.add_widget(self._make_log_screen())
        self.sm.add_widget(self._make_result_screen())
        self.add_widget(self.sm)
        self.footer = Label(text="Hazir.", size_hint_y=None, height=dp(22), font_size=sp(12))
        self.add_widget(self.footer)
        self._load_settings()
        Clock.schedule_interval(self.refresh, 0.4)

    # ---------- üst ----------
    def _build_header(self):
        h = BoxLayout(size_hint_y=None, height=dp(34), spacing=dp(6))
        t = Label(text="DARKWP v21", font_size=sp(18), color=(0.2, 0.9, 0.95, 1), halign="left")
        h.add_widget(t)
        self.dot = Label(text="● Hazir", font_size=sp(12), color=(0.6, 0.65, 0.7, 1),
                         size_hint=(None, 1), width=dp(110), halign="right")
        h.add_widget(self.dot)
        self.add_widget(h)

    def _build_tabs(self):
        self.tabbar = BoxLayout(size_hint_y=None, height=dp(36), spacing=dp(4))
        self.tabs = {}
        for key, label in (("scan", "Tarama"), ("set", "Ayarlar"), ("log", "Log"), ("res", "Sonuc")):
            b = Button(text=label, font_size=sp(13))
            b.bind(on_release=lambda inst, k=key: self._tab(k))
            self.tabbar.add_widget(b)
            self.tabs[key] = b
        self.add_widget(self.tabbar)

    def _tab(self, key):
        try: self.sm.current = key
        except Exception: pass
        for k, b in self.tabs.items():
            b.background_color = (0.1, 0.5, 0.55, 1) if k == key else (0.3, 0.3, 0.35, 1)

    # ---------- Tarama ----------
    def _make_scan_screen(self):
        sc = Screen(name="scan")
        r = BoxLayout(orientation="vertical", padding=dp(8), spacing=dp(6))
        r.add_widget(Label(text="Hedef URL", size_hint_y=None, height=dp(18), font_size=sp(12)))
        self.url = TextInput(text="https://public-firing-range.appspot.com", multiline=False,
                             size_hint_y=None, height=dp(42), font_size=sp(15))
        r.add_widget(self.url)
        self.lbl_stage = Label(text="Hazir.", size_hint_y=None, height=dp(20), font_size=sp(13),
                               color=(0.7, 0.9, 0.9, 1))
        r.add_widget(self.lbl_stage)
        self.pbar = ProgressBar(max=100, value=0, size_hint_y=None, height=dp(14))
        r.add_widget(self.pbar)
        self.lbl_agent = Label(text="Ajan: -", size_hint_y=None, height=dp(18), font_size=sp(12))
        r.add_widget(self.lbl_agent)
        self.lbl_action = Label(text="Islem: -", size_hint_y=None, height=dp(18), font_size=sp(11),
                                color=(0.55, 0.75, 0.95, 1))
        r.add_widget(self.lbl_action)
        self.lbl_stats = Label(text="Istek 0/0  ·  Bulgu 0  ·  Sizma 0  ·  Sure 00:00",
                               size_hint_y=None, height=dp(18), font_size=sp(11))
        r.add_widget(self.lbl_stats)
        hb = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
        self.btn_start = Button(text="BASLAT", font_size=sp(16), background_color=(0.0, 0.6, 0.55, 1))
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = Button(text="DURDUR", font_size=sp(16), background_color=(0.6, 0.2, 0.2, 1))
        self.btn_stop.bind(on_release=self.on_stop)
        hb.add_widget(self.btn_start); hb.add_widget(self.btn_stop)
        r.add_widget(hb)
        self.lbl_hint = Label(text="Ayarlar sekmesinden threads/limit/proxy degistirebilirsin.",
                              size_hint_y=None, height=dp(18), font_size=sp(10),
                              color=(0.5, 0.55, 0.6, 1))
        r.add_widget(self.lbl_hint)
        sc.add_widget(r)
        return sc

    # ---------- Ayarlar ----------
    def _make_settings_screen(self):
        sc = Screen(name="set")
        r = BoxLayout(orientation="vertical", padding=dp(8), spacing=dp(6))
        g = GridLayout(cols=4, spacing=dp(4), size_hint_y=None)
        g.row_default_height = dp(34); g.row_force_default = True
        g.height = dp(6 * 34 + 5 * 4 + 4)
        def fld(lbl, val):
            g.add_widget(Label(text=lbl, font_size=sp(11)))
            ti = TextInput(text=str(val), multiline=False, font_size=sp(12))
            g.add_widget(ti); return ti
        self.threads = fld("Threads", 6); self.maxreq = fld("Max istek", 1500)
        self.maxsec = fld("Max saniye", 600); self.timeout = fld("Timeout", 15)
        self.depth = fld("depth", 1); self.maxpages = fld("max_pages", 12)
        self.maxpoints = fld("max_points", 20); self.skip = fld("Skip", "browser,tool")
        self.proxy = fld("Proxy", ""); self.goal = fld("Goal", "")
        self.minconf = fld("MinConf", ""); self.hideinfo = fld("HideInfo 0/1", 0)
        r.add_widget(g)
        self.btn_save = Button(text="AYARLARI KAYDET", size_hint_y=None, height=dp(40), font_size=sp(13))
        self.btn_save.bind(on_release=self.on_save_settings)
        r.add_widget(self.btn_save)
        sc.add_widget(r)
        return sc

    # ---------- Log ----------
    def _make_log_screen(self):
        sc = Screen(name="log")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        self.logbox = TextInput(text="", readonly=True, multiline=True, font_size=sp(11), size_hint=(1, 1))
        r.add_widget(self.logbox)
        hb = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(6))
        b1 = Button(text="Log Kaydet", font_size=sp(12)); b1.bind(on_release=self.on_export_log)
        b2 = Button(text="Temizle", font_size=sp(12)); b2.bind(on_release=self.on_clear_log)
        b3 = Button(text="Paylas", font_size=sp(12)); b3.bind(on_release=self.on_share_log)
        hb.add_widget(b1); hb.add_widget(b2); hb.add_widget(b3); r.add_widget(hb)
        sc.add_widget(r)
        return sc

    # ---------- Sonuç ----------
    def _make_result_screen(self):
        sc = Screen(name="res")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        self.res_sum = Label(text="Henuz tarama yok.", size_hint_y=None, height=dp(44), font_size=sp(12))
        r.add_widget(self.res_sum)
        self.res_box = TextInput(text="", readonly=True, multiline=True, font_size=sp(11), size_hint=(1, 1))
        r.add_widget(self.res_box)
        try:
            import wp_cards
            bw = Button(text="WP Health / PTT", size_hint_y=None, height=dp(38), font_size=sp(12))
            bw.bind(on_release=lambda *a: setattr(self.res_box, "text", wp_cards.cards_text()))
            r.add_widget(bw)
        except Exception:
            pass
        b = Button(text="Son Raporu Kaydet", size_hint_y=None, height=dp(38), font_size=sp(12))
        b.bind(on_release=self.on_show_report)
        r.add_widget(b)
        b2 = Button(text="Paylas", size_hint_y=None, height=dp(36), font_size=sp(12))
        b2.bind(on_release=self.on_share_result)
        r.add_widget(b2)
        sc.add_widget(r)
        return sc

    # ---------- ayarlar ----------
    def _load_settings(self):
        s = load_settings()
        if not s: return
        try:
            if s.get("url"): self.url.text = s["url"]
            for k, w in (("threads", self.threads), ("maxreq", self.maxreq), ("maxsec", self.maxsec),
                         ("timeout", self.timeout), ("depth", self.depth), ("maxpages", self.maxpages),
                         ("maxpoints", self.maxpoints), ("skip", self.skip), ("proxy", self.proxy),
                         ("goal", self.goal), ("minconf", self.minconf), ("hideinfo", self.hideinfo)):
                if k in s: w.text = str(s[k])
        except Exception: pass

    def _collect_settings(self):
        return {
            "url": self.url.text, "threads": self.threads.text, "maxreq": self.maxreq.text,
            "maxsec": self.maxsec.text, "timeout": self.timeout.text, "depth": self.depth.text,
            "maxpages": self.maxpages.text, "maxpoints": self.maxpoints.text, "skip": self.skip.text,
            "proxy": self.proxy.text, "goal": self.goal.text, "minconf": self.minconf.text,
            "hideinfo": self.hideinfo.text,
        }

    def on_save_settings(self, *a):
        save_settings(self._collect_settings())
        self.footer.text = "Ayarlar kaydedildi."

    # ---------- aksiyonlar ----------
    def on_start(self, *a):
        if STATE.get("running"): return
        url = (self.url.text or "").strip()
        if not url:
            self.footer.text = "URL bos!"; return
        save_settings(self._collect_settings())
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        STATE.update({"running": True, "done": False, "error": None, "summary": {},
                      "phase": "starting", "pct_base": 0.0, "pct_span": 0.0,
                      "agent": "", "agent_idx": 0, "agent_total": 0, "action": "",
                      "start_ts": time.time()})
        LOGS.clear(); self._log_n = 0; self._res_filled = False
        try: hide = str(self.hideinfo.text).strip() in ("1", "true", "evet", "yes")
        except Exception: hide = False
        mc = (self.minconf.text or "").strip().lower() or None
        gl = (self.goal.text or "").strip().lower() or None
        pl = (self.proxy.text or "").strip() or None
        cfg = {
            "url": url, "list": None, "header": None, "workers": 1,
            "threads": int(self.threads.text or 6), "timeout": int(self.timeout.text or 15),
            "max_pages": int(self.maxpages.text or 12), "depth": int(self.depth.text or 1),
            "max_points": int(self.maxpoints.text or 20),
            "max_requests": int(self.maxreq.text or 1500),
            "max_seconds": int(self.maxsec.text or 600),
            "jitter": 0, "proxy": None, "proxy_list": pl, "webhook": None, "exclude": None,
            "epss": False, "skip": (self.skip.text or "browser,tool"),
            "resume": False, "rediscover": False, "browser": False,
            "watch": 0, "autoinstall": False, "no_autoinstall": True,
            "goal": gl, "min_confidence": mc, "hide_info": hide,
        }
        self.footer.text = "Tarama basladi..."
        threading.Thread(target=run_scan, args=(cfg,), daemon=True).start()

    def on_stop(self, *a):
        try: dw.STOP_EVENT.set()
        except Exception: pass
        self.footer.text = "Durduruluyor..."

    def _export_dir(self):
        try:
            app = App.get_running_app()
            if app and getattr(app, "user_data_dir", None):
                d = app.user_data_dir; os.makedirs(d, exist_ok=True); return d
        except Exception: pass
        return BASE

    def on_export_log(self, *a):
        try:
            ts = time.strftime("%Y%m%d_%H%M%S")
            out = os.path.join(self._export_dir(), "dwp_log_%s.txt" % ts)
            with open(out, "w", encoding="utf-8") as f: f.write("\n".join(LOGS))
            self.footer.text = "Log: " + out
        except Exception as e:
            self.footer.text = "Log hata: " + str(e)[:80]

    def on_clear_log(self, *a):
        LOGS.clear(); self._log_n = 0; self.logbox.text = ""

    def on_show_report(self, *a):
        try:
            fs = sorted(glob.glob(os.path.join(BASE, "rapor_*")), key=os.path.getmtime)
            if not fs:
                self.footer.text = "Rapor yok"; return
            src = fs[-1]; out = os.path.join(self._export_dir(), os.path.basename(src))
            try:
                with open(src, "rb") as fi, open(out, "wb") as fo: fo.write(fi.read())
            except Exception:
                out = src
            self.footer.text = "Rapor: " + out
        except Exception as e:
            self.footer.text = "Rapor hata: " + str(e)[:80]

    # ---------- periyodik ----------
    def refresh(self, dt):
        self._tick += 1
        if len(LOGS) != self._log_n:
            self._log_n = len(LOGS)
            self.logbox.text = "\n".join(LOGS[-400:])

        bus = LAST_BUS.get("bus")
        running = STATE.get("running")
        if running:
            dots = "." * ((self._tick % 4) + 1)
            ph = (STATE.get("phase") or "tarama")
            base = float(STATE.get("pct_base", 0.0)); span = float(STATE.get("pct_span", 0.0))
            at = STATE.get("agent_total", 0); ai = STATE.get("agent_idx", 0)
            sub = (ai / at) if at else 0.0
            pct = 0.0
            if ph == "discover": pct = base + span * min(1.0, sub)
            elif ph == "exploit":
                try:
                    tot = len(bus.candidates) if bus else 0
                    pct = base + (span * min(1.0, (ai / tot))) if tot else base + span * 0.5
                except Exception: pct = base + span * 0.5
            elif ph in ("followup",): pct = base + span * 0.5
            elif ph in ("deep",): pct = base + span * 0.5
            else: pct = base
            try: self.pbar.value = max(0, min(100, pct))
            except Exception: pass
            self.lbl_stage.text = "Araniyor%s  —  %s (%d%%)" % (dots, ph.upper(), int(pct))
            self.lbl_agent.text = "Ajan: %s  (%d/%d)" % (STATE.get("agent") or "-", ai, at)
            self.lbl_action.text = "Islem: " + (STATE.get("action") or "-")
            req = 0; fnd = 0; exp = 0
            if bus:
                try:
                    req = bus.req_count
                    fnd = len(bus.findings)
                    exp = sum(1 for f in bus.findings if f.get("exploited"))
                except Exception: pass
            el = int(time.time() - STATE.get("start_ts", time.time()))
            mm, ss = divmod(el, 60)
            self.lbl_stats.text = "Istek %s  ·  Bulgu %d  ·  Sizma %d  ·  Sure %02d:%02d" % (req, fnd, exp, mm, ss)
            self.dot.text = "● Calisiyor"; self.dot.color = (0.3, 0.9, 0.4, 1)
            self.footer.text = "Tarama suruyor..."
        else:
            try: self.pbar.value = 100 if STATE.get("done") else self.pbar.value
            except Exception: pass
            if STATE.get("error"):
                self.lbl_stage.text = "HATA: " + str(STATE["error"])[:100]
                self.dot.text = "● Hata"; self.dot.color = (0.95, 0.35, 0.35, 1)
                self.footer.text = "Hata: " + str(STATE["error"])[:120]
            elif STATE.get("done"):
                self.lbl_stage.text = "Tamamlandi (%100)"
                self.dot.text = "● Bitti"; self.dot.color = (0.3, 0.9, 0.4, 1)
                s = STATE.get("summary") or {}
                txt = "Bulgu:%s Exploited:%s Risk:%s/100 Istek:%s" % (
                    s.get("count", 0), s.get("exploited", 0), s.get("risk", 0), s.get("reqs", 0))
                self.footer.text = txt
                self.lbl_stats.text = "Istek %s  ·  Bulgu %s  ·  Sizma %s" % (
                    s.get("reqs", 0), s.get("count", 0), s.get("exploited", 0))
                if not self._res_filled:
                    self._res_filled = True
                    self.res_sum.text = "Sonuc: " + txt
                    lines = []
                    if bus:
                        for f in bus.findings[:200]:
                            lines.append("[%s] %s | %s | %s" % (
                                f.get("severity"), f.get("name"), f.get("url"), f.get("agent") or ""))
                    self.res_box.text = "\n".join(lines) if lines else "Bulgu yok."
            else:
                self.dot.text = "● Hazir"; self.dot.color = (0.6, 0.65, 0.7, 1)
                self.lbl_stage.text = "Hazir."


    def on_share_log(self, *a):
        try:
            txt = "\n".join(LOGS[-200:])
            if _share_text(txt, "DarkWP Log"):
                self.footer.text = "Paylasim acildi (log)"
            else:
                out = os.path.join(self._export_dir(), "dwp_share_log.txt")
                with open(out, "w", encoding="utf-8") as f: f.write(txt)
                self.footer.text = "Paylas yok; dosya: " + out
        except Exception as e:
            self.footer.text = "Paylas hata: " + str(e)[:80]

    def on_share_result(self, *a):
        try:
            txt = (self.res_sum.text or "") + "\n\n" + (self.res_box.text or "")
            if _share_text(txt, "DarkWP Sonuc"):
                self.footer.text = "Paylasim acildi (sonuc)"
            else:
                out = os.path.join(self._export_dir(), "dwp_share_result.txt")
                with open(out, "w", encoding="utf-8") as f: f.write(txt)
                self.footer.text = "Paylas yok; dosya: " + out
        except Exception as e:
            self.footer.text = "Paylas hata: " + str(e)[:80]

class DarkWPApp(App):
    def build(self):
        self.title = "DarkWP v21"
        try:
            return Root()
        except Exception:
            import traceback
            return Label(text=traceback.format_exc(), font_size=sp(10),
                         text_size=(Window.width - 20, None))


if __name__ == "__main__":
    DarkWPApp().run()
