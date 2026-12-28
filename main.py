#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# main.py — DarkWP v21.0 (sade Kivy UI + ayar persist + canli sayac + log/rapor export)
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

Window.clearcolor = (0.06, 0.06, 0.08, 1)
SETTINGS_FILE = os.path.join(BASE, "ui_settings.json")

LOGS = []
STATE = {"running": False, "done": False, "error": None, "summary": {}}
LAST_BUS = {}

def _clean(msg):
    s = str(msg)
    try: s = dw.ANSI.sub("", s)
    except Exception: pass
    try: s = dw.mask_secrets(s)
    except Exception: pass
    return s

# --- hooks ---
try:
    _orig_log = dw.Bus.log
    def _hook_log(self, msg):
        try:
            LOGS.append(_clean(msg))
            if len(LOGS) > 3000: del LOGS[:1000]
        except Exception: pass
        try: _orig_log(self, msg)
        except Exception: pass
    dw.Bus.log = _hook_log
except Exception: pass

try:
    _orig_bus_init = dw.Bus.__init__
    def _hook_bus_init(self, cfg):
        _orig_bus_init(self, cfg)
        LAST_BUS["bus"] = self
    dw.Bus.__init__ = _hook_bus_init
except Exception: pass

try:
    _orig_report = dw.report
    def _hook_report(bus, db):
        LAST_BUS["bus"] = bus
        return _orig_report(bus, db)
    dw.report = _hook_report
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
        STATE["done"] = True
    except Exception as e:
        STATE["error"] = str(e)
    finally:
        STATE["running"] = False


class Root(BoxLayout):
    def __init__(self, **kw):
        super().__init__(orientation="vertical", padding=dp(10), spacing=dp(6), **kw)

        self.add_widget(Label(text="Hedef URL", size_hint_y=None, height=dp(20), font_size=sp(13)))
        self.url = TextInput(text="https://public-firing-range.appspot.com", multiline=False,
                             size_hint_y=None, height=dp(44), font_size=sp(15))
        self.add_widget(self.url)

        g = GridLayout(cols=4, spacing=dp(4), size_hint_y=None)
        g.row_default_height = dp(36); g.row_force_default = True
        g.height = dp(4 * 36 + 3 * 4 + 4)
        def fld(lbl, val):
            g.add_widget(Label(text=lbl, font_size=sp(12)))
            ti = TextInput(text=str(val), multiline=False, font_size=sp(13))
            g.add_widget(ti); return ti
        self.threads = fld("Threads", 6); self.maxreq = fld("Max istek", 1500)
        self.maxsec = fld("Max saniye", 600); self.timeout = fld("Timeout", 15)
        self.depth = fld("depth", 1); self.maxpages = fld("max_pages", 12)
        self.maxpoints = fld("max_points", 20); self.skip = fld("Skip", "browser,tool")
        self.add_widget(g)

        self.add_widget(Label(text="Proxy (virgulle: http://ip:port,...)", size_hint_y=None, height=dp(18), font_size=sp(11)))
        self.proxy = TextInput(text="", multiline=False, size_hint_y=None, height=dp(38), font_size=sp(12))
        self.add_widget(self.proxy)

        hb = BoxLayout(size_hint_y=None, height=dp(46), spacing=dp(8))
        self.btn_start = Button(text="Taramayi Baslat", font_size=sp(15), background_color=(0.0, 0.6, 0.55, 1))
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = Button(text="Durdur", font_size=sp(15), background_color=(0.55, 0.20, 0.20, 1))
        self.btn_stop.bind(on_release=self.on_stop)
        hb.add_widget(self.btn_start); hb.add_widget(self.btn_stop); self.add_widget(hb)

        hb2 = BoxLayout(size_hint_y=None, height=dp(36), spacing=dp(8))
        self.btn_log = Button(text="Log Kaydet", font_size=sp(12))
        self.btn_log.bind(on_release=self.on_export_log)
        self.btn_rep = Button(text="Son Rapor", font_size=sp(12))
        self.btn_rep.bind(on_release=self.on_show_report)
        hb2.add_widget(self.btn_log); hb2.add_widget(self.btn_rep); self.add_widget(hb2)

        self.status = Label(text="Hazir.", size_hint_y=None, height=dp(22), font_size=sp(12))
        self.add_widget(self.status)

        self.logbox = TextInput(text="", readonly=True, multiline=True, font_size=sp(11), size_hint=(1, 1))
        self.add_widget(self.logbox)

        self._load_settings()
        self._log_n = 0
        Clock.schedule_interval(self.refresh, 0.5)

    def _export_dir(self):
        try:
            app = App.get_running_app()
            if app and getattr(app, "user_data_dir", None):
                d = app.user_data_dir
                os.makedirs(d, exist_ok=True)
                return d
        except Exception:
            pass
        return BASE

    def _load_settings(self):
        s = load_settings()
        if not s: return
        try:
            if s.get("url"): self.url.text = s["url"]
            for k, w in (("threads", self.threads), ("maxreq", self.maxreq), ("maxsec", self.maxsec),
                         ("timeout", self.timeout), ("depth", self.depth), ("maxpages", self.maxpages),
                         ("maxpoints", self.maxpoints), ("skip", self.skip), ("proxy", self.proxy)):
                if k in s: w.text = str(s[k])
        except Exception: pass

    def _save_settings(self):
        save_settings({
            "url": self.url.text, "threads": self.threads.text, "maxreq": self.maxreq.text,
            "maxsec": self.maxsec.text, "timeout": self.timeout.text, "depth": self.depth.text,
            "maxpages": self.maxpages.text, "maxpoints": self.maxpoints.text, "skip": self.skip.text, "proxy": self.proxy.text,
        })

    def on_start(self, *a):
        if STATE.get("running"): return
        url = (self.url.text or "").strip()
        if not url:
            self.status.text = "URL bos!"; return
        self._save_settings()
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        STATE.update({"running": True, "done": False, "error": None, "summary": {}})
        LOGS.clear()
        cfg = {"url": url, "list": None, "header": None, "workers": 1,
               "threads": int(self.threads.text or 6), "timeout": int(self.timeout.text or 15),
               "max_pages": int(self.maxpages.text or 12), "depth": int(self.depth.text or 1),
               "max_points": int(self.maxpoints.text or 20),
               "max_requests": int(self.maxreq.text or 1500),
               "max_seconds": int(self.maxsec.text or 600),
               "jitter": 0, "proxy": None, "proxy_list": (self.proxy.text or "").strip() or None, "webhook": None, "exclude": None,
               "epss": False, "skip": (self.skip.text or "browser,tool"),
               "resume": False, "rediscover": False, "browser": False,
               "watch": 0, "autoinstall": False, "no_autoinstall": True}
        self.status.text = "Tarama basladi..."
        threading.Thread(target=run_scan, args=(cfg,), daemon=True).start()

    def on_stop(self, *a):
        try: dw.STOP_EVENT.set()
        except Exception: pass
        self.status.text = "Durduruluyor..."

    def on_export_log(self, *a):
        try:
            ts = time.strftime("%Y%m%d_%H%M%S")
            out = os.path.join(self._export_dir(), "dwp_log_%s.txt" % ts)
            with open(out, "w", encoding="utf-8") as f: f.write("\n".join(LOGS))
            self.status.text = "Log: " + out
        except Exception as e:
            self.status.text = "Log kaydedilemedi: " + str(e)[:80]

    def on_show_report(self, *a):
        try:
            fs = sorted(glob.glob(os.path.join(BASE, "rapor_*")), key=os.path.getmtime)
            if not fs:
                self.status.text = "Henuz rapor yok"; return
            src = fs[-1]
            out = os.path.join(self._export_dir(), os.path.basename(src))
            try:
                with open(src, "rb") as fi, open(out, "wb") as fo: fo.write(fi.read())
            except Exception:
                out = src
            self.status.text = "Rapor: " + out
        except Exception as e:
            self.status.text = "Rapor hata: " + str(e)[:80]

    def refresh(self, dt):
        if len(LOGS) != self._log_n:
            self._log_n = len(LOGS)
            self.logbox.text = "\n".join(LOGS[-400:])
        if STATE.get("running"):
            bus = LAST_BUS.get("bus")
            if bus:
                try:
                    self.status.text = "Tarama... Istek:%s Bulgu:%s" % (bus.req_count, len(bus.findings))
                except Exception:
                    pass
        else:
            if STATE.get("error"):
                self.status.text = "HATA: " + str(STATE["error"])[:120]
            elif STATE.get("done"):
                s = STATE.get("summary") or {}
                self.status.text = ("Bitti | Bulgu:%s Exploited:%s Risk:%s/100 Istek:%s" % (
                    s.get("count", 0), s.get("exploited", 0), s.get("risk", 0), s.get("reqs", 0)))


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
