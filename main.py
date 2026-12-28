#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# DarkWP v21.0 — Kivy APK arayuzu (v2: dp/sp duzenli)
import os, sys, threading, argparse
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

try: Window.softinput_mode = "below_target"
except Exception: pass
Window.clearcolor = (0.06, 0.06, 0.08, 1)

LOGS = []
STATE = {"running": False, "done": False, "error": None, "findings": [], "summary": {}}
LAST_BUS = {}

try:
    _orig_log = dw.Bus.log
    def _hook_log(self, msg):
        try:
            clean = dw.ANSI.sub("", dw.mask_secrets(str(msg)))
            LOGS.append(clean)
            if len(LOGS) > 4000: del LOGS[:1000]
        except Exception: pass
        _orig_log(self, msg)
    dw.Bus.log = _hook_log
except Exception: pass

try:
    _orig_report = dw.report
    def _hook_report(bus, db):
        LAST_BUS["bus"] = bus
        return _orig_report(bus, db)
    dw.report = _hook_report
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
            STATE["findings"] = bus.findings
            STATE["summary"] = {
                "count": len(bus.findings),
                "exploited": sum(1 for f in bus.findings if f.get("exploited")),
                "risk": min(100, sum(dw.SCORE.get(f.get("severity",""), 0) for f in bus.findings)),
                "reqs": bus.req_count,
                "new": newc,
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
                             size_hint_y=None, height=dp(44), font_size=sp(16),
                             padding=[dp(6), dp(8)])
        self.add_widget(self.url)

        g = GridLayout(cols=4, spacing=dp(4), size_hint_y=None)
        g.row_default_height = dp(36)
        g.row_force_default = True
        g.height = dp(4 * 36 + 3 * 4 + 6)
        def fld(lbl, val):
            g.add_widget(Label(text=lbl, font_size=sp(12)))
            ti = TextInput(text=str(val), multiline=False, font_size=sp(13), padding=[dp(4), dp(6)])
            g.add_widget(ti)
            return ti
        self.threads   = fld("Threads", 6)
        self.maxreq    = fld("Max istek", 1500)
        self.maxsec    = fld("Max saniye", 600)
        self.timeout   = fld("Timeout", 15)
        self.depth     = fld("depth", 1)
        self.maxpages  = fld("max_pages", 12)
        self.maxpoints = fld("max_points", 20)
        self.skip      = fld("Skip", "browser,tool")
        self.add_widget(g)

        hb = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
        self.btn_start = Button(text="Taramayi Baslat", font_size=sp(15), background_color=(0.0, 0.6, 0.55, 1))
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = Button(text="Durdur", font_size=sp(15), background_color=(0.55, 0.20, 0.20, 1))
        self.btn_stop.bind(on_release=self.on_stop)
        hb.add_widget(self.btn_start)
        hb.add_widget(self.btn_stop)
        self.add_widget(hb)

        self.status = Label(text="Hazir.", size_hint_y=None, height=dp(22), font_size=sp(12))
        self.add_widget(self.status)

        self.logbox = TextInput(text="", readonly=True, multiline=True, font_size=sp(11),
                                size_hint=(1, 1),
                                background_color=(0.03, 0.03, 0.05, 1),
                                foreground_color=(0.85, 0.85, 0.85, 1))
        self.add_widget(self.logbox)
        self._log_n = 0
        Clock.schedule_interval(self.refresh, 0.5)

    def on_start(self, *a):
        if STATE.get("running"): return
        url = (self.url.text or "").strip()
        if not url:
            self.status.text = "URL bos!"; return
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        STATE.update({"running": True, "done": False, "error": None, "summary": {}, "findings": []})
        LOGS.clear()
        cfg = {
            "url": url, "list": None, "header": None, "workers": 1,
            "threads": int(self.threads.text or 6),
            "timeout": int(self.timeout.text or 15),
            "max_pages": int(self.maxpages.text or 12),
            "depth": int(self.depth.text or 1),
            "max_points": int(self.maxpoints.text or 20),
            "max_requests": int(self.maxreq.text or 1500),
            "max_seconds": int(self.maxsec.text or 600),
            "jitter": 0, "proxy": None, "webhook": None,
            "exclude": None, "epss": False,
            "skip": (self.skip.text or "browser,tool"),
            "resume": False, "rediscover": False, "browser": False,
            "watch": 0, "autoinstall": False, "no_autoinstall": True,
        }
        self.status.text = "Tarama basladi..."
        threading.Thread(target=run_scan, args=(cfg,), daemon=True).start()

    def on_stop(self, *a):
        try: dw.STOP_EVENT.set()
        except Exception: pass
        self.status.text = "Durduruluyor..."

    def refresh(self, dt):
        if len(LOGS) != self._log_n:
            self._log_n = len(LOGS)
            self.logbox.text = "\n".join(LOGS[-300:])
        if not STATE.get("running"):
            if STATE.get("error"):
                self.status.text = "HATA: " + str(STATE["error"])[:120]
            elif STATE.get("done"):
                s = STATE.get("summary") or {}
                self.status.text = (f"Bitti | Bulgu:{s.get('count',0)} "
                                    f"Exploited:{s.get('exploited',0)} "
                                    f"Risk:{s.get('risk',0)}/100 Istek:{s.get('reqs',0)}")


class DarkWPApp(App):
    def build(self):
        self.title = "DarkWP v21.0"
        return Root()


if __name__ == "__main__":
    DarkWPApp().run()
