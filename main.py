#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# DarkWP v20.0 — Kivy APK arayuzu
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
from kivy.core.window import Window
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView

Window.clearcolor = (0.06, 0.06, 0.07, 1)

LOGS = []
STATE = {"running": False, "done": False, "error": None, "findings": [], "summary": {}}
LAST_BUS = {}

# --- log ve report hook (webapp ile ayni mantik) ---
try:
    _orig_log = dw.Bus.log
    def _hook_log(self, msg):
        try:
            clean = dw.ANSI.sub("", str(msg))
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
        super().__init__(orientation="vertical", padding=10, spacing=8, **kw)

        self.add_widget(Label(text="Hedef URL", size_hint=(1, None), height=22, halign="left"))
        self.url = TextInput(text="https://public-firing-range.appspot.com", multiline=False,
                             size_hint=(1, None), height=48, font_size=16)
        self.add_widget(self.url)

        g = GridLayout(cols=4, size_hint=(1, None), height=130, spacing=6)
        def fld(lbl, val):
            g.add_widget(Label(text=lbl))
            ti = TextInput(text=str(val), multiline=False)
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

        hb = BoxLayout(size_hint=(1, None), height=54, spacing=8)
        self.btn_start = Button(text="Taramayi Baslat", background_color=(0.0, 0.8, 0.8, 1))
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = Button(text="Durdur", background_color=(0.9, 0.25, 0.25, 1))
        self.btn_stop.bind(on_release=self.on_stop)
        hb.add_widget(self.btn_start); hb.add_widget(self.btn_stop)
        self.add_widget(hb)

        self.status = Label(text="Hazir.", size_hint=(1, None), height=26, halign="left")
        self.add_widget(self.status)

        self.logbox = Label(text="", size_hint=(1, 1), halign="left", valign="top",
                            font_size=12, color=(0.85, 0.85, 0.85, 1))
        sv = ScrollView()
        sv.add_widget(self.logbox)
        self.add_widget(sv)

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
        if LOGS:
            self.logbox.text = "\n".join(LOGS[-400:])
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
        self.title = "DarkWP v20.0"
        return Root()


if __name__ == "__main__":
    DarkWPApp().run()
