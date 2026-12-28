#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# main.py — DarkWP v21.0 Modern Kivy UI
# Live activity feed + phase progress + current action + settings persist + log export

import os, sys, threading, argparse, time, json
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
try: os.chdir(BASE)
except Exception: pass
if BASE not in sys.path: sys.path.insert(0, BASE)

INIT_ERR = None
try:
    import darkwp as dw
except Exception:
    import traceback as _tb
    INIT_ERR = _tb.format_exc()
    dw = None
try: dw.AUTOINSTALL = False
except Exception: pass

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.graphics import Color, RoundedRectangle
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

try:
    from kivy.utils import escape_markup
except Exception:
    def escape_markup(s):
        return str(s).replace("[", "&#91;").replace("]", "&#93;")

# ── Tema ───────────────────────────────────────
BG       = (0.045, 0.055, 0.075, 1)
CARD     = (0.085, 0.095, 0.125, 1)
CARD2    = (0.105, 0.120, 0.155, 1)
BORDER   = (0.180, 0.210, 0.255, 1)
TEXT     = (0.900, 0.920, 0.950, 1)
TEXT_DIM = (0.550, 0.600, 0.660, 1)
ACCENT   = (0.000, 0.750, 0.780, 1)
GREEN    = (0.300, 0.850, 0.450, 1)
YELLOW   = (0.950, 0.750, 0.300, 1)
RED      = (0.950, 0.350, 0.350, 1)
BLUE     = (0.350, 0.650, 0.950, 1)

Window.clearcolor = BG
SETTINGS_FILE = os.path.join(BASE, "ui_settings.json")

LOGS = []
STATE = {
    "running": False, "done": False, "error": None,
    "phase": "", "phase_idx": 0, "phase_total": 4,
    "action": "", "agent": "", "agent_idx": 0, "agent_total": 0,
    "findings": 0, "exploited": 0, "requests": 0, "max_requests": 0,
    "start_ts": 0, "summary": {},
}
LAST_BUS = {}

def load_settings():
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f: return json.load(f)
    except Exception: return {}

def save_settings(data):
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception: pass

def _clean(msg):
    s = str(msg)
    try: s = dw.ANSI.sub("", s)
    except Exception: pass
    try: s = dw.mask_secrets(s)
    except Exception: pass
    return s

try:
    _orig_log = dw.Bus.log
    def _hook_log(self, msg):
        try:
            clean = _clean(msg); s = clean.strip(); lvl = "info"
            if "[EXPLOITED]" in s or "[Critical]" in s: lvl = "found"
            elif "[ADAY]" in s: lvl = "candidate"
            elif "[HATA" in s or "HATA:" in s: lvl = "error"
            elif "sizilamadi" in s or "atlandi" in s or "bulunamadi" in s: lvl = "failed"
            elif "[~]" in s or "butcesi" in s or "limit" in s.lower(): lvl = "skip"
            elif s.startswith("[A") or "[PLAN]" in s or "[GOAL" in s: lvl = "progress"
            LOGS.append((lvl, clean))
            if len(LOGS) > 2500: del LOGS[:800]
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
        LAST_BUS["bus"] = bus; return _orig_report(bus, db)
    dw.report = _hook_report
except Exception: pass

try:
    _orig_discover = dw.Supervisor.discover
    def _hook_discover(self):
        try:
            STATE["phase"] = "discover"; STATE["phase_idx"] = 0
            STATE["agent_total"] = len(self.agents); STATE["agent_idx"] = 0
            for ag in self.agents:
                _o = ag.discover
                def _wrap(ag=ag, _o=_o):
                    def w(bus, http):
                        try:
                            STATE["agent"] = ag.name
                            STATE["action"] = f"Kesif: {ag.name}"
                            STATE["agent_idx"] = STATE.get("agent_idx", 0) + 1
                        except Exception: pass
                        return _o(bus, http)
                    return w
                try: ag.discover = _wrap()
                except Exception: pass
        except Exception: pass
        return _orig_discover(self)
    dw.Supervisor.discover = _hook_discover
except Exception: pass

try:
    _orig_exploit = dw.Supervisor.exploit_all
    def _hook_exploit(self):
        try:
            STATE["phase"] = "exploit"; STATE["phase_idx"] = 1
            STATE["agent_total"] = len(self.bus.candidates); STATE["agent_idx"] = 0
        except Exception: pass
        return _orig_exploit(self)
    dw.Supervisor.exploit_all = _hook_exploit
except Exception: pass

try:
    _orig_follow = dw.Supervisor.followups
    def _hook_follow(self):
        try:
            STATE["phase"] = "followup"; STATE["phase_idx"] = 2
            STATE["agent_total"] = 0; STATE["agent_idx"] = 0
        except Exception: pass
        return _orig_follow(self)
    dw.Supervisor.followups = _hook_follow
except Exception: pass

try:
    _orig_deep = dw.Supervisor.deep_escalation
    def _hook_deep(self):
        try:
            STATE["phase"] = "deep"; STATE["phase_idx"] = 3
        except Exception: pass
        return _orig_deep(self)
    dw.Supervisor.deep_escalation = _hook_deep
except Exception: pass

try:
    _orig_inject = dw.inject
    def _hook_inject(http, point, param, payload, allow_redirects=True):
        try:
            p_url = point.get("url", "?"); pay = str(payload)[:40]
            STATE["action"] = f"Test: {param}={pay} @ {p_url[:45]}"
        except Exception: pass
        return _orig_inject(http, point, param, payload, allow_redirects)
    dw.inject = _hook_inject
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
            STATE["findings"] = len(bus.findings)
            STATE["exploited"] = sum(1 for f in bus.findings if f.get("exploited"))
            STATE["requests"] = bus.req_count
            STATE["summary"] = {
                "count": len(bus.findings), "exploited": STATE["exploited"],
                "risk": min(100, sum(dw.SCORE.get(f.get("severity", ""), 0) for f in bus.findings)),
                "reqs": bus.req_count, "new": newc,
            }
        STATE["done"] = True; STATE["phase"] = "done"; STATE["action"] = "Tamamlandi"
    except Exception as e:
        STATE["error"] = str(e); STATE["phase"] = "error"
    finally:
        STATE["running"] = False

def make_card(color=CARD, radius=10):
    class Card(BoxLayout):
        def __init__(self, **kw):
            super().__init__(**kw)
            with self.canvas.before:
                Color(*color)
                self._rect = RoundedRectangle(radius=[radius, radius, radius, radius])
            self.bind(pos=self._u, size=self._u)
        def _u(self, *a):
            self._rect.pos = self.pos; self._rect.size = self.size
    return Card

def make_input(text="", height=42, font_size=14):
    return TextInput(
        text=str(text), multiline=False, size_hint=(1, None),
        height=height, font_size=font_size,
        background_color=(0.12, 0.14, 0.17, 1),
        foreground_color=TEXT, cursor_color=ACCENT, padding=[8, 10],
    )

def make_btn(text, color=ACCENT, tcolor=(0.02, 0.04, 0.05, 1), height=48, font_size=16):
    return Button(
        text=text, size_hint=(1, None), height=height, font_size=font_size,
        color=tcolor, background_color=color,
        background_normal="", background_down="",
    )

class Root(BoxLayout):
    def __init__(self, **kw):
        super().__init__(orientation="vertical", padding=10, spacing=8, **kw)
        self._last_len = 0; self._auto_scroll = True
        self._build_header(); self._build_target(); self._build_advanced()
        self._build_actions(); self._build_progress(); self._build_feed()
        self._load_settings_into_ui()
        Clock.schedule_interval(self.refresh, 0.4)

    def _build_header(self):
        hdr = BoxLayout(orientation="horizontal", size_hint=(1, None), height=38)
        t = Label(text="[b]DARKWP[/b] [color=#00bfc4]v21[/color]", markup=True,
                  font_size=19, color=TEXT, halign="left", valign="middle")
        t.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        hdr.add_widget(t)
        self.dot = Label(text="[color=#888888]●[/color] IDLE", markup=True,
                         font_size=12, color=TEXT_DIM, size_hint=(None, 1),
                         width=120, halign="right", valign="middle")
        self.dot.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        hdr.add_widget(self.dot); self.add_widget(hdr)

    def _build_target(self):
        c = make_card()(orientation="vertical", padding=8, spacing=4, size_hint=(1, None), height=84)
        l = Label(text="HEDEF URL", font_size=10, color=TEXT_DIM, size_hint=(1, None), height=14, halign="left")
        l.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        c.add_widget(l)
        self.url = make_input("https://public-firing-range.appspot.com", height=44, font_size=14)
        c.add_widget(self.url); self.add_widget(c)

    def _build_advanced(self):
        self.adv_btn = make_btn("▸  Ayarlar", color=CARD2, tcolor=TEXT, height=38, font_size=13)
        self.adv_btn.bind(on_release=self._toggle_adv); self.add_widget(self.adv_btn)
        self.adv_box = BoxLayout(orientation="vertical", size_hint=(1, None), height=0, opacity=0)
        self.add_widget(self.adv_box)
        g = GridLayout(cols=4, size_hint=(1, None), height=134, spacing=6)
        def f(lbl, val):
            g.add_widget(Label(text=lbl, font_size=11, color=TEXT_DIM))
            ti = make_input(val, height=36, font_size=12); g.add_widget(ti); return ti
        self.threads = f("Threads", 6); self.maxreq = f("Max istek", 1500)
        self.maxsec = f("Max sn", 600); self.timeout = f("Timeout", 15)
        self.depth = f("depth", 1); self.maxpages = f("max_pages", 12)
        self.maxpoints = f("max_points", 20); self.skip = f("Skip", "browser,tool")
        self.adv_box.add_widget(g)

    def _build_actions(self):
        r = BoxLayout(orientation="horizontal", size_hint=(1, None), height=54, spacing=8)
        self.btn_start = make_btn("▶  BAŞLAT", color=ACCENT, height=54, font_size=16)
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = make_btn("■  DURDUR", color=(0.82, 0.22, 0.22, 1),
                                  tcolor=(1, 1, 1, 1), height=54, font_size=16)
        self.btn_stop.bind(on_release=self.on_stop); self.btn_stop.disabled = True
        r.add_widget(self.btn_start); r.add_widget(self.btn_stop); self.add_widget(r)

    def _build_progress(self):
        c = make_card()(orientation="vertical", padding=8, spacing=4, size_hint=(1, None), height=128)
        r1 = BoxLayout(orientation="horizontal", size_hint=(1, None), height=22, spacing=6)
        self.lbl_phase = Label(text="Hazir", font_size=13, color=TEXT, halign="left", valign="middle")
        self.lbl_phase.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        r1.add_widget(self.lbl_phase)
        self.lbl_agent = Label(text="", font_size=11, color=TEXT_DIM, size_hint=(None, 1),
                               width=140, halign="right", valign="middle")
        self.lbl_agent.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        r1.add_widget(self.lbl_agent); c.add_widget(r1)
        self.bar = Widget(size_hint=(1, None), height=8)
        with self.bar.canvas:
            Color(*BORDER); self._bg = RoundedRectangle(radius=[4, 4, 4, 4])
            Color(*ACCENT); self._fg = RoundedRectangle(radius=[4, 4, 4, 4], size=(0, 8))
        self.bar.bind(pos=self._bar_update, size=self._bar_update); c.add_widget(self.bar)
        self.lbl_action = Label(text="—", font_size=11, color=BLUE, halign="left",
                                valign="middle", size_hint=(1, None), height=20)
        self.lbl_action.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        c.add_widget(self.lbl_action)
        r4 = BoxLayout(orientation="horizontal", size_hint=(1, None), height=20, spacing=6)
        self.lbl_req = Label(text="Istek: 0", font_size=11, color=TEXT_DIM, halign="left", valign="middle")
        self.lbl_req.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        r4.add_widget(self.lbl_req)
        self.lbl_fnd = Label(text="Bulgu: 0", font_size=11, color=YELLOW, halign="center", valign="middle")
        self.lbl_fnd.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        r4.add_widget(self.lbl_fnd)
        self.lbl_exp = Label(text="Sizma: 0", font_size=11, color=GREEN, halign="right", valign="middle")
        self.lbl_exp.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        r4.add_widget(self.lbl_exp); c.add_widget(r4); self.add_widget(c)

    def _build_feed(self):
        c = make_card(color=CARD2, radius=8)(orientation="vertical", padding=6,
                                              spacing=0, size_hint=(1, 1))
        hr = BoxLayout(orientation="horizontal", size_hint=(1, None), height=22, spacing=6)
        lbl = Label(text="CANLI AKTIVITE", font_size=10, color=TEXT_DIM, halign="left", valign="middle")
        lbl.bind(size=lambda i, w: setattr(i, "text_size", (w, None)))
        hr.add_widget(lbl)
        btn_exp = Button(text="⬇", font_size=14, color=TEXT_DIM, background_color=(0, 0, 0, 0),
                         background_normal="", background_down="", size_hint=(None, 1), width=28)
        btn_exp.bind(on_release=self.export_log); hr.add_widget(btn_exp)
        btn_clr = Button(text="✕", font_size=14, color=TEXT_DIM, background_color=(0, 0, 0, 0),
                         background_normal="", background_down="", size_hint=(None, 1), width=28)
        btn_clr.bind(on_release=self.clear_log); hr.add_widget(btn_clr)
        c.add_widget(hr)
        self.sv = ScrollView(size_hint=(1, 1), do_scroll_x=False)
        self.feed = Label(text="", font_size=11, color=TEXT, size_hint=(None, None),
                          halign="left", valign="top", markup=True)
        self.feed.width = Window.width - 40
        self.feed.text_size = (self.feed.width, None)
        self.feed.bind(texture_size=self._feed_resize)
        Window.bind(width=self._on_win_width)
        self.sv.add_widget(self.feed); self.sv.bind(on_scroll_stop=self._on_scroll_stop)
        c.add_widget(self.sv); self.add_widget(c)

    def _toggle_adv(self, *a):
        if self.adv_box.opacity < 0.5:
            self.adv_box.opacity = 1; self.adv_box.height = 140; self.adv_btn.text = "▾  Ayarlar"
        else:
            self.adv_box.opacity = 0; self.adv_box.height = 0; self.adv_btn.text = "▸  Ayarlar"

    def _bar_update(self, *a):
        self._bg.pos = self.bar.pos; self._bg.size = (self.bar.width, 8); self._fg.pos = self.bar.pos

    def _feed_resize(self, inst, ts):
        inst.height = ts[1]

    def _on_win_width(self, inst, w):
        try:
            self.feed.width = w - 40; self.feed.text_size = (w - 40, None)
        except Exception: pass

    def _on_scroll_stop(self, *a):
        try: self._auto_scroll = self.sv.scroll_y <= 0.05
        except Exception: pass

    def export_log(self, *a):
        try:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = os.path.join(BASE, f"log_{ts}.txt")
            with open(path, "w", encoding="utf-8") as f:
                for lvl, msg in LOGS: f.write(f"[{lvl}] {msg}\n")
            self.dot.text = "[color=#00ff88]●[/color] LOG ✓"
            Clock.schedule_once(lambda dt: setattr(self.dot, "text",
                f"[color=#888888]●[/color] {'BITTI' if STATE['done'] else 'IDLE'}"), 2)
        except Exception: pass

    def clear_log(self, *a):
        LOGS.clear(); self._last_len = 0; self.feed.text = ""

    def _load_settings_into_ui(self):
        s = load_settings()
        if not s: return
        try:
            if s.get("url"): self.url.text = s["url"]
            for k, w in (("threads", self.threads), ("maxreq", self.maxreq),
                         ("maxsec", self.maxsec), ("timeout", self.timeout),
                         ("depth", self.depth), ("maxpages", self.maxpages),
                         ("maxpoints", self.maxpoints), ("skip", self.skip)):
                if k in s: w.text = str(s[k])
        except Exception: pass

    def _save_settings_from_ui(self):
        save_settings({"url": self.url.text, "threads": self.threads.text,
                       "maxreq": self.maxreq.text, "maxsec": self.maxsec.text,
                       "timeout": self.timeout.text, "depth": self.depth.text,
                       "maxpages": self.maxpages.text, "maxpoints": self.maxpoints.text,
                       "skip": self.skip.text})

    def on_start(self, *a):
        if STATE.get("running"): return
        url = (self.url.text or "").strip()
        if not url:
            self.dot.text = "[color=#ff5555]●[/color] URL BOS"; return
        self._save_settings_from_ui()
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        LOGS.clear(); self._last_len = 0
        STATE.update({"running": True, "done": False, "error": None, "phase": "starting",
                      "phase_idx": 0, "phase_total": 4, "action": "Baslatiliyor...",
                      "agent": "", "agent_idx": 0, "agent_total": 0, "findings": 0,
                      "exploited": 0, "requests": 0,
                      "max_requests": int(self.maxreq.text or 1500),
                      "start_ts": time.time(), "summary": {}})
        cfg = {"url": url, "list": None, "header": None, "workers": 1,
               "threads": int(self.threads.text or 6), "timeout": int(self.timeout.text or 15),
               "max_pages": int(self.maxpages.text or 12), "depth": int(self.depth.text or 1),
               "max_points": int(self.maxpoints.text or 20),
               "max_requests": int(self.maxreq.text or 1500),
               "max_seconds": int(self.maxsec.text or 600),
               "jitter": 0, "proxy": None, "webhook": None, "exclude": None,
               "epss": False, "skip": (self.skip.text or "browser,tool"),
               "resume": False, "rediscover": False, "browser": False,
               "watch": 0, "autoinstall": False, "no_autoinstall": True}
        self.btn_start.disabled = True; self.btn_stop.disabled = False
        threading.Thread(target=run_scan, args=(cfg,), daemon=True).start()

    def on_stop(self, *a):
        try: dw.STOP_EVENT.set()
        except Exception: pass
        self.dot.text = "[color=#ffaa33]●[/color] DURDURULUYOR"

    def refresh(self, dt):
        bus = LAST_BUS.get("bus")
        if bus:
            try:
                STATE["requests"] = bus.req_count
                STATE["findings"] = len(bus.findings)
                STATE["exploited"] = sum(1 for f in bus.findings if f.get("exploited"))
            except Exception: pass
        if STATE["running"]: self.dot.text = "[color=#00ff88]●[/color] CALISIYOR"
        elif STATE.get("error"): self.dot.text = "[color=#ff5555]●[/color] HATA"
        elif STATE["done"]: self.dot.text = "[color=#00ff88]●[/color] BITTI"
        else: self.dot.text = "[color=#888888]●[/color] IDLE"
        ph = STATE.get("phase") or "hazir"; el_str = ""
        if STATE["running"]:
            el = int(time.time() - STATE.get("start_ts", 0)); m, s = divmod(el, 60)
            el_str = f" · {m:02d}:{s:02d}"
        self.lbl_phase.text = f"{ph.upper()}{el_str}"
        if STATE["agent_total"]:
            self.lbl_agent.text = f"{STATE['agent_idx']}/{STATE['agent_total']} {STATE['agent'] or ''}"
        else: self.lbl_agent.text = ""
        try:
            tp = max(1, STATE["phase_total"]); pi = STATE["phase_idx"]; sub = 0.0
            if STATE["agent_total"]: sub = min(1.0, STATE["agent_idx"] / STATE["agent_total"])
            frac = max(0.0, min(1.0, (pi + sub) / tp))
            self._fg.size = (self.bar.width * frac, 8)
        except Exception: pass
        self.lbl_action.text = STATE.get("action") or "—"
        self.lbl_req.text = f"Istek: {STATE['requests']}/{STATE['max_requests']}"
        self.lbl_fnd.text = f"Bulgu: {STATE['findings']}"
        self.lbl_exp.text = f"Sizma: {STATE['exploited']}"
        if len(LOGS) != self._last_len:
            self._last_len = len(LOGS)
            cmap = {"found": "#00ff88", "candidate": "#ffcc44", "error": "#ff5555",
                    "failed": "#ff8844", "skip": "#888888", "progress": "#00bfc4", "info": "#c0c8d0"}
            lines = []
            for lvl, msg in LOGS[-180:]:
                c = cmap.get(lvl, "#c0c8d0")
                if len(msg) > 180: msg = msg[:180] + "…"
                lines.append(f"[color={c}]{escape_markup(msg)}[/color]")
            self.feed.text = "\n".join(lines)
            if self._auto_scroll: self.sv.scroll_y = 0

def _error_view(msg):
    from kivy.uix.scrollview import ScrollView
    from kivy.uix.label import Label
    lb = Label(text=str(msg), font_size=11, halign="left", valign="top",
               text_size=(Window.width - 20, None), size_hint=(None, None))
    lb.bind(texture_size=lambda i, ts: setattr(i, "height", ts[1]))
    sv = ScrollView(size_hint=(1, 1))
    sv.add_widget(lb)
    return sv


class DarkWPApp(App):
    def build(self):
        self.title = "DarkWP v21"
        if INIT_ERR:
            return _error_view("DARKWP IMPORT HATASI:\n\n" + INIT_ERR)
        try:
            return Root()
        except Exception:
            import traceback
            err = traceback.format_exc()
            try:
                with open(os.path.join(BASE, "dwp_crash.log"), "a", encoding="utf-8") as f:
                    f.write(err + "\n")
            except Exception:
                pass
            return _error_view("DARKWP BASLATMA HATASI:\n\n" + err)

if __name__ == "__main__":
    try:
        DarkWPApp().run()
    except Exception:
        import traceback
        err = traceback.format_exc()
        try:
            from kivy.logger import Logger as _KLog
            _KLog.exception("DarkWP crash: " + err)
        except Exception:
            pass
        try:
            with open(os.path.join(BASE, "dwp_crash.log"), "a", encoding="utf-8") as f:
                f.write(err + "\n")
        except Exception:
            pass
        raise
