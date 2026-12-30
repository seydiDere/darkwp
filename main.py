#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# main.py — DarkWP v25 (Artex benzeri arayuz, tamamen Turkce)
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
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.progressbar import ProgressBar
from kivy.uix.screenmanager import ScreenManager, Screen

Window.clearcolor = (0.05, 0.05, 0.07, 1)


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


def _toast(msg):
    try:
        from jnius import autoclass
        PythonActivity = autoclass("org.kivy.android.PythonActivity")
        Toast = autoclass("android.widget.Toast")
        String = autoclass("java.lang.String")
        act = PythonActivity.mActivity
        Toast.makeText(act, String(str(msg)[:200]), Toast.LENGTH_LONG).show()
    except Exception:
        pass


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
            STATE["action"] = "%s=%s @ %s" % (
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
        super().__init__(orientation="vertical", padding=dp(8), spacing=dp(6), **kw)
        self._tick = 0
        self._log_n = 0
        self._res_filled = False
        self._build_header()
        self.sm = ScreenManager()
        self.sm.add_widget(self._make_scan_screen())
        self.sm.add_widget(self._make_discovery_screen())
        self.sm.add_widget(self._make_log_screen())
        self.sm.add_widget(self._make_result_screen())
        self.sm.add_widget(self._make_settings_screen())
        self.sm.add_widget(self._make_history_screen())
        self.add_widget(self.sm)
        self._build_tabs()
        self.footer = Label(text="Hazir.", size_hint_y=None, height=dp(22), font_size=sp(12),
                            color=(0.6, 0.75, 0.75, 1))
        self.add_widget(self.footer)
        self._load_settings()
        Clock.schedule_interval(self.refresh, 0.4)

    # ---------- üst ----------
    def _build_header(self):
        h = BoxLayout(size_hint_y=None, height=dp(34), spacing=dp(6))
        t = Label(text="DARKWP v25", font_size=sp(18), color=(0.2, 0.9, 0.95, 1), halign="left")
        h.add_widget(t)
        self.dot = Label(text="● Hazir", font_size=sp(12), color=(0.6, 0.65, 0.7, 1),
                         size_hint=(None, 1), width=dp(130), halign="right")
        h.add_widget(self.dot)
        self.add_widget(h)

    def _build_tabs(self):
        self.tabbar = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(3))
        self.tabs = {}
        for key, label in (("scan", "Tara"), ("disc", "Kesif"), ("log", "Akis"),
                           ("res", "Bulgular"), ("hist", "Gecmis"), ("set", "Ayarlar")):
            b = Button(text=label, font_size=sp(13))
            b.bind(on_release=lambda inst, k=key: self._tab(k))
            self.tabbar.add_widget(b)
            self.tabs[key] = b
        self.add_widget(self.tabbar)
        self._tab("scan")

    def _tab(self, key):
        try: self.sm.current = key
        except Exception: pass
        if key == "hist":
            try: self._refresh_history()
            except Exception: pass
        for k, b in self.tabs.items():
            b.background_color = (0.05, 0.5, 0.55, 1) if k == key else (0.25, 0.25, 0.3, 1)

    # ---------- Tarama ----------
    def _make_scan_screen(self):
        sc = Screen(name="scan")
        r = BoxLayout(orientation="vertical", padding=dp(4), spacing=dp(6))
        r.add_widget(Label(text="Hedef adres (URL)", size_hint_y=None, height=dp(18), font_size=sp(12),
                           color=(0.7, 0.8, 0.85, 1)))
        self.url = TextInput(text="https://ornek.com", multiline=False,
                             size_hint_y=None, height=dp(42), font_size=sp(15))
        r.add_widget(self.url)

        r.add_widget(Label(text="Hazir mod sec", size_hint_y=None, height=dp(16), font_size=sp(11),
                           color=(0.6, 0.7, 0.75, 1)))
        chips = BoxLayout(size_hint_y=None, height=dp(32), spacing=dp(4))
        for label, mode in (("Tam", "full"), ("Hizli", "fast"), ("WordPress", "wp"), ("Sifre", "cred")):
            b = Button(text=label, font_size=sp(11))
            b.bind(on_release=lambda inst, m=mode: self._preset(m))
            chips.add_widget(b)
        r.add_widget(chips)

        gchips = BoxLayout(size_hint_y=None, height=dp(30), spacing=dp(4))
        for glabel, gv in (("Hedef yok", ""), ("Admin", "admin_access"),
                           ("RCE", "rce"), ("Tam ele gecir", "full_compromise")):
            gb = Button(text=glabel, font_size=sp(10))
            gb.bind(on_release=lambda inst, v=gv: self._set_goal(v))
            gchips.add_widget(gb)
        r.add_widget(gchips)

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
        self.lbl_stats = Label(text="Istek 0  ·  Bulgu 0  ·  Sizma 0  ·  Sure 00:00",
                               size_hint_y=None, height=dp(18), font_size=sp(11))
        r.add_widget(self.lbl_stats)
        hb = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(8))
        self.btn_start = Button(text="TARAMAYI BASLAT", font_size=sp(16),
                                background_color=(0.0, 0.6, 0.55, 1))
        self.btn_start.bind(on_release=self.on_start)
        self.btn_stop = Button(text="DURDUR", font_size=sp(16), background_color=(0.6, 0.2, 0.2, 1))
        self.btn_stop.bind(on_release=self.on_stop)
        hb.add_widget(self.btn_start); hb.add_widget(self.btn_stop)
        r.add_widget(hb)
        r.add_widget(Label(text="Ayarlar sekmesinden thread/limit/proxy/sifre butcesi degistirebilirsin.",
                           size_hint_y=None, height=dp(18), font_size=sp(10),
                           color=(0.5, 0.55, 0.6, 1)))
        sc.add_widget(r)
        return sc

    # ---------- Keşif ----------
    def _make_discovery_screen(self):
        sc = Screen(name="disc")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        r.add_widget(Label(text="Kesif Durumu (Artex benzeri)", size_hint_y=None, height=dp(20),
                           font_size=sp(13), color=(0.7, 0.9, 0.9, 1)))
        self.disc_box = TextInput(text="Henuz tarama yok.", readonly=True, multiline=True,
                                  font_size=sp(11), size_hint=(1, 1))
        r.add_widget(self.disc_box)
        sc.add_widget(r)
        return sc

    # ---------- Geçmiş ----------
    def _make_history_screen(self):
        sc = Screen(name="hist")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        r.add_widget(Label(text="Gecmis taramalar (SQLite)", size_hint_y=None, height=dp(18),
                           font_size=sp(12), color=(0.7, 0.9, 0.9, 1)))
        self.hist_box = TextInput(text="", readonly=True, multiline=True, font_size=sp(11),
                                  size_hint=(1, 1))
        r.add_widget(self.hist_box)
        hb = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(6))
        b1 = Button(text="Yenile", font_size=sp(12)); b1.bind(on_release=lambda *a: self._refresh_history())
        b2 = Button(text="Son hedefi kullan", font_size=sp(12)); b2.bind(on_release=self._use_last_target)
        hb.add_widget(b1); hb.add_widget(b2)
        r.add_widget(hb)
        sc.add_widget(r)
        return sc

    def _refresh_history(self):
        lines = []
        try:
            import sqlite3
            dbp = os.path.join(BASE, "darkwp.sqlite3")
            if not os.path.exists(dbp):
                self.hist_box.text = "Kayit yok (henuz tarama yapilmamis)."
                return
            con = sqlite3.connect(dbp)
            cur = con.execute("SELECT target, COUNT(*), SUM(exploited), MAX(last_seen) FROM findings GROUP BY target ORDER BY MAX(last_seen) DESC")
            for tgt, cnt, exp, last in cur.fetchall():
                lines.append("%s\n   bulgu=%s  sizma=%s  son=%s" % (tgt, cnt, exp or 0, (last or "")[:16]))
            con.close()
        except Exception as e:
            lines.append("Hata: " + str(e)[:120])
        self.hist_box.text = "\n".join(lines) if lines else "Henuz kayitli tarama yok."
        self._last_target = None
        try:
            if lines and "://" in lines[0]:
                self._last_target = lines[0].split("\n")[0].strip()
        except Exception: pass

    def _use_last_target(self, *a):
        t = getattr(self, "_last_target", None)
        if t:
            self.url.text = t
            self._tab("scan")
            self.footer.text = "Son hedef yuklendi: " + t[:60]
        else:
            self.footer.text = "Kayitli hedef yok."

    # ---------- Ayarlar ----------
    def _make_settings_screen(self):
        sc = Screen(name="set")
        outer = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(6))
        scroll = ScrollView()
        g = GridLayout(cols=2, spacing=dp(4), size_hint_y=None)
        g.bind(minimum_height=g.setter("height"))
        g.row_default_height = dp(34); g.row_force_default = True

        def fld(lbl, val):
            g.add_widget(Label(text=lbl, font_size=sp(11), halign="left"))
            ti = TextInput(text=str(val), multiline=False, font_size=sp(12))
            g.add_widget(ti); return ti

        g.add_widget(Label(text="Temel", font_size=sp(13), color=(0.3, 0.9, 0.9, 1),
                           size_hint_y=None, height=dp(24)))
        g.add_widget(Label(text="", size_hint_y=None, height=dp(24)))
        self.threads = fld("Is parcacigi", 6)
        self.maxreq = fld("Istek siniri", 1500)
        self.maxsec = fld("Sure siniri (sn)", 600)
        self.timeout = fld("Zaman asimi (sn)", 15)
        self.depth = fld("Derinlik", 1)
        self.maxpages = fld("Sayfa siniri", 12)
        self.maxpoints = fld("Nokta siniri", 20)
        self.skip = fld("Atlanan ajanlar", "")
        self.proxy = fld("Proxy", "")
        self.goal = fld("Hedef modu", "")
        self.minconf = fld("Min guven", "")
        self.hideinfo = fld("Bilgi gizle 0/1", 0)

        g.add_widget(Label(text="Sifre denemesi", font_size=sp(13), color=(0.3, 0.9, 0.9, 1),
                           size_hint_y=None, height=dp(24)))
        g.add_widget(Label(text="", size_hint_y=None, height=dp(24)))
        self.credmax = fld("Sifre butcesi", 100)
        self.credbatch = fld("Multicall partisi", 25)
        self.credorder = fld("Sira (spray/user)", "spray")
        self.credword = fld("Kelime dosyasi", "")

        g.add_widget(Label(text="Araclar (1 ac / 0 kapat)", font_size=sp(13), color=(0.3, 0.9, 0.9, 1),
                           size_hint_y=None, height=dp(24)))
        g.add_widget(Label(text="", size_hint_y=None, height=dp(24)))
        self.t_wpscan = fld("wpscan", 1)
        self.t_sqlmap = fld("sqlmap", 1)
        self.t_dalfox = fld("dalfox", 1)
        self.t_httpx = fld("httpx", 1)
        self.t_browser = fld("Tarayici 0/1", 0)

        scroll.add_widget(g)
        outer.add_widget(scroll)
        self.btn_save = Button(text="AYARLARI KAYDET", size_hint_y=None, height=dp(42), font_size=sp(13))
        self.btn_save.bind(on_release=self.on_save_settings)
        outer.add_widget(self.btn_save)
        sc.add_widget(outer)
        return sc

    # ---------- Akış ----------
    def _make_log_screen(self):
        sc = Screen(name="log")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        self.logbox = TextInput(text="", readonly=True, multiline=True, font_size=sp(11), size_hint=(1, 1))
        r.add_widget(self.logbox)
        hb = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(6))
        b1 = Button(text="Log kaydet", font_size=sp(12)); b1.bind(on_release=self.on_export_log)
        b2 = Button(text="Temizle", font_size=sp(12)); b2.bind(on_release=self.on_clear_log)
        b3 = Button(text="Paylas", font_size=sp(12)); b3.bind(on_release=self.on_share_log)
        hb.add_widget(b1); hb.add_widget(b2); hb.add_widget(b3); r.add_widget(hb)
        sc.add_widget(r)
        return sc

    # ---------- Bulgular ----------
    def _make_result_screen(self):
        sc = Screen(name="res")
        r = BoxLayout(orientation="vertical", padding=dp(6), spacing=dp(4))
        self.res_sum = Label(text="Henuz tarama yok.", size_hint_y=None, height=dp(44), font_size=sp(12))
        r.add_widget(self.res_sum)
        self.res_box = TextInput(text="", readonly=True, multiline=True, font_size=sp(11),
                                 size_hint=(1, 1))
        r.add_widget(self.res_box)
        try:
            import wp_cards
            bw = Button(text="WP Saglik / PTT", size_hint_y=None, height=dp(38), font_size=sp(12))
            bw.bind(on_release=lambda *a: setattr(self.res_box, "text", wp_cards.cards_text()))
            r.add_widget(bw)
        except Exception:
            pass
        b = Button(text="Son raporu kaydet", size_hint_y=None, height=dp(38), font_size=sp(12))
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
                         ("goal", self.goal), ("minconf", self.minconf), ("hideinfo", self.hideinfo),
                         ("credmax", self.credmax), ("credbatch", self.credbatch),
                         ("credorder", self.credorder), ("credword", self.credword),
                         ("t_wpscan", self.t_wpscan), ("t_sqlmap", self.t_sqlmap),
                         ("t_dalfox", self.t_dalfox), ("t_httpx", self.t_httpx),
                         ("t_browser", self.t_browser)):
                if k in s: w.text = str(s[k])
        except Exception: pass

    def _collect_settings(self):
        return {
            "url": self.url.text, "threads": self.threads.text, "maxreq": self.maxreq.text,
            "maxsec": self.maxsec.text, "timeout": self.timeout.text, "depth": self.depth.text,
            "maxpages": self.maxpages.text, "maxpoints": self.maxpoints.text, "skip": self.skip.text,
            "proxy": self.proxy.text, "goal": self.goal.text, "minconf": self.minconf.text,
            "hideinfo": self.hideinfo.text, "credmax": self.credmax.text,
            "credbatch": self.credbatch.text, "credorder": self.credorder.text,
            "credword": self.credword.text, "t_wpscan": self.t_wpscan.text,
            "t_sqlmap": self.t_sqlmap.text, "t_dalfox": self.t_dalfox.text,
            "t_httpx": self.t_httpx.text, "t_browser": self.t_browser.text,
        }

    def on_save_settings(self, *a):
        save_settings(self._collect_settings())
        self.footer.text = "Ayarlar kaydedildi."

    def _set_goal(self, v):
        try:
            self.goal.text = v or ""
            self.footer.text = "Hedef: " + (v or "yok")
        except Exception:
            pass

    def _preset(self, mode):
        if mode == "full":
            self.threads.text = "8"; self.maxreq.text = "3000"; self.maxsec.text = "1200"
            self.depth.text = "2"; self.maxpages.text = "40"; self.maxpoints.text = "70"
            self.skip.text = ""; self.credmax.text = "100"; self.t_wpscan.text = "1"
            self.t_sqlmap.text = "1"; self.t_dalfox.text = "1"; self.t_httpx.text = "1"
        elif mode == "fast":
            self.threads.text = "6"; self.maxreq.text = "600"; self.maxsec.text = "180"
            self.depth.text = "1"; self.maxpages.text = "12"; self.maxpoints.text = "30"
            self.skip.text = "browser,tool"; self.credmax.text = "50"
        elif mode == "wp":
            self.threads.text = "6"; self.maxreq.text = "1200"; self.maxsec.text = "600"
            self.depth.text = "1"; self.maxpages.text = "25"; self.maxpoints.text = "40"
            self.skip.text = "browser"; self.credmax.text = "200"
            self.t_wpscan.text = "1"; self.t_sqlmap.text = "1"
        elif mode == "cred":
            self.threads.text = "4"; self.maxreq.text = "400"; self.maxsec.text = "600"
            self.depth.text = "1"; self.maxpages.text = "8"; self.maxpoints.text = "20"
            self.skip.text = "browser,tool"; self.credmax.text = "5000"
            self.credorder.text = "spray"
        self.footer.text = "Mod secildi: %s" % mode

    # ---------- aksiyonlar ----------
    def on_start(self, *a):
        if STATE.get("running"): return
        url = (self.url.text or "").strip()
        if not url:
            self.footer.text = "Adres bos!"; return
        save_settings(self._collect_settings())
        try: dw.STOP_EVENT.clear()
        except Exception: pass
        STATE.update({"running": True, "done": False, "error": None, "summary": {},
                      "phase": "starting", "pct_base": 0.0, "pct_span": 0.0,
                      "agent": "", "agent_idx": 0, "agent_total": 0, "action": "",
                      "start_ts": time.time()})
        LOGS.clear(); self._log_n = 0; self._res_filled = False

        # yeni ayarlar -> ortam degiskenleri (darkwp do_scan bunlari okur)
        def _env_num(k, v):
            try: os.environ[k] = str(int(str(v).strip()))
            except Exception: pass
        _env_num("DARKWP_CRED_MAX", self.credmax.text)
        _env_num("DARKWP_CRED_BATCH", self.credbatch.text)
        _o = (self.credorder.text or "").strip()
        if _o: os.environ["DARKWP_CRED_ORDER"] = _o
        _w = (self.credword.text or "").strip()
        if _w: os.environ["DARKWP_CRED_WORDLIST"] = _w
        for k, w in (("DARKWP_NO_WPSCAN", self.t_wpscan), ("DARKWP_NO_SQLMAP", self.t_sqlmap),
                     ("DARKWP_NO_DALFOX", self.t_dalfox), ("DARKWP_NO_HTTPX", self.t_httpx)):
            try:
                off = str(w.text).strip() in ("0", "false", "hayir", "no")
                if off: os.environ[k] = "1"
                elif k in os.environ: del os.environ[k]
            except Exception: pass

        try: hide = str(self.hideinfo.text).strip() in ("1", "true", "evet", "yes")
        except Exception: hide = False
        mc = (self.minconf.text or "").strip().lower() or None
        gl = (self.goal.text or "").strip().lower() or None
        pl = (self.proxy.text or "").strip() or None
        try: use_browser = str(self.t_browser.text).strip() in ("1", "true", "evet", "yes")
        except Exception: use_browser = False
        cfg = {
            "url": url, "list": None, "header": None, "workers": 1,
            "threads": int(self.threads.text or 6), "timeout": int(self.timeout.text or 15),
            "max_pages": int(self.maxpages.text or 12), "depth": int(self.depth.text or 1),
            "max_points": int(self.maxpoints.text or 20),
            "max_requests": int(self.maxreq.text or 1500),
            "max_seconds": int(self.maxsec.text or 600),
            "jitter": 0, "proxy": None, "proxy_list": pl, "webhook": None, "exclude": None,
            "epss": False, "skip": (self.skip.text or ""),
            "resume": False, "rediscover": False, "browser": use_browser,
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
            self._update_disc(bus)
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
                txt = "Bulgu:%s  Sizma:%s  Risk:%s/100  Istek:%s" % (
                    s.get("count", 0), s.get("exploited", 0), s.get("risk", 0), s.get("reqs", 0))
                self.footer.text = txt
                self.lbl_stats.text = "Istek %s  ·  Bulgu %s  ·  Sizma %s" % (
                    s.get("reqs", 0), s.get("count", 0), s.get("exploited", 0))
                if not self._res_filled:
                    self._res_filled = True
                    _toast("Tarama bitti: %s bulgu, %s sizma" % (s.get("count", 0), s.get("exploited", 0)))
                    self.res_sum.text = "Sonuc: " + txt
                    lines = []
                    if bus:
                        for f in bus.findings[:200]:
                            lines.append("[%s] %s\n     %s  (%s)" % (
                                f.get("severity"), f.get("name"), f.get("url"), f.get("agent") or ""))
                    self.res_box.text = "\n".join(lines) if lines else "Bulgu yok."
                    self._update_disc(bus)
            else:
                self.dot.text = "● Hazir"; self.dot.color = (0.6, 0.65, 0.7, 1)
                self.lbl_stage.text = "Hazir."

    def _update_disc(self, bus):
        try:
            L = []
            L.append("Asama: %s" % (STATE.get("phase") or "-"))
            L.append("Ajan: %s (%s/%s)" % (STATE.get("agent") or "-",
                                           STATE.get("agent_idx", 0), STATE.get("agent_total", 0)))
            if bus:
                ag = list((bus.data.get("coverage") or {}).get("agents") or [])
                tek = list((bus.data.get("coverage") or {}).get("techniques") or [])
                try: tot = len(getattr(bus, "_supervisor_agents", []) or [])
                except Exception: tot = 0
                L.append("Kapsama: %d/%d ajan  ·  teknik: %d" % (len(ag), tot, len(tek)))
                L.append("Teknoloji: %s" % (", ".join(str(x) for x in (bus.data.get("tech") or [])[:8]) or "-"))
                L.append("WAF: %s" % (bus.data.get("waf") or "yok"))
                L.append("Nokta: %d  ·  Aday: %d  ·  Bulgu: %d" % (
                    len(bus.points or []), len(bus.candidates or []), len(bus.findings or [])))
                L.append("Alt alan adi: %d  ·  Acik port: %d  ·  Istek: %d" % (
                    len(bus.data.get("subdomains") or []), len(bus.data.get("open_ports") or []),
                    bus.req_count))
                try:
                    urls = list(bus.links or [])
                    L.append("Link: %d" % len(urls))
                except Exception: pass
            self.disc_box.text = "\n".join(L)
        except Exception:
            pass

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
        self.title = "DarkWP v25"
        try:
            return Root()
        except Exception:
            import traceback
            return Label(text=traceback.format_exc(), font_size=sp(10),
                         text_size=(Window.width - 20, None))


if __name__ == "__main__":
    DarkWPApp().run()
