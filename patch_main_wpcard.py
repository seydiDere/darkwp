#!/usr/bin/env python3
# patch_main_wpcard.py — main.py Sonuc ekranina "WP Health / PTT" butonu ekler
import os, re, py_compile

ROOT = os.path.dirname(os.path.abspath(__file__))
p = os.path.join(ROOT, "main.py")
s = open(p, encoding="utf-8").read()

if "wp_cards" in s:
    print("main.py: wp_cards butonu zaten var")
else:
    m = re.search(r'^([ \t]*)b\s*=\s*Button\(text=["\']Son Raporu Kaydet["\']', s, re.M)
    if not m:
        print("UYARI: 'Son Raporu Kaydet' butonu bulunamadi (main.py elle kontrol)")
    else:
        ind = m.group(1)
        block = (
            ind + "try:\n"
            + ind + "    import wp_cards\n"
            + ind + "    bw = Button(text=\"WP Health / PTT\", size_hint_y=None, height=dp(38), font_size=sp(12))\n"
            + ind + "    bw.bind(on_release=lambda *a: setattr(self.res_box, \"text\", wp_cards.cards_text()))\n"
            + ind + "    r.add_widget(bw)\n"
            + ind + "except Exception:\n"
            + ind + "    pass\n"
        )
        s = s[:m.start()] + block + s[m.start():]
        open(p, "w", encoding="utf-8").write(s)
        print("main.py: 'WP Health / PTT' butonu eklendi")
        py_compile.compile(p, doraise=True)
        print("compile OK: main.py")
