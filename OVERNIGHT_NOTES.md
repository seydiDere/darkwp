# OVERNIGHT NOTES — 30 Aralık 2026 gece koşusu

## Çalışan işler
- `~/darkwp/overnight_cred.py` (PID var, 01:07'de başladı)
  - ROUND 1/2/3: rnwinery gizli login `/rnwinerymanager/` üzerinden 8 kullanıcı × 49 şifre (kalan 330 deneme)
  - Log: `~/darkwp/overnight.log`
  - Başarı: `~/darkwp/overnight_creds.json` + `overnight_result.json`
- (bitti) nuclei-templates indirildi: ~/nuclei-templates (9928 yaml, 55 MB)

## Kurulan araçlar ($PREFIX/bin)
- nuclei v3.11.1 (binary'de faccessat2 439→48 patch; DNS/CA için proot wrapper: /data/data/com.termux/files/usr/bin/nuclei)
- httpx v1.13.1
- subfinder v2.17.0
- ffuf v2.3.0

## Yapılan düzeltmeler
- agents/tier36.py: login URL keşfi (login_forms / links / form action / DARKWP_LOGIN_PATH env)
- engines.py: AGENTS listesine WPWeakCredAgent, WPShellAgent eklendi (audit 0 sorun)
- eski takılı darkwp.py (PID 7389) kill edildi

## Notlar (ARTEX görev #2 rnwinery)
- WP 6.6.2, login /rnwinerymanager/ (WPS Hide Login), wp-login.php 404, xmlrpc.php 404
- kullanıcılar: sitemanagerachordrnwinery (1, admin), rnwinerymanager (2), managerseo (3), david-rnwinery (278), noa-rnwinery (448)
- JetWooBuilder 2.1.14 unauth export ÇALIŞTI (CVE-2025-39449) — 20+ şablon json (i65 exp_*.json)
- 100 login denemesi (ARTEX i41) hepsi WRONG_PWD
- Aday: CVE-2026-87902 (WP 6.6.2 pagename LFI, CVSS4 9.2), debug.log public (Plesk path leak)

## Sabah bakılacaklar
1. tail -n 30 ~/darkwp/overnight.log
2. ls -l ~/darkwp/overnight_creds.json
3. (varsa) cred ile wp-login doğrula -> admin erişim kanıtı
