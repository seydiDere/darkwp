# DarkWP v25 — Değişiklik Günlüğü (30 Aralık 2026)

Bu turda DarkWP'nin Termux'ta çalışmasını engelleyen tarayıcı/araç eksikleri kapatıldı,
dış araç entegrasyonu ve şifre denemesi güçlendirildi.

## 1) Tarayıcı motoru (Playwright + Termux Chromium)
- `darkwp.py` → `BrowserEngine`: Playwright artık Termux'ta çalışır.
  - Yeni yardımcılar: `_dwp_find_chromium()` ve `_dwp_prep_playwright_env()`.
  - `PLAYWRIGHT_NODEJS_PATH` otomatik ayarlanır (node yolu).
  - `NODE_OPTIONS=--require ~/pwfix.cjs` otomatik eklenir (Playwright'in
    "Unsupported platform: android" hatasını çözer → node'a `platform=linux` dedirtir).
  - `chromium.launch(..., executable_path=<termux chromium>)` — sistem chromium'u bulunursa
    otomatik kullanılır. `DARKWP_CHROMIUM` ile elle de verilebilir.
  - `--no-sandbox`, `--disable-gpu`, `--disable-dev-shm-usage` varsayılan argümanlar.
- Doğrulandı: `BrowserEngine.kind == "playwright"`, `_pw_page("https://example.com")`
  `Example Domain` döndürüyor; uçtan uca taramada log `[browser] playwright` görüldü.

## 2) Dış araç entegrasyonu (ToolAgent)
- `ToolAgent.discover()` artık: `subfinder → wpscan → nuclei → sqlmap`.
- `ToolAgent.wpscan()`: `wpscan --format json` çalıştırır, çıktıyı `wpscan_<host>.json`'a yazar,
  çekirdek sürümü + eklenti/tema CVE'lerini bulguya döker, kullanıcıları `bus.data["wp_users"]`'a
  besler (WPWeakCredAgent ile paylaşılır).
- `ToolAgent.sqlmap()`: ilk 2 aday noktada `sqlmap --batch --smart --level 1 --risk 1` çalıştırır,
  doğrulanan SQLi'yi `exploited=True, confidence="kesin"` bulgusu olarak yazar.
  `DARKWP_NO_SQLMAP=1` ile kapatılabilir.
- `do_scan` "tool" ajanını atlama koşulu artık wpscan/sqlmap'i de hesaba katar.

## 3) Şifre denemesi (WPWeakCredAgent / tier36)
- `_passwords()`: site-özel tahminler + geniş listeler yükler.
  - `wordlists/wp_weak.txt`, `wordlists/10k-most-common.txt`, `wordlists/10-million-top100000.txt`
  - `DARKWP_CRED_WORDLIST` artık virgülle birden çok dosya kabul eder.
  - Toplam erişilebilir liste ~100.210 şifre.
- `_mc_results()`: `system.multicall` yanıtını XML olarak parse eder; başarılı satırı
  doğrudan bulur (her aday için ekstra tek-tek doğrulama isteği atılmaz).
- `_build_attempts()`: yeni varsayılan **spray** sırası (en olası şifreler tüm kullanıcılara).
  `DARKWP_CRED_ORDER=user` ile eski davranış (kullanıcı-bazlı) seçilebilir.

## 4) CLI
- Yeni argümanlar: `--cred-max`, `--cred-batch`, `--cred-wordlist`, `--cred-order {spray,user}`.
  Bunlar `DARKWP_CRED_*` ortam değişkenlerine eşlenir.
- Sürüm etiketleri v21.0 → v25.0 (banner + rapor başlığı + argparse açıklaması).

## 5) Testler
- Yeni `tests/test_v25.py`: wpscan→finding dönüşümü, BrowserEngine, Playwright env yardımcıları,
  multicall XML parse, kelime listesi yükleme, deneme sırası.
- Test sayısı 18 → 21 (hepsi PASS). `--selftest` 5/5 PASS, `audit_all.py` → 0 sorun.

## Kurulan ortam (Termux, bu makinede)
- node v26.15.1 / npm 12.2.3, python `playwright`, `chromium` 159 (x11-repo).
- `sqlmap` 1.10.12, `wpscan` 4.2.1 (ruby 4.0.10).
- Önceden var: nuclei, nmap, ffuf, curl, python.

## Bilinen sınırlar / sonraki adım notları
- `difficulty`: wpscan API token yoksa eklenti CVE'leri sınırlı görünebilir (ücretsiz token eklenebilir).
- Wordlist 100k'dır; 1.000.000 deneme için `--cred-max 1000000` + birden çok kullanıcı/şifre
  kombinasyonu gerekir (5 kullanıcı × 100k = 500k). Daha büyük liste (1M) eklenebilir.
