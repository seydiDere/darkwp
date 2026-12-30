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

## Kullanım örnekleri (yeni bayraklar)
```bash
# Tarayıcı (Playwright + Termux chromium) acik tam tarama
python darkwp.py -u https://hedef --browser

# Sifre denemesi: 100k listeyle, 1.000.000 deneme butcesi, spray sirasi
python darkwp.py -u https://hedef --cred-max 1000000 --cred-batch 50 --cred-order spray

# Sadece WP kimlik odakli profilli tarama (wpscan kullanici + XML-RPC multicall)
python engines.py run wpcred -u https://hedef

# wpscan ince ayar (ortam degiskenleri)
DARKWP_NO_WPSCAN=1                 # wpscan'i tamamen atla
DARKWP_WPSCAN_ENUM="u"            # sadece kullanici enumerasyonu
DARKWP_WPSCAN_TOKEN="xxx"         # wpscan API token (eklenti CVE verisi)
DARKWP_NO_SQLMAP=1                # sqlmap'i atla
DARKWP_CRED_ORDER=user            # eski kullanici-bazli deneme sirasi
```

## 6) httpx entegrasyonu (ToolAgent)
- `ToolAgent.httpx()`: hedef + subdomain'leri `httpx -json` ile problar; canlı host'ları ve
  teknolojileri toplar (`bus.data["alive"]`, `bus.data["tech"]`), `DARKWP_NO_HTTPX=1` ile kapatılır.
- Yardımcı: `_httpx_parse()` (JSON satırlarını dict'e çevirir).

## 7) dalfox (XSS) entegrasyonu
- dalfox v3.4.0 (aarch64-musl) kuruldu; `ToolAgent.dalfox()` aday noktalarda `dalfox scan -f jsonl -S` çalıştırır,
  bulguları `dalfox XSS` (High, kesin) olarak yazar. `DARKWP_NO_DALFOX=1` ile kapatılır.
- Yardımcı: `_dalfox_parse()` (jsonl → bulgu satırları, meta satırını eler).

## Artex'ten çıkarılan ilham → sonraki adım fikirleri (v26 adayları)
- **Çift grafik geometrisi**: asset-graph (global truth) + exploration-graph (goal→intent→fact→finding→hint 血缘).
  DarkWP'de attack_graph/PTT/coverage benzeri var; intent/fact/finding arasında typed edge'ler eklenebilir.
- **Intent/frontier kuyruğu**: event-driven planner + claimNext; her worker tek intent.
  DarkWP'de Supervisor ajan döngüsü var; intent kuyruğu+retry/atlanan intent raporu ile ayrıklaştırılabilir.
- **worker-trace paylaşımı**: bir ajanın gözlemini (ör. bir header/param) diğerleri arayabilsin
  → DarkWP'de `bus.share/shared` üstüne `search_traces(q)` eklenebilir.
- **paylaşılan todolist + bağımlılık**: zincir adımlarını seri kuyruğa al, önkoşul fact gelince sıradakini çalıştır.
- **开箱即用的 skill/markdown talimatları** (DarkWP tarafında "playbook" dosyaları) → ajanlar okur, öntanımlı akışlar kısıtlanır.
