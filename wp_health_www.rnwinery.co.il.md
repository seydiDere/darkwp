# WP Health - www.rnwinery.co.il

- Hedef: `https://www.rnwinery.co.il`
- Tarih: 2026-12-30T10:36:57
- Kontroller: **5/13 OK** | Hata: **22** | WP bulgusu: **13**
- WP: version=? | plugin=0

## Kontroller

| Kontrol | Durum | Kod | Sure | Detay |
|---|---|---|---|---|
| wp-json | OK | 200 | 7499ms | namespaces=27 routes=757 |
| wp-login.php | FAIL | 0 | 25018ms | yanit yok (butce/timeout/aglama hatasi) |
| readme.html | FAIL | 404 | 4720ms | versiyon bulunamadi |
| wp users | OK | 200 | 3784ms | 5 kullanici: david-rnwinery, managerseo, noa-rnwinery, rnwinerymanager, sitemanagerachordrnwinery |
| xmlrpc.php | FAIL | 0 | 22596ms | yanit yok (butce/timeout/aglama hatasi) |
| wp-admin | FAIL | 0 | 25291ms | yanit yok (butce/timeout/aglama hatasi) |
| author=1 | FAIL | 200 | 5867ms | HTTP 200 |
| feed generator | OK | 200 | 5812ms | versiyon=6.6.2 |
| sitemap | OK | 200 | 19795ms | /sitemap_index.xml |
| debug.log | OK | 200 | 21893ms | 582 byte |
| uploads listing | FAIL | 403 | 4301ms | HTTP 403 |
| plugins listing | FAIL | 200 | 8943ms | HTTP 200 |
| wp-config yedek | FAIL | 403 | 15075ms | HTTP 403 |

## Fazlar

| Faz | Durum | Sure | Hata |
|---|---|---|---|
| discover | OK | 875.07s |  |
| exploit_all | OK | 1471.73s |  |

## Hatalar

- `2026-12-30T09:52:02` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /wp-content/uploads/wc-logs/?item=dwp0c5ce1 (Caused by ProtocolError('Connection aborted.', ConnectionResetErro
- `2026-12-30T09:52:36` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /unique-sitemap.xml?file=dwp41cb11 (Caused by ProtocolError('Connection aborted.', ConnectionResetError(104, 'C
- `2026-12-30T09:53:22` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /wp-content/uploads/woocommerce_uploads/ (Caused by ProtocolError('Connection aborted.', ConnectionResetError(1
- `2026-12-30T09:55:53` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /product-sitemap.xml?s=1 (Caused by ReadTimeoutError("HTTPSConnectionPool(host='www.rnwinery.co.il', port=443):
- `2026-12-30T10:05:44` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /wp-admin/admin-ajax.php.save (Caused by ProtocolError('Connection aborted.', ConnectionResetError(104, 'Connec
- `2026-12-30T10:16:34` **requests** (ConnectionError): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Max retries exceeded with url: /product-sitemap.xml?s=..%2F..%2F..%2F..%2Fetc%2Fpasswd (Caused by ProtocolError('Connection aborted.', Connect
- `2026-12-30T10:30:14` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=12)
- `2026-12-30T10:32:54` **requests** (ReadTimeout): HTTPSConnectionPool(host='api.wordpress.org', port=443): Read timed out. (read timeout=12)
- `2026-12-30T10:33:10` **urllib** (TimeoutError): The read operation timed out
- `2026-12-30T10:33:29` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:33:42` **urllib** (TimeoutError): The read operation timed out
- `2026-12-30T10:34:02` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:34:13` **urllib** (TimeoutError): The read operation timed out
- `2026-12-30T10:34:27` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:34:39` **urllib** (TimeoutError): The read operation timed out
- `2026-12-30T10:35:09` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:35:31` **urllib** (TimeoutError): The read operation timed out
- `2026-12-30T10:35:43` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:36:08` **requests** (ReadTimeout): HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
- `2026-12-30T10:36:32` **urllib** (URLError): <urlopen error Tunnel connection failed: 502 Bad Gateway>

## Log uyarilari (son 20)

-   [!] paramdeep @ https://www.rnwinery.co.il/product-sitemap.xml sizilamadi -> sonraki
-   [!] paramdeep @ https://www.rnwinery.co.il/product-sitemap.xml sizilamadi -> sonraki
-   [!] paramdeep @ https://www.rnwinery.co.il/product-sitemap.xml sizilamadi -> sonraki
-   [!] paramdeep @ https://www.rnwinery.co.il/product-sitemap.xml sizilamadi -> sonraki
-   [!] paramdeep @ https://www.rnwinery.co.il/product-sitemap.xml sizilamadi -> sonraki
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=12)
-   [HATA:requests] HTTPSConnectionPool(host='api.wordpress.org', port=443): Read timed out. (read timeout=12)
-   [HATA:urllib] The read operation timed out
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
-   [HATA:urllib] The read operation timed out
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
-   [HATA:urllib] The read operation timed out
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
-   [HATA:urllib] The read operation timed out
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
-   [HATA:urllib] The read operation timed out
-   [HATA:requests] HTTPSConnectionPool(host='www.rnwinery.co.il', port=443): Read timed out. (read timeout=10)
-   [adapt] ardisik hata -> yavasliyor (min_interval=0.80s)
-   [HATA:urllib] onceki hata 1 kez daha tekrarlandi
-   [HATA:urllib] <urlopen error Tunnel connection failed: 502 Bad Gateway>

