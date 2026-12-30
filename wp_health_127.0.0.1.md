# WP Health - 127.0.0.1

- Hedef: `http://127.0.0.1:8123`
- Tarih: 2026-12-30T18:17:12
- Kontroller: **0/13 OK** | Hata: **2** | WP bulgusu: **0**
- WP: version=? | plugin=0

## Kontroller

| Kontrol | Durum | Kod | Sure | Detay |
|---|---|---|---|---|
| wp-json | FAIL | 404 | 13ms | HTTP 404 |
| wp-login.php | FAIL | 404 | 9ms | HTTP 404 |
| readme.html | FAIL | 404 | 20ms | versiyon bulunamadi |
| wp users | FAIL | 404 | 20ms | HTTP 404 |
| xmlrpc.php | FAIL | 501 | 19ms | HTTP 501 |
| wp-admin | FAIL | 404 | 20ms | HTTP 404 |
| author=1 | FAIL | 200 | 26ms | HTTP 200 |
| feed generator | FAIL | 404 | 14ms | generator yok |
| sitemap | FAIL | 404 | 19ms | HTTP 404 |
| debug.log | FAIL | 404 | 19ms | HTTP 404 |
| uploads listing | FAIL | 404 | 19ms | HTTP 404 |
| plugins listing | FAIL | 404 | 21ms | HTTP 404 |
| wp-config yedek | FAIL | 404 | 20ms | HTTP 404 |

## Fazlar

| Faz | Durum | Sure | Hata |
|---|---|---|---|
| discover | OK | 115.37s |  |
| exploit_all | OK | 0.08s |  |

## Hatalar

- `2026-12-30T18:16:45` **requests** (ReadTimeout): HTTPSConnectionPool(host='index.commoncrawl.org', port=443): Read timed out. (read timeout=25)
- `2026-12-30T18:17:10` **urllib** (TimeoutError): The read operation timed out

## Log uyarilari (son 20)

-   [~] sure butcesi doldu -> SubdomainAgent atlandi
-   [~] sure butcesi doldu -> TakeoverAgent atlandi
-   [~] sure butcesi doldu -> FileAgent atlandi
-   [~] sure butcesi doldu -> WPAgent atlandi
-   [log4shell] local HTTP OOB ile LDAP callback alinamaz -> atlandi (--interactsh gerekli)
-   [HATA:requests] HTTPSConnectionPool(host='index.commoncrawl.org', port=443): Read timed out. (read timeout=25)
-   [HATA:urllib] The read operation timed out
-  [soft404] soft=False len=460 status=404 title='Error response'
-   [!] template @ http://127.0.0.1:8123 sizilamadi -> sonraki
-   [!] template @ http://127.0.0.1:8123 sizilamadi -> sonraki
-   [!] template @ http://127.0.0.1:8123 sizilamadi -> sonraki
-   [!] template @ http://127.0.0.1:8123 sizilamadi -> sonraki

