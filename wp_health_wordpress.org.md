# WP Health - wordpress.org

- Hedef: `https://wordpress.org/news/`
- Tarih: 2026-12-29T11:31:53
- Kontroller: **7/13 OK** | Hata: **0** | WP bulgusu: **0**
- WP: version=? | plugin=0

## Kontroller

| Kontrol | Durum | Kod | Sure | Detay |
|---|---|---|---|---|
| wp-json | OK | 200 | 1157ms | namespaces=27 routes=625 |
| wp-login.php | OK | 200 | 1291ms | login formu |
| readme.html | FAIL | 404 | 862ms | versiyon bulunamadi |
| wp users | OK | 200 | 850ms | 12 kullanici: adamwood, annezazu, debdesign, gomp, grierson, joen, lancewillett, markoserb, poliuk, ryelle, wordpressdot |
| xmlrpc.php | OK | 200 | 612ms | 79 metot / system.multicall,pingback.ping,wp.getUsersBlogs,wp.uploadFile |
| wp-admin | OK | 302 | 804ms | login redirect (SSO olabilir): https://login.wordpress.org/?redirect_to=https%3A%2F%2Fwordpress.org%2Fwp-admin%2F&locale |
| author=1 | FAIL | 404 | 959ms | HTTP 404 |
| feed generator | OK | 200 | 1181ms | versiyon=7.3-alpha-66150 |
| sitemap | OK | 200 | 939ms | /wp-sitemap.xml |
| debug.log | FAIL | 404 | 869ms | HTTP 404 |
| uploads listing | FAIL | 404 | 704ms | HTTP 404 |
| plugins listing | FAIL | 403 | 12150ms | HTTP 403 |
| wp-config yedek | FAIL | 434 | 1796ms | HTTP 434 |

