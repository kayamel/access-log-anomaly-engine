[English](README.md) | TÃ¼rkÃ§e

# Access Log Anomaly Engine

Apache/Nginx Combined Log Format dosyalarÄ± iÃ§in Ã§evrimdÄ±ÅŸÄ± anomali tespiti. YalnÄ±zca Python standart kÃ¼tÃ¼phanesi (re, sqlite3, ipaddress, datetime, dataclasses, unittest).

## Problem ve TasarÄ±m GerekÃ§esi

- **Sabit dakikalÄ±k pencere yerine kayan zaman penceresi.** Dakika sÄ±nÄ±rÄ±nÄ± aÅŸan bir saldÄ±rÄ± iki kovaya bÃ¶lÃ¼nÃ¼r ve her yarÄ± eÅŸiÄŸin altÄ±nda kalÄ±r. DedektÃ¶r, olay zamanÄ±na (`timestamp_utc`) dayanarak her olayda biten bir pencere deÄŸerlendirir; bu yÃ¼zden bÃ¶lÃ¼nme sorun olmaz.
- **Dosya + satÄ±r bazlÄ± idempotens.** Her satÄ±r `(source_id, line_number)` ile UNIQUE kÄ±sÄ±tÄ± ve `INSERT OR IGNORE` ile saklanÄ±r. AynÄ± dosya ikinci kez yÃ¼klenince hiÃ§bir ÅŸey eklenmez; aynÄ± saniyedeki iki ayrÄ± satÄ±r ise korunur.
- **Sessizce dÃ¼ÅŸÃ¼rmek yerine karantina.** Bozuk biÃ§imli satÄ±rlar, geÃ§ersiz IP'ler ve saat dilimi ofseti olmayan zaman damgalarÄ± satÄ±r numarasÄ±, ham satÄ±r ve nedenle birlikte `quarantined_rows` tablosuna yazÄ±lÄ±r. YalnÄ±zca boÅŸluktan oluÅŸan satÄ±rlar atlanÄ±r.
- **Ä°Ã§erik tabanlÄ± source id.** CLI, dosya iÃ§eriÄŸinin SHA-256 Ã¶zetini `source_id` olarak kullanÄ±r: aynÄ± iÃ§erik farklÄ± isim veya yoldan okunursa tekrar eklenmez; aynÄ± yola yeni iÃ§erik yazÄ±lÄ±rsa eski satÄ±r numaralarÄ± yeni kayÄ±tlarÄ± atlatmaz.
- Zaman damgasÄ± saat dilimi ofseti taÅŸÄ±malÄ±dÄ±r ve UTC'ye normalize edilir (`YYYY-MM-DDTHH:MM:SSZ`).

## Ã–rnek Senaryo Ä°zi

`198.51.100.7` IP'si 10 farklÄ± olmayan yolu ister: 5 tanesi 12:00:55'te, 5 tanesi 12:01:05'te. EÅŸik 10 farklÄ± 404 yoludur.

| YÃ¶ntem | 12:00 kovasÄ± / penceresi | 12:01 kovasÄ± / penceresi | SonuÃ§ |
|---|---|---|---|
| Sabit dakikalÄ±k sayÄ±m | 5 | 5 | KaÃ§Ä±rÄ±lÄ±r (ikisinde de 5 < 10) |
| 12:01:05'te biten 60 saniyelik kayan pencere | 12:00:55 - 12:01:05 aralÄ±ÄŸÄ±nÄ± kapsar | | 10 saniyede 10 farklÄ± yol: `PATH_ENUMERATION` |

## Tespit KurallarÄ± ve Karantina

VarsayÄ±lanlar (IP baÅŸÄ±na, `RuleParams(window_seconds, threshold)`, `detect()` iÃ§inde deÄŸiÅŸtirilebilir):

| Kural | KoÅŸul | Pencere | EÅŸik |
|---|---|---|---|
| `PATH_ENUMERATION` | 404 alan farklÄ± yol sayÄ±sÄ± | 60 sn | >= 10 |
| `CREDENTIAL_BRUTE_FORCE` | `/login`, `/admin`, `/wp-login.php`, `/api/auth` Ã¼zerinde 401/403 | 60 sn | >= 5 |
| `RATE_SPIKE` | toplam istek sayÄ±sÄ± | 60 sn | > 100 |

`PATH_ENUMERATION`, benzersiz yollarÄ± sayarken ve kanÄ±t listelerken sorgu parametresini ayÄ±rÄ±r (`/urun?page=1` ve `/urun?page=2` tek yol olan `/urun` sayÄ±lÄ±r); ham path veritabanÄ±nda korunur. AynÄ± yola tekrarlanan istekler `RATE_SPIKE` kapsamÄ±nda deÄŸerlendirilir.

Her `AnomalyEvent` ÅŸu alanlara sahiptir: `rule, ip, window_start_utc, window_end_utc, count, evidence` (en fazla 5 sÄ±ralÄ± Ã¶rnek yol).

Karantina nedenleri: `malformed line`, `invalid ip`, `invalid timestamp or missing timezone offset`, `malformed request`.

## Testleri ve CLI'Ä± Ã‡alÄ±ÅŸtÄ±rma

```
python -m unittest discover -s tests

# bash
PYTHONPATH=src python -m log_engine examples/sample_access.log --db run.db
# PowerShell
$env:PYTHONPATH="src"; python -m log_engine examples/sample_access.log --db run.db
```

Ä°lk Ã§alÄ±ÅŸtÄ±rma:

```
valid: 17, inserted: 17, duplicates: 0, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

AynÄ± veritabanÄ±na ikinci Ã§alÄ±ÅŸtÄ±rma (idempotent):

```
valid: 17, inserted: 0, duplicates: 17, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

`--db` varsayÄ±lanÄ± `:memory:`'dir; Ã§alÄ±ÅŸtÄ±rmalar arasÄ±nda veriyi korumak iÃ§in dosya yolu verin.

Testlerin kapsadÄ±ÄŸÄ± temel senaryolar:

- dakika sÄ±nÄ±rÄ±nÄ± aÅŸan kayan pencere (12:00:55'te 5 + 12:01:05'te 5 istek) ve olaylar tam bir pencere uzaklÄ±ktaysa eÅŸleÅŸme olmamasÄ±
- karÄ±ÅŸÄ±k sÄ±ralÄ± girdide aynÄ± uyarÄ±larÄ±n Ã¼retilmesi
- saat dilimi ofsetlerinin UTC'ye normalize edilmesi
- brute-force ve rate spike kurallarÄ± (rate spike iÃ§in "aÅŸma" eÅŸiÄŸi dahil)
- bozuk satÄ±r, geÃ§ersiz IP ve eksik saat dilimi karantinasÄ±; boÅŸ satÄ±rlarÄ±n atlanmasÄ±
- idempotent tekrar yÃ¼kleme, aynÄ± saniyedeki satÄ±rlarÄ±n korunmasÄ±, store -> detect uÃ§tan uca akÄ±ÅŸÄ±
- `PATH_ENUMERATION` iÃ§in sorgu parametrelerinin tek yola indirgenmesi
- CLI: aynÄ± iÃ§erik iki farklÄ± dosya adÄ±yla eklenince yeni kayÄ±t olmamasÄ±; aynÄ± yola yeni iÃ§erik yazÄ±lÄ±nca tÃ¼m yeni satÄ±rlarÄ±n eklenmesi

## Mevcut SÄ±nÄ±rlar

- EÅŸik aÅŸÄ±ldÄ±ÄŸÄ±nda pencere sÄ±fÄ±rlanÄ±r; bu yÃ¼zden sÃ¼ren bir saldÄ±rÄ±, her eÅŸik katÄ±nda yeni bir uyarÄ± Ã¼retir.
- YalnÄ±zca Ã§evrimdÄ±ÅŸÄ± dosya analizi yapÄ±lÄ±r; gerÃ§ek zamanlÄ± akÄ±ÅŸ iÅŸleme yoktur.
- YalnÄ±zca deterministik kurallar kullanÄ±lÄ±r; makine Ã¶ÄŸrenmesi yoktur.
- Tespit aÅŸamasÄ±nda kayÄ±tlar IP bazÄ±nda bellekte gruplanÄ±r.
- `RATE_SPIKE` eÅŸiÄŸi sabittir; IP bazlÄ± dinamik baseline yoktur.
- Bellek iÃ§i IP gruplamasÄ±, bÃ¼yÃ¼k veri setlerinde `(ip, timestamp_utc)` indeksi Ã¼zerinde SQL aralÄ±k sorgularÄ±na taÅŸÄ±nabilir.
- Dosya iÃ§eriÄŸinin SHA-256 Ã¶zeti tamamlanmÄ±ÅŸ statik log dosyalarÄ± iÃ§indir; aynÄ± dosyaya sonradan satÄ±r eklenirse (append-only bÃ¼yÃ¼me) Ã¶zet deÄŸiÅŸir ve dosya yeni bir kaynak olarak iÅŸlenir.
- `PATH_ENUMERATION` yalnÄ±zca sorgu parametresi (`?`) Ã¶ncesi URL yolunu sayar; aynÄ± yola farklÄ± sorgu parametreleriyle yapÄ±lan taramalar `RATE_SPIKE` kuralÄ±na dÃ¼ÅŸer.
