[English](README.md) | Türkçe

# Access Log Anomaly Engine

Apache/Nginx Combined Log Format dosyaları için çevrimdışı anomali tespiti. Yalnızca Python standart kütüphanesi (re, sqlite3, ipaddress, datetime, dataclasses, unittest).

## Problem ve Tasarım Gerekçesi

- **Sabit dakikalık pencere yerine kayan zaman penceresi.** Dakika sınırını aşan bir saldırı iki kovaya bölünür ve her yarı eşiğin altında kalır. Dedektör, olay zamanına (`timestamp_utc`) dayanarak her olayda biten bir pencere değerlendirir; bu yüzden bölünme sorun olmaz.
- **Dosya + satır bazlı idempotens.** Her satır `(source_id, line_number)` ile UNIQUE kısıtı ve `INSERT OR IGNORE` ile saklanır. Aynı dosya ikinci kez yüklenince hiçbir şey eklenmez; aynı saniyedeki iki ayrı satır ise korunur.
- **Sessizce düşürmek yerine karantina.** Bozuk biçimli satırlar, geçersiz IP'ler ve saat dilimi ofseti olmayan zaman damgaları satır numarası, ham satır ve nedenle birlikte `quarantined_rows` tablosuna yazılır. Yalnızca boşluktan oluşan satırlar atlanır.
- Zaman damgası saat dilimi ofseti taşımalıdır ve UTC'ye normalize edilir (`YYYY-MM-DDTHH:MM:SSZ`).

## Örnek Senaryo İzi

`198.51.100.7` IP'si 10 farklı olmayan yolu ister: 5 tanesi 12:00:55'te, 5 tanesi 12:01:05'te. Eşik 10 farklı 404 yoludur.

| Yöntem | 12:00 kovası / penceresi | 12:01 kovası / penceresi | Sonuç |
|---|---|---|---|
| Sabit dakikalık sayım | 5 | 5 | Kaçırılır (ikisinde de 5 < 10) |
| 12:01:05'te biten 60 saniyelik kayan pencere | 12:00:55 - 12:01:05 aralığını kapsar | | 10 saniyede 10 farklı yol: `PATH_ENUMERATION` |

## Tespit Kuralları ve Karantina

Varsayılanlar (IP başına, `RuleParams(window_seconds, threshold)`, `detect()` içinde değiştirilebilir):

| Kural | Koşul | Pencere | Eşik |
|---|---|---|---|
| `PATH_ENUMERATION` | 404 alan farklı yol sayısı | 60 sn | >= 10 |
| `CREDENTIAL_BRUTE_FORCE` | `/login`, `/admin`, `/wp-login.php`, `/api/auth` üzerinde 401/403 | 60 sn | >= 5 |
| `RATE_SPIKE` | toplam istek sayısı | 60 sn | > 100 |

Her `AnomalyEvent` şu alanlara sahiptir: `rule, ip, window_start_utc, window_end_utc, count, evidence` (en fazla 5 sıralı örnek yol).

Karantina nedenleri: `malformed line`, `invalid ip`, `invalid timestamp or missing timezone offset`, `malformed request`.

## Testleri ve CLI'ı Çalıştırma

```
python -m unittest discover -s tests

# bash
PYTHONPATH=src python -m log_engine examples/sample_access.log --db :memory:
# PowerShell
$env:PYTHONPATH="src"; python -m log_engine examples/sample_access.log --db :memory:
```

CLI kabul edilen satırları, atlanan tekrarları, karantinaya alınan satırları ve tespit edilen anomalileri yazdırır. Çalıştırmalar arasında veriyi korumak için `--db` olarak bir dosya yolu verin; aynı dosya tekrar çalıştırılırsa satırları atlanan tekrar olarak raporlanır.

## Mevcut Sınırlar

- Eşik aşıldığında pencere sıfırlanır; bu yüzden süren bir saldırı, her eşik katında yeni bir uyarı üretir.
- Yalnızca çevrimdışı dosya analizi yapılır; gerçek zamanlı akış işleme yoktur.
- Yalnızca deterministik kurallar kullanılır; makine öğrenmesi yoktur.
- Tespit aşamasında kayıtlar IP bazında bellekte gruplanır.
