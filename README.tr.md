[English](README.md) | Türkçe

# Access Log Anomaly Engine

Apache/Nginx Combined Log Format dosyaları için çevrimdışı anomali tespiti. Yalnızca Python standart kütüphanesi (re, sqlite3, ipaddress, datetime, dataclasses, unittest).

## Problem ve Tasarım Gerekçesi

- **Sabit dakikalık pencere yerine kayan zaman penceresi.** Dakika sınırını aşan bir saldırı iki kovaya bölünür ve her yarı eşiğin altında kalır. Dedektör, olay zamanına (`timestamp_utc`) dayanarak her olayda biten bir pencere değerlendirir; bu yüzden bölünme sorun olmaz.
- **Dosya + satır bazlı idempotens.** Her satır `(source_id, line_number)` ile UNIQUE kısıtı ve `INSERT OR IGNORE` ile saklanır. Aynı dosya ikinci kez yüklenince hiçbir şey eklenmez; aynı saniyedeki iki ayrı satır ise korunur.
- **Sessizce düşürmek yerine karantina.** Bozuk biçimli satırlar, geçersiz IP'ler ve saat dilimi ofseti olmayan zaman damgaları satır numarası, ham satır ve nedenle birlikte `quarantined_rows` tablosuna yazılır. Yalnızca boşluktan oluşan satırlar atlanır.
- **İçerik tabanlı source id.** CLI, dosya içeriğinin SHA-256 özetini `source_id` olarak kullanır: aynı içerik farklı isim veya yoldan okunursa tekrar eklenmez; aynı yola yeni içerik yazılırsa eski satır numaraları yeni kayıtları atlatmaz.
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

`PATH_ENUMERATION`, benzersiz yolları sayarken ve kanıt listelerken sorgu parametresini ayırır (`/urun?page=1` ve `/urun?page=2` tek yol olan `/urun` sayılır); ham path veritabanında korunur. Aynı yola tekrarlanan istekler `RATE_SPIKE` kapsamında değerlendirilir.

Her `AnomalyEvent` şu alanlara sahiptir: `rule, ip, window_start_utc, window_end_utc, count, evidence` (en fazla 5 sıralı örnek yol).

Karantina nedenleri: `malformed line`, `invalid ip`, `invalid timestamp or missing timezone offset`, `malformed request`.

## Testleri ve CLI'ı Çalıştırma

```
python -m unittest discover -s tests

# bash
PYTHONPATH=src python -m log_engine examples/sample_access.log --db run.db
# PowerShell
$env:PYTHONPATH="src"; python -m log_engine examples/sample_access.log --db run.db
```

İlk çalıştırma:

```
valid: 17, inserted: 17, duplicates: 0, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

Aynı veritabanına ikinci çalıştırma (idempotent):

```
valid: 17, inserted: 0, duplicates: 17, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

`--db` varsayılanı `:memory:`'dir; çalıştırmalar arasında veriyi korumak için dosya yolu verin.

Testlerin kapsadığı temel senaryolar:

- dakika sınırını aşan kayan pencere (12:00:55'te 5 + 12:01:05'te 5 istek) ve olaylar tam bir pencere uzaklıktaysa eşleşme olmaması
- karışık sıralı girdide aynı uyarıların üretilmesi
- saat dilimi ofsetlerinin UTC'ye normalize edilmesi
- brute-force ve rate spike kuralları (rate spike için "aşma" eşiği dahil)
- bozuk satır, geçersiz IP ve eksik saat dilimi karantinası; boş satırların atlanması
- idempotent tekrar yükleme, aynı saniyedeki satırların korunması, store -> detect uçtan uca akışı
- `PATH_ENUMERATION` için sorgu parametrelerinin tek yola indirgenmesi
- CLI: aynı içerik iki farklı dosya adıyla eklenince yeni kayıt olmaması; aynı yola yeni içerik yazılınca tüm yeni satırların eklenmesi

## Mevcut Sınırlar

- Eşik aşıldığında pencere sıfırlanır; bu yüzden süren bir saldırı, her eşik katında yeni bir uyarı üretir.
- Yalnızca çevrimdışı dosya analizi yapılır; gerçek zamanlı akış işleme yoktur.
- Yalnızca deterministik kurallar kullanılır; makine öğrenmesi yoktur.
- Tespit aşamasında kayıtlar IP bazında bellekte gruplanır.
- `RATE_SPIKE` eşiği sabittir; IP bazlı dinamik baseline yoktur.
- Bellek içi IP gruplaması, büyük veri setlerinde `(ip, timestamp_utc)` indeksi üzerinde SQL aralık sorgularına taşınabilir.
- Dosya içeriğinin SHA-256 özeti tamamlanmış statik log dosyaları içindir; aynı dosyaya sonradan satır eklenirse (append-only büyüme) özet değişir ve dosya yeni bir kaynak olarak işlenir.
- `PATH_ENUMERATION` yalnızca sorgu parametresi (`?`) öncesi URL yolunu sayar; aynı yola farklı sorgu parametreleriyle yapılan taramalar `RATE_SPIKE` kuralına düşer.
