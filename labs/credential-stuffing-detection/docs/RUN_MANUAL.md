# Çalıştırma Manuali — credential-stuffing-detection

Lab'ı Labtainers VM'inde baştan sona çalıştırmak için adım adım kılavuz.
(Konteyner tabanı Python 3.5 — kod buna uyumludur.)

Akış: **startup → normal trafik → saldırı → tespit → savunma → doğrulama**
Senin elle yaptığın: trafiği başlatmak + sonunda değerlendirmek. Tespit ve
savunma otomatiktir.

---

## 0. Kurulum (sadece ilk sefer / kod değişince)

VM host terminalinde:

```bash
stoplab
rm -rf ~/labtainer/trunk/labs/credential-stuffing-detection
tar -xzf ~/credential-stuffing-detection.tar.gz -C ~/labtainer/trunk/labs
rebuild credential-stuffing-detection
```

`rebuild` 4 konteyneri kurar ve servisleri (app.py, detector.py, mitigate.py
+ ship/recv scriptleri) açılışta **otomatik** başlatır.

Zaten kuruluysa ve sadece yeniden başlatacaksan:

```bash
labtainer credential-stuffing-detection
```

> Terminal pencereleri açılmazsa (DISPLAY hatası), konteynerlere elle gir:
> ```bash
> docker ps --format '{{.Names}}'     # isimleri gör
> ```

---

## 1. Dört konteynere gir (dört ayrı terminal)

Her biri için host terminalinde ayrı bir sekme/pencere aç:

```bash
# monitor  (tespit + savunma + skorlama)
docker exec -it -u ubuntu credential-stuffing-detection.monitor.student bash

# web-auth (login servisi)
docker exec -it -u ubuntu credential-stuffing-detection.web-auth.student bash

# benign-gen (meşru trafik)
docker exec -it -u ubuntu credential-stuffing-detection.benign-gen.student bash

# attacker (saldırı)
docker exec -it -u ubuntu credential-stuffing-detection.attacker.student bash
```

Her konteynere girince:

```bash
cd /home/ubuntu
```

---

## 2. Servisler ayakta mı? (monitor + web-auth)

Trafiğe başlamadan önce otomatik servislerin sağlıklı olduğunu doğrula.

**monitor** konteynerinde:
```bash
ps aux | grep -E 'detector|mitigate' | grep -v grep     # iki satır çıkmalı
cat detector.out                                        # "watching..." demeli, hata olmamalı
```

**web-auth** konteynerinde:
```bash
cat app.out                                             # "listening on ..." demeli
```

Hata görürsen → bölüm "Sorun giderme".

---

## 3. İzlemeyi başlat (monitor)

monitor konteynerinde alarm ve blok hareketlerini canlı izle:

```bash
tail -f /home/ubuntu/alerts.log
```

(İstersen ikinci bir monitor terminalinde:)
```bash
tail -f /home/ubuntu/mitigate_actions.log
```

Bu pencereleri açık bırak.

---

## 4. Normal trafiği başlat (benign-gen)

benign-gen konteynerinde:
```bash
cd /home/ubuntu
./run_benign.sh
```
Meşru kullanıcılar login olmaya başlar. Her kullanıcı kendi tek IP'sinden →
hesap başına kaynak fan-out = 1. Bu yüzden dedektör bunları asla yanlış
alarmla işaretlemez.

---

## 5. Saldırıyı başlat (attacker)

Benign hâlâ çalışırken, attacker konteynerinde:
```bash
cd /home/ubuntu
./run_attack.sh
```
15 gerçek kaynak IP'den dağıtık credential-stuffing. Her IP tek tek per-IP
eşiğin altında kalır, ama her hedef hesap birçok IP'den vurulur → yüksek
fan-out.

> **Zamanlama:** `run_attack.sh` low-and-slow olduğu için birkaç dakika sürer.
> Bitmesini BEKLE. Bitince terminalde `[attacker] done` benzeri bir çıktı
> göreceksin.

### Ne görmelisin (monitor'daki alerts.log)
- `account_aware` → hedeflenen hesaplarda alarm veriyor ✔ (saldırıyı yakalar)
- `naive_ip` → dağıtık saldırıyı büyük ölçüde kaçırıyor ✘ (bu tam da olay)
- mitigate_actions.log → saldırgan IP'leri bloklanıyor; web-auth onlara 429
  dönmeye başlıyor; meşru kullanıcılar çalışmaya devam ediyor

---

## 6. Değerlendir (monitor)

Saldırı (ve mümkünse benign) bittikten sonra, monitor konteynerinde:

```bash
cd /home/ubuntu
python3 analyze.py            # grafik için: python3 analyze.py --plot
cat assessment_summary.txt
```

`analyze.py` ground-truth etiketini okumaya izinli TEK script'tir; iki politikayı
da gerçeğe karşı skorlar: precision, recall, F1, tespit gecikmesi, mitigasyon
etkisi (bloklanan saldırgan IP'leri, korunan meşru trafik). `--plot` ayrıca
`timeline.png` üretir.

---

## 7. Hedefleri kontrol et

monitor konteynerinde:
```bash
checkwork
```
Hangi lab hedeflerini karşıladığını raporlar. Eğitmen notu için host'ta:
```bash
gradelab credential-stuffing-detection
```

---

## 8. Yeniden çalıştırma (temiz tekrar)

Aynı lab'ı tekrar çalıştıracaksan, önceki çalışmadan kalan üretilmiş logları
temizle — yoksa sonuçlar karışır. **monitor** ve **web-auth** konteynerlerinde:

```bash
cd /home/ubuntu
rm -f attempts.log alerts.log blocklist.json mitigate_actions.log assessment_summary.txt timeline.png
```
> `accounts.json` ve `credentials.json`'a DOKUNMA — bunlar konfigürasyon
> (gerçek kullanıcılar / saldırganın sızdırılmış listesi), üretilmiş çıktı değil.

Sonra en temizi: `stoplab` + tekrar `labtainer credential-stuffing-detection`
(servisler açılışta logları sıfırdan yaratır).

---

## Sorun giderme

- **alerts.log boş:** Trafik akmadıysa boş olması normal — önce
  `run_benign.sh` / `run_attack.sh` çalıştır. Trafik aktığı hâlde boşsa:
  detector ayakta mı bak (`ps aux | grep detector`).
- **Servis açılışta çökmüş (`*.out` dosyasında Traceback):** Python sürüm/
  sözdizimi hatası → kodu düzeltip `rebuild`.
- **Hiç alarm yok ama kod doğru:** detector trafikten SONRA başlatılmış
  olabilir (dosyayı sonundan takip eder). Boot scriptleri logları önceden boş
  yaratır; yine de sorun olursa `./run_detector.sh` ile trafikten ÖNCE başlat.
- **Saldırgan IP'leri bloklanmıyor:** `account_aware` alarmları `source_ips`
  taşımalı ve kaynaklar ≥2 hesaba yayılmış olmalı (mitigasyon eşiği).
- **Terminal pencereleri açılmıyor (DISPLAY None):** `labtainer`'ı VM'in
  grafik masaüstündeki bir terminalden çalıştır, ya da konteynerlere
  `docker exec` ile gir (bölüm 1).
