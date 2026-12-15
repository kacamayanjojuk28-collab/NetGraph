# NetGraph

**NetGraph**, Bilgisayar Ağları ve Güvenliği (YOB451) dersi kapsamında geliştirilmiş; **graf tabanlı ağ dayanıklılık analizi**, **Jenkins otomasyonu**, **gerçek Linux çekirdeği `tc` (HTB) + `iperf3` bant genişliği ölçümü/iyileştirmesi**, **otomatik rollback** ve **ACL güvenlik doğrulama kapısını** tek bir kontrol paneli altında birleştiren ağ otomasyon platformudur.

## Temel Özellikler

- **Tek Çatı Mimari (`compose.yaml`):** 9 konteynerli bütünleşik Docker yığını (`MySQL 8.4`, `GLPI`, `Jenkins`, `core-router` HTB yönlendiricisi, 4 departman istemcisi ve `lab-servers`).
- **Gerçek Bant Genişliği Ölçümü ve Otomatik İyileştirme:** Departman bazlı çoklu `iperf3` TCP ölçümü, Linux çekirdeği `sch_htb` sayaç penceresinden (`delta_bytes`) kullanım hesabı, graf tabanlı ortak hat (`CORE–N31`) kapasite analizi ve güvenli QoS iyileştirmesi.
- **7 Aşamalı Jenkins Pipeline (`NetGraph-Policy`):** `MEASURE → ANALYZE → BACKUP → OPTIMIZE → VALIDATE → COMMIT / ROLLBACK → REPORT` + 30 dakikalık periyodik cron tetikleyicisi (`H/30 * * * *`).
- **Otomatik Rollback ve Yeniden Başlatma Kalıcılığı:** Performans düşüşü, okuma hatası veya ACL ihlali durumunda otomatik geri alma (`ROLLBACK_VERIFIED`), kalıcı router journal volume'u (`qos_state`), token izolasyonu (`lab.token` / `probe.token`) ve kilitlemeli `RECOVERY_REQUIRED` koruması.
- **ACL Doğrulama Kapısı:** Mevcut 83 cihaz / 82 bağlantılı ağ topolojisi ve Cisco ACL politikaları, müdahale sonrası doğrulama sürecinin parçası olarak korunmuştur.
- **Dinamik Topoloji & Entegrasyonlar:** Canlı GLPI envanter senkronizasyonu, GNS3 topoloji karşılaştırması, taslak/onaylı özel şirket topolojisi içe aktarma (`POST /api/topology/import`), dinamik Docker profili üretimi (`lab_profile.py`) ve salt-okunur Cisco SSH telemetrisi (`cisco_read.py`).

## Hızlı Başlangıç (Windows)

```powershell
# Tam canlı platform (Docker + GLPI + Jenkins + iperf3/tc Lab + Kontrol Paneli)
.\Baslat.bat
```

Servis adresleri (yalnızca `127.0.0.1`):
- **NetGraph Kontrol Paneli:** `http://127.0.0.1:18080`
- **GLPI Envanter:** `http://127.0.0.1:18081`
- **Jenkins Pipeline:** `http://127.0.0.1:18082/job/NetGraph-Policy/`
- **Core Router QoS Ajanı:** `http://127.0.0.1:18090/health`

Docker olmadan yerel loopback prototipi için:

```powershell
.\Baslat.bat -SkipDocker
```

## Canlı Doğrulama Özeti

| Kontrol | Sonuç | Kanıt |
|---|---|---|
| Python Test Paketi (`NETGRAPH_RUN_LIVE=1`) | ✅ 71/71 | 0 atlanan, 0 hata (canlı HTB doygunluk + güvenlik testleri dahil) |
| JavaScript Test Paketi | ✅ 3/3 | `test.js`, `test_panel.js`, `test_band.js` |
| Canlı Jenkins `low` → `COMMIT` | ✅ Geçti | `Üretim`: `1.91 → 6.32 Mbps` (`6.6 Mbps` HTB ceil) |
| Router Reboot Kalıcılığı | ✅ Geçti | `docker compose restart core-router` sonrası `6.6 Mbps` korundu |
| Canlı Jenkins `fault` → `ROLLBACK_VERIFIED` | ✅ Geçti | `Üretim`: `1.91 → 0.96 → 1.91 Mbps` otomatik geri alma doğrulandı |
| Canlı Jenkins `normal` → `NORMAL` | ✅ Geçti | Salt-okunur ölçüm HTB hızlarını değiştirmeden doğrulandı |

## Ek Paketler ve Dokümantasyon

- Detaylı kurulum ve güvenlik notları için [OKU.md](OKU.md) dosyasına bakın.
- Saha pilotu (salt-okunur SNMPv3 + LLDP/CDP + 30 günlük SQLite P95 kapasite izleme) için bağımsız [NetGraph-Faz8-Pilot.zip](NetGraph-Faz8-Pilot.zip) arşivi depo içinde ayrıca saklanmıştır.
- `.env`, `.secrets/` ve yerel bağlantı dosyaları güvenlik gereği `.gitignore` ile depo dışında tutulur; ilk çalıştırmada `Baslat.bat` tarafından otomatik üretilir.
