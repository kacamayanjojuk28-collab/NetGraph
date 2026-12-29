# NetGraph · Faz 7

Bu sürüm Faz 6'nın bağımsız bir kopyasıdır. Çalışan sistemi ve mevcut volume'ları otomatik olarak değiştirmez. Bu pakette .env, token, yerel bağlantı ayarı ve geçmiş sonuç yoktur.

## İlk deneme

Paketi ayrı bir klasöre açın. PowerShell'de NetGraph altında şu komutu çalıştırın.

    .\Baslat.ps1 -SkipDocker -Port 18180

http://127.0.0.1:18180 adresinde Yerel Kontrol ve Loopback seçin. Varsayılan port 18080'dir. Loopback göndericinin sınırladığı yerel TCP deneyidir. Örnek senaryoları varsayılan bant.json ile değerlendirin. Bütün testler aynı dizinde dosya oluşturduğu için bant.py komut satırını panelle aynı anda çalıştırmayın.

## Mevcut kurulumdan geçiş

1. Önce çalışan işlerin tamamlandığını, bekleyen müdahale bulunmadığını ve eski panelin kapatıldığını doğrulayın. Mevcut kurulumun .env, .secrets, connections.local.json ve volume yedeklerini kurum içinde güvenli tutun. Gizli dosyaları paylaşmayın.
2. Var olan MySQL volume'u için önceki .env zorunludur. Jenkins bot hesabının geçerli token dosyasını koruyun. Önceki dizini silmeyin. İki Compose projesini aynı canlı volume'lara aynı anda bağlamayın.
3. Docker Desktop Linux motoru hazırken yeni dizinde .\Baslat.ps1 çalıştırın. Betik Compose servislerini yeniden oluşturabilir. Router ve ölçüm uçları farklı anahtar kullanır. Router journal ve son doğrulanmış hızlar için ayrı volume bulunur. İlk temiz başlangıçta yalnızca izole router lab-defaults.json ile hazırlanır. Normal ölçüm çalışan profili ezmez. Havuz veya hat sınırı gerçek router ile uyuşmuyorsa müdahale engellenir.
4. Panel yalnızca yerel bilgisayarı dinler. NETGRAPH_PANEL_TOKEN ayarlanırsa panel anahtarı oturum belleğinde tutulur. Yönetici varsayılan servis adreslerini JENKINS_URL, GLPI_URL, GNS3_URL ve NETGRAPH_LAB_URL ile sabitleyebilir. Servis kökenini değiştirmek için sunucuyu yeniden başlatın. Jenkins uzak bağlantısında ilgili JENKINS_USER ve JENKINS_TOKEN, GLPI için GLPI_TOKEN kullanın. Uzak hedefleri güvenilir TLS adresleriyle sınırlandırın. Jenkins botuna yalnızca gerekli iş okuma, başlatma ve çıktı erişim yetkileri verildiğini Jenkins yöneticisi doğrulamalıdır.
5. Normal çalışma sırasında canlı modda üç aktif iperf3 örneği alınır. Tahsis oranı ve HTB sayaçlarının aynı test penceresindeki ortalama kullanımı ayrıdır. Test trafiği sayaçlara dahildir. Bunlar pasif şirket trafiği veya fiziksel hat hızı değildir. Özel laboratuvar senaryoları geçici olarak hızları değiştirir. Başarılı COMMIT korunur. Diğer deneylerde deney öncesi profil geri yüklenir. RECOVERY_REQUIRED durumunda yeni müdahale başlatmayın. Önce router ve yedek kaydını karşılaştırın, kayıtları silmeyin.

## Yeni profil

JSON topolojisini yükleyin. Grafik önce taslaktır. Geçerli kaynak ve hedefleri, minimum ve başlangıç tahsislerini birlikte kaydedin. Taslak etkinleştirilene kadar görev başlatılmaz. Takılan taslak yerine önceki geçerli grafı yeniden yükleyebilirsiniz. Panel tarayıcı yenilendiğinde güncel topolojiyi okur.

Yeni profili önce loopback ile sınayın. Hazır Docker ağı özgün laboratuvara aittir. Farklı graf için python lab_profile.py ayrı lab-export dizininde Compose ve uç haritası üretir. Bu işlem Docker başlatmaz. Tek ortak HTB grubu, bir sunucu, 1–32 temsilci akış ve ayrılmış Docker alt ağları desteklenir. Birden çok farklı ortak grup kasıtlı olarak reddedilir. Portları ve volume'ları önceki kurulumla paylaşan ikinci ortamı eşzamanlı başlatmayın. Üretilen ortamda politika.csv, topoloji.json ve Cisco ACL dosyaları eski örnekten kalır. Şirket politikalarına göre değiştirilip ayrıca doğrulanmalıdır. Graf içe aktarmak fiziksel VLAN veya güvenlik kuralı oluşturmaz.

## GNS3'ten topoloji alma

1. GNS3'te projeyi açın. Cihazların çalışıyor olması gerekmez, projenin açık olması yeterlidir.
2. Panelde Entegrasyonlar bölümünde "GNS3'ten İçe Aktar" düğmesine basın. Proje ID kutusu boşsa açık olan ilk proje alınır.
3. Ağ değişmişse taslak olarak gelir ve eklenen, çıkan cihazlar yazılır. Departmanları kaydedince geçerli olur. "Taslaktan Vazgeç" önceki ağa döndürür.

Kablosu takılı olmayan cihaz varsa aktarma yapılmaz ve cihazın adı yazılır. Yalnızca cihaz adları, türleri ve bağlantılar alınır. IP, VLAN ve ACL ayarları GNS3'ten okunmaz.

## Cisco

Cisco dry-run yalnızca örnek IOS komutları ve loopback kullanır. Fiziksel cihazlara otomatik yazım kapalıdır. Gerçek sayaç okumak için sistem OpenSSH istemcisinde daha önce doğrulanmış host anahtarı, SSH agent ve salt okunur kullanıcı gereklidir. NETGRAPH_CISCO_HOST ve NETGRAPH_CISCO_USER değişkenlerini ayarlayın. cisco.local.json dosyasında bant.json ile aynı departman anahtarlarına farklı IOS arayüz isimleri verin. python cisco_read.py komutu show interfaces çıktısından çıkış bayt farkını hesaplar. Desteklenmeyen çıktı veya sayaç sıfırlaması hata verir. Pasif trafik talep yetersizliğini kanıtlamadığından otomatik QoS kararına beslenmez. Canlı SSH cihazı, SNMP ve fiziksel konfigürasyon geri dönüşü bu teslimde doğrulanmadı.

## Doğrulama

    python -B -m unittest discover
    node test.js
    node test_panel.js
    node test_band.js
    docker compose config -q

NETGRAPH_RUN_LIVE=1 yalnızca izole Docker laboratuvarında kullanılmalıdır. Doygunluk testi geçici trafik değişikliği yapar.

### Canlı Docker & Jenkins Doğrulama Sonuçları (Faz 7 Final)

Bu kurulum üzerinde 9 konteynerli Docker yığını (`db`, `glpi`, `jenkins`, `core-router`, 4 departman istemcisi, `lab-servers`) canlı olarak doğrulandı:

- **Test Paketleri:** `76/76` Python testi (`NETGRAPH_RUN_LIVE=1`, 0 atlanan, 0 hata) + `3/3` JavaScript testi (`test.js`, `test_panel.js`, `test_band.js`) geçti.
- **Token İzolasyonu:** `core-router` `/rates` uç noktası anahtarsız ve `probe.token` ile `HTTP 401`, yalnızca `lab.token` ile `HTTP 200` döndü.
- **Canlı Jenkins `low` → `COMMIT`:** `Üretim` gerçek `iperf3` akışı `1.91 → 6.32 Mbps` düzeyine çıkarıldı (`HTB` pencere kullanımı: havuz `%19.06`, `CORE/N31` `%21.41`).
- **Router Yeniden Başlatma Kalıcılığı:** `docker compose restart core-router` sonrasında kalıcı `netgraph_qos_34e7355346` volume'u üzerinden `Üretim: 6.6 Mbps` profili kayıpsız geri yüklendi.
- **Canlı Jenkins `fault` → `ROLLBACK_VERIFIED` (Build #20):** Hatalı QoS sonrası `1.91 → 0.96 → 1.91 Mbps` otomatik geri alma doğrulandı ve deney öncesi canlı profil (`6.6 Mbps`) korundu.
- **Canlı Jenkins `normal` → `NORMAL` (Build #22):** Salt-okunur ölçüm HTB hızlarını değiştirmeden (`8 / 8 / 6.6 / 8 Mbps`) doğruladı; 30 dakikalık periyodik Jenkins cron tetikleyicisi (`Build #21`) canlı çalıştı.
- **Fiziksel Cihaz Sınırı:** Fiziksel Cisco donanımı üzerinde canlı SSH/SNMP yazım ve donanım geri dönüşü bu teslimde doğrulanmadı (salt-okunur `cisco_read.py` ve `cisco-dryrun` mevcuttur).

Geri dönüşte yeni işleri durdurun ve bekleyen işlemleri doğrulayın. Yeni servisleri volume silmeden kapatıp önceki dizin ve yedeği kullanın.