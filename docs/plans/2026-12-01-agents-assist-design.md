# Ajanlarda Bağlan Asistanı: tam deneyim (tasarım)

Tarih: 2026-12-01. Üst tasarım: `docs/plans/2026-11-28-baglan-asistani-design.md` (Aşama 3, tepsi ve mobil).

## Amaç ve neden

Sunucu tarafında Bağlan Asistanı tamam ve kutuda çalışıyor (v1.62.0). Kullanıcı ise çoğu zaman konsolda değil, Windows tepsisinde ya da telefondaki uygulamadadır. Sahip, kullanıcının nerede olursa olsun aynı deneyimi yaşamasını istiyor: "nereye gitmek istiyorum", "neden açılmıyor", "düzelttim, yeniden denetle". Önce hazır olanlarla bir ajan sürümü çıktı (agent-v0.7.0-beta.4, 2026-12-01, kutunun beta kanalında); bu belge ikinci adım olan tam deneyimi tarif eder.

## Sahip kararları

- Sıra: önce sürüm (yapıldı), sonra tam deneyim.
- Masaüstünde sohbet: **A-web.** Sohbet ve kartlar konsolun asistan panelinde (`/my-network?assist=1`), tepsi oraya götürür. Tepsiye yalnızca yerel parçalar eklenir. Telefonda Flutter paneli kalır.

## Yaklaşımlar

| | Yaklaşım | Sonuç |
|---|---|---|
| A-tam | Flutter masaüstü uygulamasını ajanla dağıt, tepsi onun panelini açsın | Elendi: Flutter masaüstü bugün yalnız CI'da derleniyor, dağıtılmıyor (MSI'da yok, `openidx://` şeması kayıtlı değil). Yeni bir kurulum ürünü açar. Sonra ayrı iş olarak yapılabilir. |
| **A-web** | Sohbet konsol panelinde; tepsiye yerel teşhis ve yeniden denetleme | **Seçildi.** Asistan zaten konsolda ve Flutter'da yazılı ve test edilmiş; ikisi de aynı sunucu kartlarını çiziyor. |
| B | Tepsiye gömülü web görünümüyle kendi sohbet penceresi | Elendi: ikinci sohbet arayüzü, WebView2 bağımlılığı, güvenlik kurallarını iki kez taşıma. |
| C | Tepside yalnız menü ve mesaj kutuları, sohbet yok | A-web'in tepsi kısmı zaten bu; sohbet konsolda olduğu için C'ye gerek yok. |

## Bugün ne var (kodda doğrulandı)

- Tepsi (`agent/internal/tray`, yalnız Windows'ta gerçek): sistem menüsü, `MessageBox`, PowerShell `InputBox`. "Nereye gitmek istiyorsun?" öğesi (`mGoTo`) tarayıcıda `/my-network?assist=1` açar. "Bağlantılar" alt menüsü PAM girişlerini listeler ve `desktoppam.Connect` ile açar; erişim yoksa gerekçe sorup `RequestAccess` gönderir. "Neden bağlanamıyorum?" yerel doktoru çalıştırıp mesaj kutusunda gösterir.
- Tepsi ile servis arasındaki boru (`agent/internal/ipc`) **bilerek salt okunur**: oturumdaki kullanıcı servise komut veremez. Bu kural korunur.
- Ajan cihaz raporunu `ReportInterval` aralığında gönderir (varsayılan 1 saat). Bir eksikliği gideren kullanıcı yeni raporu bekler; "Yeniden denetle" diye bir şey yok.
- Ajanın filo komutları: `restart`, `update_now`, `uninstall`, `reenroll`, `set_options`, `collect_logs`, `diagnose`.
- Sunucu, "neden bağlanamıyorum" sorusunda cihazın raporu eskiyse ajana zaten `diagnose` komutu kuyruklar (`bundle_requested`, `internal/access/my_diagnose.go`). Bu eksik değil.
- `POST /my/diagnose/target` bir hedef için teşhis zincirini (`ladder`: ağ, ajan, tünel, cihaz güveni, kişi, yetki, servis) döner.
- Telefon: Flutter asistan paneli (`connect_assistant_panel.dart`) ve doktor ekranı. Doktor, masaüstüyle aynı Go kodunu (`agent/mobile` üzerinden) çalıştırır. Android'de bağlantı yoklaması (`link_linux.go`) yalnızca arayüzlere bakar: "ağ yok" doğru çıkar, "internet yok" ve "oturum açma sayfası" Android'de hiç bilinmez (NetworkManager yok).
- Panellerde bir yer için "neden açılmıyor" düğmesi yok; kullanıcı yalnızca Bağlan ya da Erişim iste görür.

## Tasarım

### 1. Yeniden denetle (yalnız sunucu + konsol; 2026-12-01'de revize edildi)

- **Revizyon nedeni:** sunucu her ajana 30 saniyelik rapor aralığı verir (`baselinePollInterval = "30s"`, `internal/access/agent_api.go`); ajan her turda bütün postür denetimlerini çalıştırıp raporlar ve filo komutlarını da yalnız bu turda alır. Bir `check_now` komutu zaten olacak turdan önce ulaşamayacağı için ilk tasarımdaki komut ve uç nokta kaldırıldı (sahip onayı, 2026-12-01). Yeni ajan sürümü gerekmez.
- Teşhis yanıtı (`POST /my/diagnose`, `MyDiagnosis`) cihazın son rapor zamanını taşır: `reported_at`.
- "Yeniden denetle" düğmesi yeni iş başlatmaz: o anki `reported_at`'i saklar, `/my/diagnose`'u 5 saniyede bir aynı `agent_id` ile yeniden sorar; daha yeni bir rapor gelince onun hükmünü gösterir. 60 saniyede yeni rapor gelmezse "cihazınız henüz rapor göndermedi" der ve durur. Yalnız sunucu zamanları karşılaştırılır.
- Düğme yalnızca neden **`POSTURE_FAIL`** olduğunda ve yanıt bir cihaz adlandırdığında çıkar; `DEVICE_PENDING`, `DEVICE_REVOKED`, `DEVICE_SUSPENDED` yeniden denetlemeyle düzelmez. *(Benim kararım.)*
- Yalnızca ajanlı cihazlar (Windows, macOS, Linux) için; düğme konsolda ve tepside olur, telefonda yoktur. *(Benim kararım.)*
- Hangi cihaz: tepsi kendi `agent_id`'sini gönderir (`enrolledAgentID`); konsol, teşhis ettiği cihazın `agent_id`'sini kullanır. Sunucunun "en son rapor veren cihaz" seçimi (`pickDevice`) yalnızca kimlik verilmediğinde geçerli kalır.

### 2. Tepsi: hedef için teşhis

- "Bağlantılar" alt menüsündeki her girişe, açılamadığında (bağlanma reddi ya da hata) bir mesaj kutusu: sunucunun `POST /my/diagnose/target` zinciri, ilk kalan basamak ve ne yapılacağı. Kullanıcıya hangi basamakta kaldığı ✓ / ✗ / — ile yazılır.
- Tepsi teşhisi kendi `agent_id`'siyle ister. Neden `POSTURE_FAIL` ise mesaj kutusu "Yeniden denetle" (Evet/Hayır) sorar; Evet, bölüm 1'deki gibi cihazın bir sonraki raporunu bekleyip (en çok 60 saniye) yeni hükmü gösterir.
- Kalan basamak yetkiyse mevcut gerekçe kutusu ve `RequestAccess` akışı açılır (bugünkü davranış).
- Tepsideki "Nereye gitmek istiyorsun?" bugünkü gibi konsol panelini açar; değişmez.
- Tepsi metinleri en/tr (`strings.go` düzeni). Mesaj kutusuna giren her metin sunucudan gelen sabit sözlükten (neden kodları ve basamak adları) kurulur; girişin adı dışında serbest metin yok.

### 3. Paneller: "Neden açılmıyor?"

- Konsol paneli (`connect-assistant.tsx`) ve Flutter paneli (`connect_assistant_panel.dart`), `Not available` ya da hata gösteren her yerin yanına "Neden?" düğmesi koyar. Düğme `POST /my/diagnose/target` çağırır ve zinciri basamak listesi olarak çizer (konsolda bu görünüm 6e'de var; Flutter'a eklenir).
- Konsolda, neden `POSTURE_FAIL` ise liste altında cihaz adıyla "Yeniden denetle" düğmesi (bölüm 1). Flutter panelinde düğme yok (telefon ajanlı cihaz değil); liste hangi cihazın kaldığını adıyla yazar.

### 4. Telefon: internet ve oturum açma sayfası

- Android: uygulama, ağ durumunu platformun kendi bağlantı göstergesinden okur (`ConnectivityManager`: `NET_CAPABILITY_VALIDATED`, `NET_CAPABILITY_CAPTIVE_PORTAL`) ve doktor çağrısına motor üzerinden geçirir. Go tarafında `Probes.Link` için mobil bir uygulama: Flutter'dan gelen son durum. Yeni bir dış adrese çıkış yapılmaz (üst tasarımdaki ilke).
- iOS bu işte yok: depoda iOS projesi yok (`client/ios` CI'da üretiliyor, dağıtılmıyor). *(Benim kararım; iOS dağıtımı başlarsa aynısı `NWPathMonitor` ile yapılır.)*
- Doktor ekranı yeni kodları (`NO_NETWORK`, `NO_INTERNET`, `CAPTIVE_PORTAL`) **uygulamanın içindeki** paylaşılan Go doktorunun en/tr metinleriyle gösterir; sunucuya ulaşılamayan durumda da çalışması gerektiği için metin sunucudan çekilmez.

### 5. Sürüm

- 9a yalnız sunucu ve konsoldur, kutuya kurulunca bütün ajanlarla çalışır. 9b bir sonraki ajan sürümünde, 9c konsol ve mobil sürümde, 9d mobil sürümde çıkar.

## Hedef dışı

- Flutter masaüstü uygulamasının dağıtımı (A-tam). Ayrı iş.
- Tepsiye sohbet ya da gömülü web görünümü.
- Tepsi ile servis arasındaki boruya yazma yetkisi.
- Ajanın herhangi bir şeyi kendiliğinden onarması ya da postür kuralını gevşetmesi.

## Başarısızlık sayılacak durumlar

- "Yeniden denetle"nin başkasının cihazı için çalışabilmesi.
- Tepsinin sunucudan gelen serbest metni mesaj kutusuna basması (giriş adı hariç).
- Telefonun ağ durumunu öğrenmek için yeni bir dış adrese bağlanması.

## Dilimler (her biri tek PR, test önce)

| Dilim | İçerik |
|---|---|
| **9a** | Teşhis yanıtında `reported_at` + konsoldaki "Neden bağlanamıyorum?" ekranında, bir sonraki raporu bekleyen "Yeniden denetle" |
| **9b** | Tepsi: bağlantı açılmayınca hedef teşhisi mesaj kutusu, cihaz güveni kaldıysa "Yeniden denetle" |
| **9c** | Paneller: "Neden?" düğmesi ve basamak listesi (konsol + Flutter), "Yeniden denetle" |
| **9d** | Telefon (Android): platform bağlantı göstergesi → doktor, yeni kodların gösterimi |

9a önce gelir; 9b ve 9c ona dayanır. 9d bağımsızdır.

## Doğrulama

- Birim: teşhis yanıtında `reported_at`; konsolda bekleme, 60 saniye sınırı, sayfadan çıkınca durma, yeni raporun hâlâ kalan hükmü.
- Tepsi: mesaj kutusu metni yalnızca sözlükten; sahte sunucuyla her basamak için beklenen metin.
- Flutter: basamak listesi ve düğme testleri (`podman` ile flutter test).
- Android: sahte bağlantı durumlarıyla Go doktor testleri; telefonda (Xiaomi, wintest üzerinden adb) uçak kipi ve oturum açma sayfası denemesi sahibin onayıyla.
- Wintest: beta ajanla tepsiden kapalı bir girişe bağlanma, zincirin görünmesi; bir postür denetimini geçici zorunlu kılıp "Yeniden denetle" sonrası nedenin kalkması.

## Yapıcıya bırakılanlar

- Tepsi mesaj kutusunun tam düzeni.
- Mobilde bağlantı durumunun motora hangi çağrıyla geçirileceği.
