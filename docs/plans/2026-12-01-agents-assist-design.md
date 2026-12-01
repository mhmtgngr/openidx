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

### 1. Yeniden denetle (sunucu + ajan)

- Yeni filo komutu **`check_now`**: ajan beklemeden bir `RunOnce` turu çalıştırır (postür denetimleri + rapor). Sonuç olarak yeni uyum zamanını döner. Komut çağrı başına bir tur, ajan tarafında dakikada en çok bir kez çalışır.
- Yeni kullanıcı uç noktası **`POST /my/devices/:agent_id/check-now`**: yalnızca kişinin kendi cihazı için, `diagnose` kuyruklamasıyla aynı kurallarla (bekleyen aynı komut varsa yeni açılmaz, cihaz başına kuyruk sınırı, 10 dakikalık ömür). Yanıt: `{queued: true}`, zaten bekliyorsa `{queued: true, already: true}`, cihazın bildirdiği ajan sürümü `check_now`'ı içeren ilk sürümden eskiyse `{queued: false, unsupported: true}` (komut kuyruklanmaz). En düşük sürüm, 9a'yı içeren ilk ajan sürümüdür ve sunucuda sabit olarak durur. *(Benim kararım: sürüm kuyruklarken denetlenir; böylece üç yüzey de cevabı hemen bilir, komutun sonucunu izlemek gerekmez.)*
- Asistanın "Yeniden denetle" kartı (üst tasarımdaki `recheck_posture`) bu uç noktayı çağırır. Düğme yalnızca neden **`POSTURE_FAIL`** olduğunda çıkar; `DEVICE_PENDING`, `DEVICE_REVOKED`, `DEVICE_SUSPENDED` yeniden denetlemeyle düzelmez, onlarda düğme yok. *(Benim kararım.)*
- Yalnızca ajanlı cihazlar (Windows, macOS, Linux) yeniden denetlenir. Telefon filo komutu almaz, `check_now` ona ulaşmaz. Düğme konsolda ve tepside olur; telefonda yoktur. *(Benim kararım.)*
- Hangi cihaz: tepsi kendi `agent_id`'sini gönderir (`enrolledAgentID`); konsol, teşhis ettiği cihazın `agent_id`'sini (yanıttaki `agent_id`) kullanır ve düğmede cihazın adını yazar. Sunucunun "en son rapor veren cihaz" seçimi (`pickDevice`) yalnızca kimlik verilmediğinde geçerli kalır.
- Ajan tarafında yeni yetki yok: komutu sunucu veriyor, ajan yalnızca kendi rutin turunu erkene çekiyor.

### 2. Tepsi: hedef için teşhis

- "Bağlantılar" alt menüsündeki her girişe, açılamadığında (bağlanma reddi ya da hata) bir mesaj kutusu: sunucunun `POST /my/diagnose/target` zinciri, ilk kalan basamak ve ne yapılacağı. Kullanıcıya hangi basamakta kaldığı ✓ / ✗ / — ile yazılır.
- Tepsi teşhisi kendi `agent_id`'siyle ister. Neden `POSTURE_FAIL` ise mesaj kutusu "Yeniden denetle" (Evet/Hayır) sorar; sunucu `unsupported` derse "bu ajan sürümü yeniden denetlemeyi desteklemiyor, güncelleyin" der; Evet, uç nokta 1'i çağırır ve "Cihazınız yeniden denetleniyor, birkaç dakika sonra tekrar deneyin" der.
- Kalan basamak yetkiyse mevcut gerekçe kutusu ve `RequestAccess` akışı açılır (bugünkü davranış).
- Tepsideki "Nereye gitmek istiyorsun?" bugünkü gibi konsol panelini açar; değişmez.
- Tepsi metinleri en/tr (`strings.go` düzeni). Mesaj kutusuna giren her metin sunucudan gelen sabit sözlükten (neden kodları ve basamak adları) kurulur; girişin adı dışında serbest metin yok.

### 3. Paneller: "Neden açılmıyor?"

- Konsol paneli (`connect-assistant.tsx`) ve Flutter paneli (`connect_assistant_panel.dart`), `Not available` ya da hata gösteren her yerin yanına "Neden?" düğmesi koyar. Düğme `POST /my/diagnose/target` çağırır ve zinciri basamak listesi olarak çizer (konsolda bu görünüm 6e'de var; Flutter'a eklenir).
- Konsolda, neden `POSTURE_FAIL` ise liste altında cihaz adıyla "Yeniden denetle" düğmesi (uç nokta 1). Flutter panelinde düğme yok (telefon filo komutu almaz); liste hangi cihazın kaldığını adıyla yazar.

### 4. Telefon: internet ve oturum açma sayfası

- Android: uygulama, ağ durumunu platformun kendi bağlantı göstergesinden okur (`ConnectivityManager`: `NET_CAPABILITY_VALIDATED`, `NET_CAPABILITY_CAPTIVE_PORTAL`) ve doktor çağrısına motor üzerinden geçirir. Go tarafında `Probes.Link` için mobil bir uygulama: Flutter'dan gelen son durum. Yeni bir dış adrese çıkış yapılmaz (üst tasarımdaki ilke).
- iOS bu işte yok: depoda iOS projesi yok (`client/ios` CI'da üretiliyor, dağıtılmıyor). *(Benim kararım; iOS dağıtımı başlarsa aynısı `NWPathMonitor` ile yapılır.)*
- Doktor ekranı yeni kodları (`NO_NETWORK`, `NO_INTERNET`, `CAPTIVE_PORTAL`) **uygulamanın içindeki** paylaşılan Go doktorunun en/tr metinleriyle gösterir; sunucuya ulaşılamayan durumda da çalışması gerektiği için metin sunucudan çekilmez.

### 5. Sürüm

- Hepsi bir sonraki ajan sürümünde (0.7.0 kararlı ya da 0.8.0-beta) ve bir sonraki mobil sürümde çıkar. Sunucu parçası (uç nokta 1) kutuya ayrı kurulur; eski ajan için uç nokta `unsupported` döner (komut kuyruklanmaz) ve yüzey "cihazınızın ajanı bu özelliği desteklemiyor, güncelleyin" der.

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
| **9a** | `check_now` filo komutu (ajan) + `POST /my/devices/:agent_id/check-now` (sunucu) + konsoldaki "Neden bağlanamıyorum?" ekranında "Yeniden denetle" |
| **9b** | Tepsi: bağlantı açılmayınca hedef teşhisi mesaj kutusu, cihaz güveni kaldıysa "Yeniden denetle" |
| **9c** | Paneller: "Neden?" düğmesi ve basamak listesi (konsol + Flutter), "Yeniden denetle" |
| **9d** | Telefon (Android): platform bağlantı göstergesi → doktor, yeni kodların gösterimi |

9a önce gelir; 9b ve 9c ona dayanır. 9d bağımsızdır.

## Doğrulama

- Birim: `check_now` ajan komutunda tur sayısı ve dakikalık sınır; uç noktada sahiplik (başkasının cihazı 404), bekleyen komut birleştirme, kuyruk sınırı.
- Tepsi: mesaj kutusu metni yalnızca sözlükten; sahte sunucuyla her basamak için beklenen metin.
- Flutter: basamak listesi ve düğme testleri (`podman` ile flutter test).
- Android: sahte bağlantı durumlarıyla Go doktor testleri; telefonda (Xiaomi, wintest üzerinden adb) uçak kipi ve oturum açma sayfası denemesi sahibin onayıyla.
- Wintest: beta ajanla tepsiden kapalı bir girişe bağlanma, zincirin görünmesi; bir postür denetimini geçici zorunlu kılıp "Yeniden denetle" sonrası nedenin kalkması.

## Yapıcıya bırakılanlar

- `check_now`'ın ajan içinde mevcut turu nasıl erkene çekeceği (kanal, zamanlayıcı sıfırlama).
- Tepsi mesaj kutusunun tam düzeni.
- Mobilde bağlantı durumunun motora hangi çağrıyla geçirileceği.
