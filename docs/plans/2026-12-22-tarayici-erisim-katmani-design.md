# Kapı: web uygulamalarına kurulumsuz, tarayıcıdan, tek güvenli erişim yolu (tasarım)

Tarih: 2026-12-22. Durum: **karar 1 ve karar 2 verildi (2026-12-23); karar 3, 4, 5, 6, 8 ve 11 Aşama 0 iş paketi için oturuma devredildi ve sahibin incelemesini bekliyor; karar 7, 9 ve 10 açık**. Karar kaydı: [ADR 0005](../adr/0005-web-access-through-the-identity-aware-proxy.md) (Accepted). "Kapı" çalışma adıdır (karar 11). Bu belge kendisi karar vermez; seçenekleri, öneriyi ve bedelini sunar, verilen kararları "Açık kararlar" tablosunda kaydeder. Kod `main` @ `8957acd` üzerinde okundu, çalıştırılmadı; süreler ve boyutlar tahmindir.

## Bağlam

Sahibin hedefi: **kurulum gerektirmeyen, tarayıcı tabanlı, güvenli, yapay zekâ ajanlarına uygun, izole ağ erişimi** ve **web uygulamalarının önüne hemen konabilen bir güvenlik katmanı**. Bu belge iki tasarım sorusunu yanıtlar: (1) Kurulumsuz web erişimi ürüne yeni bir katman olarak mı eklenmeli, yoksa var olan vekil mi kurulumsuz tek yol olmalı? (2) Zorlama tarayıcıda mı, sunucuda mı durmalı?

| | Hedef | Anlamı | Bu on dilimle |
|---|---|---|---|
| H1 | Kurulumsuz | Kullanıcının cihazına hiçbir şey kurulmaz | Karşılanır (dilim 0-7); ölçüsü: yalnızca tarayıcıyla, eklenti ve sertifika kurmadan giriş |
| H2 | İzole, kimliğe bağlı ağ erişimi | Uygulama internete kapalıdır; her istek bir kimliğe ve bir karara bağlıdır | Ağ ve oturum düzeyinde karşılanır (dilim 1-6); uç nokta izolasyonu planlanmadı (yön) |
| H3 | Ajanlara uygun | Bir kişi adına çalışan ajanın kimliği, dar yetkisi, onayı, kaydı ve acil kesmesi vardır | Karşılanmaz. Yalnızca oturuma binen ajana karşı sınırlar gelir (dilim 9); ajan kimliği planlanmadı (yön) |
| H4 | Hemen devreye alma | Mevcut bir web uygulaması, değiştirilmeden, dakikalar içinde katmanın arkasına alınır | Dilim 4 ve 7; süre dilim 7'de CI'da ölçülür |

Bu belgede iki terim baştan sona aynı anlamda kullanılır. "Tedarikçi", konsoldaki adıyla dış kullanıcıdır: bir tedarikçi kuruluş adına çalışan, sponsoru ve bitiş tarihi olan kişi. "Yön", tasarımın gözettiği ama bu on dilimde planlanmayan iştir; koşulları "Yön (planlanmadı)" tablosundadır.

Tasarım kabul edilirse ürünün web uygulamaları için tek cümlesi şu olur: personel ya da tedarikçi, internete kapalı bir web uygulamasına tarayıcıdan yalnızca OpenIDX'in kapısından girer, her istekte aynı karardan geçer ve erişimi gerektiğinde saniyeler içinde kesilebilir. Kendi kimliğiyle ajan bu cümleye ancak ajan şeridiyle girer; o şerit planlanmadı.

## Önerinin özeti

Madde 1 ve 3, karar 1 ile kabul edildi (ADR 0005). Madde 6'daki sıra karar 2 ile belirlendi: güvenlik düzeltmeleri önce.

1. **Yeni bir katman değil; var olan vekilin merkeze alınması.** OpenIDX'in kendi kimlik denetimli vekilinin, web uygulamalarına giden **kurulumsuz tek yol** olması önerilir. OpenZiti, bu kapının gizli kaynaklara giden arka hattı olur; cihaz ajanının tüneli "tam gizli" rotalar için ikinci yol olarak kalır. Yeni servis, kapsayıcı ya da istemci eklenmez.
2. **Tarayıcının standart bir istemci olarak kalması önerilir.** Tarayıcıya bir ağ çalışma zamanı indirmek önerilmiyor: bunu yapan BrowZer'ın depoları arşivlendi, service worker WebSocket'i göremez ve zorlama istemcide kalır. Kullanıcı yine yalnızca tarayıcıyı kullanır: adresi açar, oturum açar, uygulama gelir; hiçbir şey kurmaz. Tarayıcıya ek bir şey yüklenip yüklenmeyeceği karar 3'tedir.
3. **BrowZer'ın kullanımdan kaldırılması önerilir.** Üst kaynak depoları 2026-12-07'de arşivlendi. OpenIDX bu yolda istek başına karar vermiyor; acil kesme ona yalnızca Ziti üzerinden ulaşıyor: kullanıcının Ziti oturumlarını, hesap kapatılırsa kimliğini de siliyor.
4. **Ajan için öngörülen yön: aynı kapıdan geçen ayrı bir kimlik.** Bu belgede planlanmamıştır; kendi ADR'sini bekler. Kullanıcının oturumuna binen ajan tanınamaz; ona karşı kontroller ajanı tanımadan çalışacak biçimde kurulur.
5. **Önerilen varsayılan izolasyon ağ ve oturum düzeyindedir, uç nokta düzeyinde değil.** İndirme ve yükleme Kapı'da engellenebilir (yön). Pano ve yazdırma üzerinde kesin kontrol, kurulumsuz seçenekler içinde yalnızca sunucu tarafında çalışan bir tarayıcıdan gelir; ekran görüntüsünü o da engellemez. Bu kademe planlanmamıştır.
6. **Önce bugünkü yolun açıklarının kapatılması önerilir.** Vekil yolunda kod okumasıyla yedi güvenlik kusuru bulundu (ayrıntısı sahibe özel olarak iletildi) ve vekil uygulamalara karşı saydam değil. Aşama 0 bunları giderir. Aşama 0, M1'in açık on bir çıkış ölçütünden hiçbirini kapatmaz; M1 ile ilişkisi karar 2'dedir.
7. **Önerilen kapsam: on dilim.** Aşama 0 altı, Aşama 1 dört dilimdir. Oturum bağlama, ajan şeridi ve izole kademe "yön" olarak yazılmıştır; her biri kendi koşulunu ve kendi ADR'sini bekler.

## Bu belgenin dayandığı ve bekleyen kararlar

- [ADR 0001](../adr/0001-product-focus-and-trusted-core.md) ve [ROADMAP](../../ROADMAP.md): ürünün giriş alanı (entry wedge) "VPN'siz, onaylı ve kayıtlı ayrıcalıklı ve üçüncü taraf erişimi"dir. M1 "yeni özellik yok" der. Yeni sütunlar (WASM uygulama sanallaştırma dahil) "M1 çıkar ve bir tasarım ortağı ister" koşuluna bağlıdır. Başarı ölçütünün (North Star) ilk hedefi 90 günde üç tasarım ortağıdır; bugün kayıtlı bir tasarım ortağı yok.
- 2026-12-14 "Kolay dağıtım" tasarımı ([PR #1322](https://github.com/mhmtgngr/openidx/pull/1322); belgesi "sahip onayladı" diyor, PR açık): tarayıcıdan giriş varsayılan; "kaynak gizli" yayın yeni varsayılan; ilk hedef kişisel cihazlar ve dış kurum kullanıcıları; merkez OpenIDX. Dilim sırası 1 → 2 → 3 → 4 → 4b → 5 → 6'dır ve eklenti denemesi (4b) dilim 1 ile birlikte, erken yapılır. O belgenin "internete açık tek şey OpenIDX'in kapısı olur" cümlesi bu tasarımın çalışma adını verir.
- Bekleyen karar taslakları: [ADR 0002](../adr/0002-third-party-access-and-temporary-privilege.md) (tedarikçi kimliği; 2026-09-28'den beri Proposed), ADR 0003 ([PR #1171](https://github.com/mhmtgngr/openidx/pull/1171); BrowZer'ı istemci yüzeyinin parçası sayar), ADR 0004 ([PR #1199](https://github.com/mhmtgngr/openidx/pull/1199)).
- **ADR 0002 ile çakışma.** ADR 0002'nin [planı](2026-09-28-ucuncu-taraf-erisimi-ve-gecici-yetkilendirme-cercevesi.md) ve #975'in kapsam maddesi ("Clientless access through BrowZer") tedarikçinin kurulumsuz yolunu BrowZer üzerine kurar; `docs/VENDOR-ACCESS-ROADMAP.md` ve README'nin olgunluk tablosu da öyle. Karar 1'de (a) seçildi (2026-12-23) ve bu yol kalkıyor: ADR 0002 taslağı, planı, tedarikçi yol haritası, README'nin olgunluk tablosu ve `docs/PUBLISHING_A_SERVICE.md` buna göre güncellendi. #975'in kapsam maddesi GitHub'da ayrıca düzeltilir.
- Depo kuralları ([AI çalışma anlaşması](../AI-WORKING-AGREEMENT.md) §1 ve §3): ürün kararını sahip verir; gösterilen = zorlanan; her kontrol iki yönlü test edilir (izinli çalışır, izinsiz reddedilir). Bu belgenin çıkarımı: yalnızca istemcide çalışan bir kontrol "zorlanan" diye gösterilemez.

## Bugün ne var (kod okundu, `main` @ `8957acd`)

| Konu | Durum | Kanıt |
|---|---|---|
| Kimlik denetimli vekil | Var ve OpenIDX'in kendi kodu. access-service'in yakalayıcı rotası (gömülü ters vekil); istek başına oturum, rol ve grup, bağlam ve risk, ABAC, rota koşulları, yönetişim ilkeleri, gerekçe, denetim kaydı. Oturum çerezi alan adına bağlı, HttpOnly, SameSite=Lax; uygulamaya iletilmez. | `internal/access/service.go:1406`, `:2466-2695`, `:2315-2323`, `:3940` |
| Vekilin ikinci biçimi (APISIX forward-auth) | Var. Kenar eşitleyicisi yalnızca bir hedef havuzuna bağlı rotaları APISIX yapılandırmasına yazar; havuzsuz rotalara dokunmaz. Havuza bağlı rota kimlik istiyorsa forward-auth eklentisiyle yazılır (forward-auth adresi ayarlı değilse hiç yazılmaz): APISIX her istek için access-service'e sorar ve trafiği kaynağa kendisi taşır. Karar iki biçimde ortaktır. Tam compose'un örnek uygulaması da, elle yazılmış bir APISIX rotasıyla, bu yoldadır. Hangi kurulumlarda etkin olduğu çalıştırılarak doğrulanmadı. | `internal/access/reach_decision.go:67-73`, `internal/access/context_evaluator.go:476-478`, `internal/access/edge_routes.go:81-93`, `:260-288`, `deployments/docker/apisix/apisix.yaml:335-341` |
| BrowZer | OpenIDX yalnızca yapılandırma üretir. Çalışma zamanı üçüncü tarafın imajıdır, etiketi `:latest`, CI'da hiç başlatılmaz. Derlemenin varsayılanında ve lite kurulumda kapalı. Tam compose'da bayrak da kapsayıcı da varsayılan açık. Üretim compose'da bayrak varsayılan açık, kapsayıcılar isteğe bağlı `ziti` profilinde. Bu yolda OpenIDX istek başına karar vermez: yetki, Ziti bağlanma izni ile OIDC'dir. Acil kesme kullanıcının Ziti oturumlarını siler, hesap kapatılırsa kimliğini de; kurulu devreleri kestiği çalıştırılarak doğrulanmadı. Compose'daki kendi notumuz: BrowZer WebSocket'i Ziti'den geçirmiyor. | `deployments/docker/docker-compose.yml:911`, `:1358`, `:1035-1036`, `deployments/docker/docker-compose.prod.yml:494`, `:690-712`, `deployments/docker/docker-compose.lite.yml:585`, `.github/workflows/ci.yml:2925`, `internal/common/config/config.go:1413`, `internal/access/app_publish.go:607-608`, `internal/access/kill_switch.go:381-389`, `:400-403` |
| İstek başına karar ile gizli kaynak | **Birlikte çalışmıyor** (kod okumasıyla; çalıştırılarak doğrulanmadı). Servisi bir yönlendirici ya da bağlayıcı barındırıyorsa bağlanma (dial) izni `#browzer-users` etiketine, rota bir uygulamaya bağlıysa ayrıca `#app-<kimlik>` etiketine verilir; atama zorlaması açıkken yalnızca `#app-<kimlik>` kalır. Vekil bu etiketlerin hiçbirini taşımaz; yalnızca servisi kendisinin barındırdığı kipte bağlanabilir. Bu yüzden bağlayıcı arkasındaki bir kaynağa ulaşamaz. 12-14 tasarımı bu boşluğu ele almıyor. | `internal/access/ziti_reconciler.go:549`, `:576-592`, `:642-659`, `internal/access/ziti.go:1034` |
| Vekil yolundaki güvenlik kusurları | Kod okumasıyla yedi kusur bulundu; hiçbiri çalıştırılarak doğrulanmadı: (1) yayınlanan uygulamada "yalnızca atananlar" kuralı her yayın yolunda zorlanmıyor; (2) yayın sırasında verilen adresler platformun kendi adreslerine karşı sınanmıyor; (3) uygulama alan adında kabul edilen kimlik bilgisi gereğinden geniş; (4) acil kesme vekil oturumlarını ve açık bağlantıları kapsamıyor; (5) kökenler arası istek kontrolünün varsayılanı gevşek; (6) rota kuralının yöntem ve yol koşulları gömülü vekilde zorlanmıyor; (7) vekil, uygulama alan adında kimlik bilgisi formu sunabiliyor. Kapatıldıkları dilimler: (1) ve (2) dilim 1; (3) dilim 2a; (4) dilim 2a ve 2b; (5) dilim 2a ve 5; (6) ve (7) dilim 3a. | Dosya, satır ve yeniden üretme adımları [SECURITY.md](../../SECURITY.md) gereği bu belgede yok; sahibe özel olarak iletildi. |
| Vekilin saydamlığı | Saydam değil. Her uygulama yanıtına servisin kendi CSP, `X-Frame-Options` ve `Access-Control-Allow-Origin: *` başlıkları eklenir. Her `OPTIONS` isteğini servis 204 ile kendisi yanıtlar; ön istek uygulamaya ulaşmaz. Rotanın `cors_allowed_origins` alanı saklanır ama veri yolunda okunmaz. access-service'in kendi yolları her uygulama alan adında uygulamanın aynı adlı yollarını gölgeler. Önünde TLS'i sonlandıran bir kenar olsa bile vekil kaynağa `X-Forwarded-Proto: http` gönderir. Her istek için yeni bir Ziti aktarımı kurulur ve 30 s yanıt başlığı sınırı vardır; dinleyicinin zaman aşımları kapatılamaz; istek başlıkları 16 KiB ile sınırlıdır. | `internal/common/middleware/security.go:113-186`, `cmd/access-service/main.go:204`, `:227-238`, `:700-706`, `internal/access/service.go:55`, `:3955-3964`, `internal/access/ziti.go:1139-1156`, `internal/server/http.go:22-27`, `:63-70` |
| Hız sınırı | Tek hız sınırı servisin genel sınırıdır; lite ve tam compose'da kapalıdır. | `cmd/access-service/main.go:206-218`, `deployments/docker/docker-compose.lite.yml:581`, `deployments/docker/docker-compose.yml:1365` |
| Kimlik bilgisi taşımayan istek | Oturum açmaya 302 ile yönlendirilir ve gövdesini kaybeder: süresi dolmuş oturumdaki XHR, siteler arası POST (SAML POST), git ve webhook çağrıları. Uygulamaya bağlı rotalar servis belirtecini reddeder. Yayınlanan rotanın boşta kalma süresi 15 dakikadır. | `internal/access/service.go:2510-2525`, `internal/access/route_service_tokens.go:63-86`, `internal/access/app_publish.go:561` |
| Kaynağa giden kimlik başlıkları | Vekil, kaynağa `X-Forwarded-User`, `-Email`, `-Name` ve `-Roles` başlıklarını düz metin olarak yazar; imzalı bir beyan yok. | `internal/access/service.go:3945-3950` |
| Oturum ömürleri | Vekil oturumu 12 saate, `openidx_sso` çerezi 24 saate kadar yaşar; ikincisi kişinin atandığı her uygulama için yeni vekil oturumu üretir. | `internal/access/app_publish.go:561`, `internal/oauth/browser_session.go:86-93` |
| Zorlama bayrakları | Derlemenin varsayılanında dört bayrak da kapalı: `stepup_gate`, `access_api_require_auth`, `access_assignment_enforce`, `continuous_verify_enabled`. Atama zorlaması yeni kurulumların üçünde de açık (lite ve Helm varsayılanla, tam compose `scripts/generate-secrets.sh` ile); `.env` dosyası bu bayraktan eski olan compose kurulumunda kapalı kalır. `stepup_gate` hiçbir kurulumda açılmıyor. | `internal/common/config/config.go:1271`, `:1285`, `:1288`, `:1389`, `deployments/docker/docker-compose.lite.yml:582`, `deployments/docker/docker-compose.yml:1323`, `scripts/generate-secrets.sh:171`, `deployments/kubernetes/helm/openidx/templates/configmap.yaml:60` |
| Web oturumlarında koruma | İstek başına tek denetim kaydı satırı var. Oturum kaydı, pano kontrolü, dosya aktarımı engeli ve filigran yalnızca Guacamole (RDP/SSH/VNC) oturumlarında var. | `internal/access/service.go:2676-2692`, `internal/access/pam_launch.go:181-182`, `:199-200`, `:275-278`, `:595-596` |
| Tarayıcı tek istemci olunca | DPoP ve DBSC yok. Tarayıcı için "cihaz güveni" bir cihaz kanıtı değil, istekten türetilen bir parmak izidir. Konsol oturumunun güvenliği M1'de açık bir ölçüttür (#965). | `internal/access/device_trust.go`, #965 |
| Yapay zekâ ajanı | Rota ve uygulama kararında aktör yok. MCP tarafında istemci, araç ilkesi için bir öznedir. `ai_agents` bir kayıt defteridir ve OpenIDX'in kendi MCP uç noktasında izin listesidir: etkin bir kayıt istemciyi adlandırmıyorsa uç nokta reddeder. Belirteç değişimi `act` talebini üretir ve kişinin rollerini kopyalar; `act` yalnızca denetim kaydına yazılır. Kaynak göstergesi tek kaynağı (MCP uç noktası) kabul eder. Bildirilmiş ajan (kendini MCP istemcisi olarak tanıtan dış ajan) varsayılan olarak yalnızca okur. `assist:prepare` kapsamı verilmişse kişi için kart hazırlar, operatör kapsamı verilmişse yönetici için öneri kaydeder; ikisi de bir kayıt yazar ama hiçbir şeyi açmaz ya da değiştirmez: değişikliği kişi OpenIDX'te onaylar. Araç çağrısı onayının özeti yalnızca istek gövdesini kapsar; onay ayrıca sunucu, araç ve istemciyle eşleşir, ama kişi, alan adı, yöntem ve yol bağlı değildir. | `internal/accessdecision/decision.go:42-58`, `internal/access/mcp_approval.go:36-39`, `:56-66`, `internal/access/mcp_endpoint.go:37-47`, `:145-156`, `:200-226`, `internal/access/mcp_offers.go:22-29`, `internal/admin/ai_agents.go`, `internal/oauth/token_exchange.go:319-344`, `internal/oauth/resource_indicator.go:51-75` |
| Yeniden kullanılabilir omurga | Dış kullanıcı kimliği (sponsor, bitiş), sponsorun verdiği tek kullanımlık onay, mühürlü kayıt, sponsorun canlı izlemesi ve oturumu sonlandırması. | `internal/externalid/`, `internal/access/pam_launch.go:527-536`, `:967-974`, `:1088-1096`, `internal/access/guac_recording_sealer.go`, `internal/access/entry_moderation.go`, `internal/access/sponsor_sessions.go` |
| Lite kurulum (4 GB) | Değerlendirme kurulumu: TLS yok, geliştirme kipi. Tek kenar konsolun nginx'idir; uygulama alan adlarını access-service'e yönlendirmez. OpenZiti isteğe bağlı bir profil (+384 MiB) ve denetleyicisi yalnızca yerel adrese bağlı. Yayın, dönüş adresini yalnızca `https` olarak kaydeder. | `deployments/docker/docker-compose.lite.yml:46-51`, `:789-797`, `:816-817`, `deployments/docker/nginx/admin-console.lite.conf`, `internal/access/app_publish.go:590-593` |
| Üretim yolları | İki yol: Helm ve tek makinede `docker-compose.prod.yml`. Üretim compose'da TLS'i certbot sertifikasıyla `nginx-proxy` sonlandırır; yapılandırması tek bir alan adına hizmet eder ve tanımadığı alan adının bağlantısını kapatır (çalıştırılarak doğrulanmadı). Helm'de access-service iki kopya çalışır; açık bağlantıları kopyalar arasında kesecek bir kanal yok. Helm, Ingress'e bir cert-manager `ClusterIssuer` ek açıklaması koyar ve kümede cert-manager bulunduğunu varsayar. | `deployments/docker/docker-compose.prod.yml:561-594`, `deployments/kubernetes/helm/openidx/values.yaml:437-440`, `:611-614` |
| Strateji | GitHub'a göre M1'in 16 ölçütünden 5'i kapalı (#955, #956, #957, #961, #963; hepsi 2026-09-25). M1'in hedef tarihi (Aralık ortası) geçti. M3, #970'e göre #956, #957, #964 ve #965 birleşince başlar; #964 ve #965 açık. | #954, #970 |

## Sektörde ne yapılıyor (2026-12)

- **BrowZer.** NetFoundry çalışanları 2025-08-25'te "artık etkin geliştirilmiyor" dedi, 2026-05-26'da belgelerden kaldırıldığını söyledi; depolar 2026-12-07'de arşivlendi. Son çalışma zamanı sürümü 2025-07-07. Belirttikleri neden "farklı uygulamalarda karşılaşılan işletim güçlükleri". Yerine 2025'te NetFoundry'nin işlettiği ticari Frontdoor'u, 2026'da açık kaynak zrok'u ya da Frontdoor'u gösterdiler; ikisi de HTTPS'i bir vekilde sonlandırıyor. Kod okuması şunu doğruluyor: BrowZer korunan uygulamanın kendi kökeninde çalışır, belirteçleri `sessionStorage`'da tutar, uygulamanın CSP'sini gevşetir ve uygulamanın kendi service worker'ını devre dışı bırakır.
- **HTTP uygulamaları için yerleşik kurulumsuz kalıp:** kimlik denetimli ters vekil ve uygulama başına alan adı (Cloudflare Access, Pomerium, Pangolin, zrok); kaynak internete kapalıysa buna yalnızca dışarı bağlanan bir bağlayıcı eklenir (Cloudflare Tunnel, Pangolin, Entra Application Proxy). Başka kurulumsuz kalıplar da var: sekmede çalışan protokol istemcisi (IronRDP tabanlı RDP, NetBird'in tarayıcı istemcisi) ve uzak tarayıcı.
- **Service worker bir zorlama noktası olamaz; veri düzlemi olarak da kırılgandır.** WebSocket ve WebTransport'u göremez; kökene bağlıdır; ilk gezinmede yoktur; Chrome onu 30 saniye boşta kalınca sonlandırabilir (açık bir sayfa onu canlı tutabilir, BrowZer böyle yapıyordu; durumu yine de her an yeniden kurulabilir olmalıdır); Safari, kullanıcı o siteyle yedi günlük kullanım boyunca etkileşmezse siler; uygulamanın kendi service worker'ıyla çakışır. Hiçbir sayfa gerçek cihaz durumunu (disk şifreleme, EDR, yama) okuyamaz; yönetilen Chrome ve Edge'in cihaz güveni bağlayıcıları sinyal verir, ama tarayıcı yönetimine kayıt ve satıcının bulut hizmetini ister.
- **Tarayıcının gerçekten verdiği:** dışa aktarılamayan anahtarlar (WebCrypto; yazılımla korunur ve silinebilir), geçiş anahtarları (WebAuthn) ve donanıma bağlı oturum (DBSC). DBSC yalnızca Chrome'da (Windows'ta 145/146, macOS'ta 147) ve Edge'de (147 sürüm notlarında) var; Linux ve Android'de yok; güvenli anahtar deposu olmayan cihazda sıradan çereze döner; belirtimi hâlâ ilk kamu taslağıdır. Mozilla olumsuz görüş bildirdi, Apple görüş bildirmedi. Belirtim, sunucuya cihaz hakkında güvence vermediğini açıkça söyler: bir oturumu bir anahtarla sürdürür, cihazı tanımaz.
- **Hangi kontrol gerçek?** Vekilde zorlananlar (yetki, yöntem, yükleme ve indirme) yönetilmeyen tarayıcıda da geçerlidir. Pano ve yazdırma gibi sayfaya enjekte edilen kontroller caydırma ve kanıttır; bu ayrım bizim çıkarımımızdır. Satıcı belgelerine göre uzak tarayıcı pano ve indirmeyi keser; ekran görüntüsünü engellediğini yalnızca yönetilen tarayıcı satıcıları söylüyor (denenmedi).
- **Uzak tarayıcının maliyeti ölçülmedi** (yer tutucu: oturum başına 0,5 ile 3 GB). Piksel akışında uygulama içi geçiş anahtarı işlemi kullanıcının doğrulayıcısına ulaşamaz. Hazır neko ve guacd imajları GPL bileşenleri içerir; guacd'nin VNC desteği GPL-2.0 libvncclient'a bağlanır.
- **Yerel ajan tarayıcılar ve tarayıcı eklentileri kullanıcının oturumuna biner.** Bulutta çalışan ajanlar binmez; bir kısmı kendini tanıtır. Yerel ajanların doğrulanabilir bir işareti yok; istem enjeksiyonu (prompt injection) çözülmedi; yanlış pozitif oranı yayımlanmış bir üretim tespit aracı yok. Parola, TOTP, e-posta ya da SMS kodu ve sessiz SSO "insan burada" kanıtı değildir. Geriye yalnızca gerçek bir doğrulayıcıdaki kullanıcı doğrulamalı WebAuthn kalır; geçiş anahtarı kaydı da aynı kanıtı istemelidir. Bu son iki cümle bizim çıkarımımızdır, denenmedi. Chrome (146+) ve Edge (158+, Windows ve macOS) yöneticilere yalnızca tarayıcının kendi yerleşik ajanı için adres bazlı izin ve yasak listeleri veriyor.
- **Ajan kimliğinde sektörün gittiği yer:** ajan, kendi kısa ömürlü kimlik bilgisi olan bir OAuth istemcisidir; yetki devri RFC 8693 `act` ile, hedef kısıtı RFC 8707 ile yapılır; insan onayı bir yetki verme işlemine bağlanır (WIMSE AIMS; bilgilendirme amaçlı taslak). ID-JAG, Web Bot Auth ve WebMCP de taslak ya da deneme aşamasında.
- **OpenZiti'de iptal:** yalnızca birincil dış JWT imzacısı varken kimlik sağlayıcıda hesabı kapatmak oturumu bitirmez (OpenZiti çalışanı 2.0.1'de yeniden üretti; güncel 2.0.9'da denenmedi). Denetleyicinin iptal uç noktası var; kurulmuş devreleri kesip kesmediği doğrulanmadı. Acil kesme bu uç noktaya güvenemez.
- **Lisans uyarıları.** AGPL: Pangolin (bazı dosyaları yalnızca ticari lisanslı), NetBird'in yönetim, sinyal, aktarma ve ters vekil bileşenleri ile panosu, Teleport, Skyvern, Lightpanda. SSPL: browserless. Pomerium'un kaynağı Apache-2.0'dır; v0.34.0'dan beri resmî derlemeleri 100 çalışan ya da 10 milyon ABD doları gelir eşiğinin üstündeki kurumlara ücretlidir. Doğrulanmış uygun olanlar: IronRDP, Steel, playwright-mcp, iron-proxy, agentgateway.

## Konumlandırma

| Ürün | Kurulumsuz web erişimi | Kısıt |
|---|---|---|
| Cloudflare Access | Var; uygulama başına izolasyon ücretli Browser Isolation eklentisiyle | Kendi sunucusunda çalışmaz |
| Pangolin | Var; satıcıya göre kurulum betiği imajları 2-3 dakikada çeker (ölçülmedi), Let's Encrypt ile sertifika alır; açık IP'li sunucu ve önceden ayarlanmış DNS ister | Kaynağı AGPL ve kısmen ticari lisanslı; kodu OpenIDX'e alınamaz |
| Pomerium | Var; MCP rotaları ve araç başına ilke dahil | Resmî derlemeler hedef müşterinin büyüklüğünde ücretli; kaynaktan derleme Apache-2.0 kalır |
| zrok | Var; OAuth ile korunan paylaşım | Atama, onay ve kayıt gibi yönetişim özellikleri incelenmedi |
| Teleport | Var (satıcının anlatımına göre; belgesi bu çalışmada okunamadı) | Kaynağı AGPL; kodu OpenIDX'e alınamaz |
| Kurumsal tarayıcılar | En güçlü uç nokta kontrolü | Kurulumdur |

Aşama 0 ve 1, kimlik denetimli ters vekilin temel işlevinde (uygulama başına alan adı, istek başına karar, dışarı bağlanan bağlayıcı, acil kesme) bu ürünlere yaklaşır. Cloudflare'in uygulama başına izolasyonu, Pomerium'un MCP rotaları ve Pangolin'in otomatik sertifikası bu aşamalarda yoktur. Hedeflenen ayrım şudur: kurumun kendi sunucusunda çalışan, Apache-2.0 lisanslı tek bir kontrol düzleminde personel ve tedarikçi aynı karardan geçer ve aynı acil kesmeyle durur; tedarikçi için sponsor onayı ve istek günlüğü aynı üründedir. Bu birleşimin Pomerium ve zrok'ta bulunmadığı doğrulanmadı.

## Tehdit modeli

| Saldırgan | Karşılık (dilim) | Kalan risk |
|---|---|---|
| Çerez ya da belirteç çalan zararlı yazılım | Uygulama alan adında yalnızca rotaya özgü kimlik bilgisi (2a); acil kesme (2) | Çalınan vekil çerezi ömrü boyunca (12 saate kadar) o uygulamada çalışır. Çalınan `openidx_sso` çerezi 24 saat boyunca kişinin atandığı her uygulama için yeni oturum üretir. Tek sınır, biri fark ettiğinde acil kesmedir. Oturum bağlama planlanmadı. |
| Araya giren oltalama vekili | Yalnızca geçiş anahtarı kökene bağlıdır; işaretli yazmalarda kullanıcı doğrulamalı WebAuthn şartı (9, karar 7) | Parola, TOTP, SMS, anlık bildirim ve sihirli bağlantı açık kaldıkça oturum aktarılabilir; okuma ve işaretsiz yazma o oturumla yapılır. |
| Kötü niyetli ya da XSS'e açık yayınlanmış uygulama | `__Host-` çerez ve uygulamalar arası istek engeli (5); yanıttaki geniş `Domain`'li `Set-Cookie`'nin kırpılması (3c); uygulama alan adında kimlik doğrulama işlemi yok (3a) | Uygulama kendi kökenine tümüyle hâkimdir. Betiği üst alan adına çerez yazabilir ve kardeş uygulamaların kendi çerezlerinin üzerine yazabilir; kırpma bunu durdurmaz. `Clear-Site-Data` göndererek kardeşlerin oturumunu düşürebilir. Yayınlama yetkisi, diğer uygulamalarla aynı sitede betik çalıştırma yetkisidir. |
| Yayınlanmış uygulamadan OpenIDX kökenine saldırı | Uygulamaların OpenIDX kökeninden ayrı bir kayıtlı alan adında yayınlanması (karar 6; aynı kayıtlı alan adı seçilirse sihirbaz uyarır, 7a); OpenIDX'in WebAuthn kimliğinin kendi tam alan adı olması ve yalnızca OpenIDX kökeninde üretilmiş doğrulamanın kabulü (9a) | Aynı kayıtlı alan adında kalındığında uygulamanın betiği OpenIDX kökenine çerezli istek gönderebilir; `SameSite=Lax` aynı sitede korumaz. |
| Ele geçirilmiş kaynak uygulama | Kapı çerezi iletilmez; istemcinin gönderdiği kimlik başlıkları silinir, Kapı kendi değerlerini yazar | Kullanıcıların o uygulamadaki verisi. Kimlik başlıkları imzasızdır: kaynağa Kapı'yı atlayarak ulaşabilen (kaynağın kendi ağı, ele geçirilmiş bağlayıcı) istediği kullanıcı adına başlık yazabilir. İmzalı beyan planlanmadı. |
| Yayınlama yetkili yönetici | Yayın adreslerinin platformun kendi adreslerine karşı denetimi (1) | Bağlayıcının ağındaki, bilerek yayınlanan her adres; bağlayıcı tarafında izin listesi yok. Sabitlenen adresteki makinenin sonradan değişmesi. |
| Kullanıcının oturumuna binen ajan | Hassas yazmalarda insan-varlığı penceresi (9); en az yetki (1); denetim kaydı | Kişinin okuyabildiğini okur; pencere açıkken yazar. |
| İstem enjeksiyonuna uğramış bildirilmiş ajan | Bugün: bildirilmiş ajan okur ve kişinin onayını bekleyen kart ya da öneri hazırlar; kendisi hiçbir şeyi değiştirmez | Ajan şeridi planlanmadı. |
| Başka bir Ziti kimliği ya da ele geçirilmiş bağlayıcı | Girişi Kapı olan rotalarda bağlanma izni yalnızca Kapı'nın kimliğine, barındırma izni yalnızca sitenin bağlayıcısına (6) | Bağlayıcının bulunduğu ağ; o bağlayıcının barındırdığı her uygulamanın trafiği (kaynak `http` ise düz metin). |
| İstek günlüğünü okuyan içeriden kişi | Maskeleme; okuma ayrı bir yetkidir ve her okuma kaydedilir (8) | Mühürlenen gövdeler uygulamaların kendi parolalarını ve belirteçlerini içerebilir; günlük bir kimlik bilgisi deposudur. |
| Ele geçirilmiş Kapı | Bugün karşılığı yok. Aşama 0 kod okumasıyla bulunan kusurları kapatır. M1'in sızma testi (#959) için satıcı ve tarih yok; önerilen kapsamında vekil yolu geçmiyor (karar 9). | TLS orada sonlanır; süreç bugün Ziti yönetici parolasını ve kasa anahtarını da tutar; dilim 6'dan sonra kimliği, girişi Kapı olan her gizli servise bağlanabilir. Ayrıştırma planlanmadı. |

## Yaklaşımlar

| | Yaklaşım | Değerlendirme |
|---|---|---|
| A | Bugünkü iki yol (BrowZer + vekil) kalır; BrowZer özet değeriyle sabitlenir ve varsayılan kapalı olur | BrowZer'ın üst kaynağı arşivlendi ve OpenIDX o yolda istek başına karar vermiyor. Önerilmez. (Üstüne tarayıcı eklentisi ayrı bir karardır: karar 4; eklenti bir kurulumdur.) |
| B | Tarayıcı çalışma zamanını sahiplenmek: BrowZer'ı çatallamak ya da yeni bir service worker + WASM overlay istemcisi yazmak | "Tarayıcı tabanlı" hedefinin en dar okunuşuna, yani ağ yığınının tarayıcının içinde çalışmasına en yakın seçenek. Tüneli Kapı'nın ötesinde bitirir; böylece istek başına karar, kayıt ve acil kesme kaybolur. WebSocket'i taşımak için uygulamanın sayfasında `window.WebSocket`'i değiştirmek gerekir. Tek kişilik bir ekip için sürdürülemez. Önerilmez. |
| C | **Kapı:** kurulumsuz tek yol sunucu tarafındadır; tarayıcı standart istemci | Zorlama saldırganın erişemediği yerde durur; her tarayıcıda aynı davranacak biçimde tasarlanır; var olan kodu kullanır. Bedeli: TLS Kapı'da sonlanır, Kapı tek yüksek değerli hedef ve tek hata noktası olur. Lite kurulumda bugün çalışmaz; dilim 4 bunu aynı makinedeki kaynaklar için açar. **Öneri.** |
| D | Her web oturumu uzak tarayıcıda | En güçlü izolasyon. Maliyeti ölçülmedi; 4 GB kuruluma sığması beklenmez; uygun lisanslı piksel akışı yığınlarında uygulama içi geçiş anahtarı işlemi kullanıcının doğrulayıcısına ulaşamaz. Varsayılan olamaz. |

ADR 0005'teki ve karar 1'deki karşılıkları: A = seçenek 1 = karar 1 (b); B = seçenek 2 = karar 1 (c); C = seçenek 3 = karar 1 (a); D = seçenek 4 (karar 1'in seçenekleri arasında yok).

## Tasarım

Karar 1'de (a) seçildi; bu bölüm o karara göre yazılmıştır.

### Katmanlar

```
  personel ─┐
  tedarikçi ─┼─ 443 ─ kenar (nginx | APISIX) ─ KAPI ═ Ziti ═ yönlendirici ═ bağlayıcı ─ uygulama
  ajan ─┘      TLS ve alan adı        access-service handleProxy          (gelen port yok)
                                      oturum → karar → kayıt → ilet
  OpenIDX kökeni: oturum açma, geçiş anahtarı, onay sayfaları
  HTTP dışı: tarayıcı → Guacamole aracısı; L4: cihaz ajanının tüneli (değişmez)
```

| | Katman | Ne yapar | Bugün | Bu belgede |
|---|---|---|---|---|
| K0 | Arka hat | OpenZiti. Bağlayıcı kaynağı barındırır; girişi Kapı olan rotalarda yalnızca Kapı'nın kimliği bağlanır. | Var | Dilim 6 |
| K1 | Kapı | Uygulama başına alan adı, istek başına karar, saydam aktarım, acil kesme. | Var; kusurlu | Dilim 0-7 |
| K2 | Onaylı ve kayıtlı web oturumu | Tedarikçi için sponsor onayı, istek günlüğü, sponsorun sonlandırması; hassas yazmalarda insan-varlığı penceresi. | RDP/SSH için var | Dilim 8-9 |
| K3 | Oturum bağlama, tarayıcı yardımcısı | DBSC; OpenIDX kökeninde uygulama listesi ve onay bildirimi. | Yok | Yön |
| K4 | Ajan şeridi | Ajan kimliği, dar ve devredilmiş belirteç, onay, kayıt, ajan başına kesme; gizli MCP sunucuları. | Parçaları var | Yön |
| K5 | İzole oturum kademesi | Sunucu tarafında çalışan tarayıcı. | Yok | Yön |

### Veri yolları

- **Personel, yalnızca tarayıcı.** `https://uygulama.<alan adı>` açılır. Çerez yoksa Kapı OpenIDX kökenine yönlendirir; dönüşte o alan adına bağlı çerezi yazar. Her istekte oturum, iptal işareti ve karar okunur; izinli istek Ziti üzerinden bağlayıcıya, oradan uygulamaya gider.
- **Tedarikçi.** Aynı yol; ek olarak görevlendirme süresi aynı kararda değerlendirilir, sponsorun tek kullanımlık onayı gerekir, her istek günlüğe yazılır ve sponsor oturumu sonlandırabilir.
- **Bildirilmemiş ajan** (kullanıcının oturumuna binen tarayıcı ajanı). Kapı onu kişiden ayıramaz ve ayırmaya çalışmaz. Ajan, kişinin açabildiği her uygulamayı açabilir. Sınırları: en az yetki, hassas yazmalarda insan-varlığı penceresi, oturum başına hız sınırı ve denetim kaydı. İstek engeli kötü niyetli bir sayfayı durdurur, sekmeleri yöneten bir ajanı durdurmaz.
- **Bildirilmiş ajan** (kendini MCP istemcisi olarak tanıtan dış ajan). Bugün MCP uç noktasından okur ve kişinin onaylayacağı kartı hazırlar. Web uygulamalarına kendi kimliğiyle ulaşması planlanmadı (yön).
- **HTTP dışı hedef.** RDP, SSH ve VNC Guacamole yolunda kalır; ham L4 trafiği cihaz ajanının tünelinde kalır. 09-28 planı tedarikçinin Guacamole aracısına BrowZer üzerinden ulaşmasını öngörür; karar 1 (a)'da aracı Kapı'da yayınlanan bir web uygulaması olur (HTTP ve WebSocket). Bunun çalıştığı dilim 6'nın denemesinde doğrulanır.

### Kapı çerezi olmadan gelen istekler

| İstek | Davranış | Dilim |
|---|---|---|
| CORS ön isteği | Yalnızca `Origin` ve `Access-Control-Request-Method` taşıyan `OPTIONS` ön istek sayılır. Rota başına iki kip: (a) Kapı, rotanın `cors_allowed_origins` listesinden kendisi yanıtlar ve kaynağa istek gitmez; (b) kökeni listede olan ön istek kimlik sormadan kaynağa iletilir ve konsol rotayı böyle gösterir. Varsayılan: ret. | 3a |
| Oturumu dolmuş, gezinme olmayan istek (XHR, fetch) | 302 yerine işaret başlıklı 401 | 3a |
| Siteler arası POST (SAML POST, `form_post`) | `SameSite=Lax` çerez bu isteğe eklenmez. Rota isterse Kapı çerezi o rotada `SameSite=None` yazılır; POST yalnızca rotada adı geçen yolda ve adı geçen kökenden kabul edilir. Oturumsuz POST kaynağa ulaşmaz. Bedeli: o rotada siteler arası isteklere karşı tek engel dilim 5'in kuralıdır. | 7b |
| Makine çağrıları (git, CLI, webhook, uygulamadan uygulamaya) | Yayınlanan uygulamalarda ilk sürümde kapsam dışı: dilim 2a'dan sonra uygulama alan adı yalnızca o rota için verilmiş kimlik bilgisini kabul eder ve rotaya özgü belirteç henüz yoktur (yön). Sihirbaz bunu söyler. | 2a, 7a |

### Hangi kontrol nerede ve ne kadar gerçek

| Kontrol | Yer | Niteliği |
|---|---|---|
| Kimlik, atama | Kapı | Kimlik bugün zorlanır; atama dilim 1 ile her yayın yolunda zorlanır. Her tarayıcıda |
| Rotanın yöntem ve yol kuralı, oturum başına hız sınırı | Kapı | Bugün gömülü vekilde zorlanmıyor; dilim 3 ile zorlanır |
| Uygulamalar arası istek engeli (`Sec-Fetch-Site`, `Origin`) | Kapı | Dilim 5 ile, bu başlıkları gönderen tarayıcılarda zorlanır. Üst düzey GET gezinmesi her zaman geçer: yan etkili GET durdurulmaz. |
| Acil kesme | Kapı | Dilim 2 ile zorlanır: sonraki istekte (2a) ve açık bağlantılarda (2b). Forward-auth rotalarında açık bağlantılara ulaşmaz. BrowZer rotalarında yalnızca Ziti üzerinden etkilidir; kurulu devreleri kestiği doğrulanmadı (dilim 6'nın denemesi). |
| İnsan-varlığı penceresi (kullanıcı doğrulamalı WebAuthn) | OpenIDX kökeni + Kapı | Dilim 9 ile: pencere kapalıyken işaretli yazma reddedilir; pencere açıkken oturuma binen ajan da yazabilir. Kanıt, doğrulayıcının kendi beyanıdır (tasdik değerlendirilmiyor). |
| Yükleme ve indirme engeli, salt-okunur kip (yön) | Kapı | Yöntem ve yanıt başlığına göre zorlanır, anlama göre değil: yan etkili GET geçer, ekrandaki veri her zaman kaydedilebilir |
| Oturumun cihaza bağlanması (DBSC; yön) | Tarayıcı + Kapı | Kısa ömürlü çerezin yenilenmesi zorlanır; yalnızca Chrome ve Edge, Windows ve macOS. Cihaz tanıma değildir. |
| Pano, yazdırma, filigran (sayfaya enjekte; bu tasarımda yok, bkz. Hedef dışı) | Kullanıcının tarayıcısı | Eklenseydi caydırma olurdu; kontrol sayılmaz. Konsolda gösterilmez. |
| Cihaz durumu | Bu tasarımda yalnızca cihaz ajanı | Sayfadan okunamaz; okunuyormuş gibi gösterilmez |

Konsol her kontrolü bu nitelikle gösterir (dilim 7a).

### Tarayıcıda ne yüklenir

- **Uygulama alan adında:** bir yönlendirme, `Set-Cookie` ve Kapı'nın ayrılmış öneki (`/access/.auth/`) altındaki uç noktalar: oturum açmayı başlatma, oturum açma dönüşü, çıkış, oturum durumu, betiksiz gerekçe formu ve insan-varlığı adımının başlatılması ile dönüşü (dilim 9). Betik, service worker ya da WASM yoktur. Kapı bu önekte kimlik bilgisi formu ya da WebAuthn işlemi sunmaz.
- **OpenIDX kökeninde:** oturum açma, geçiş anahtarı işlemi, insan-varlığı adımı, onay sayfaları, uygulama listesi. Uygulamanın betiği kendi sayfasında WebAuthn çağırabilir; Kapı bunu engelleyemez. Bu yüzden OpenIDX'in WebAuthn kimliğinin (RP ID) OpenIDX kökeninin tam alan adı olması, uygulamalarla paylaşılan bir üst alan adı olmaması önerilir. Bugün bu değer operatörün ayarıdır ve denetlenmez (`internal/common/config/config.go:1016`, `:1444`). Denetim, sunucunun yalnızca OpenIDX kökeninde üretilmiş doğrulamayı kabul etmesiyle birlikte dilim 9a'dadır; bedeli karar 6'dadır.
- **Firefox, Safari ve iOS** için aynı davranış hedeflenir: akış yönlendirme, birinci taraf çerez ve WebAuthn kullanır. Uygulamalar arası istek engeli ayrıca `Sec-Fetch-Site` ister (Firefox 90+, Safari 16.4+; TLS'siz adrese hiç gönderilmez). Tarayıcı matrisinde sınanana kadar bu bir tasarım hedefidir.
- **Erişim kesildiğinde** kişi bunu Kapı'ya giden sonraki istekte ve kapanan bağlantıda görür. Kapı kendi çerezini siler; rota isterse `Clear-Site-Data` ("cache", "storage") gönderir. "cookies" yönergesi kullanılmaz, çünkü kayıtlı alan adının tümündeki çerezleri siler. Bu temizliktir, kontrol değildir.

"Tarayıcıya ne yüklensin" sorusunun üç seçeneği karar 3'tedir: (a) hiçbir şey yüklenmez; (b) OpenIDX kökeninde bir yardımcı, uygulama listesini ve onay bildirimini taşır, ama başka kökenlerdeki uygulama sekmelerine ulaşamaz; (c) her uygulama kökeninde, Kapı'nın önekinden sunulan ve dışa aktarılamayan bir anahtar tutan service worker oturumu bağlar, ama uygulamanın kendi service worker'ıyla çakışır ve uygulamadaki kötü bir betik anahtarı imza aracı olarak kullanabilir.

### Ajan modeli (yön; planlanmadı)

- **Kimlik.** Ajan, bir OAuth istemcisine bağlı `ai_agents` kaydıdır; sahibi, sponsoru, bitiş tarihi ve yeniden onayı `internal/externalid` kalıbında eklenir.
- **Yetki devri.** Kişinin rollerini kopyalamak yerine `sub` kişi, `act` ajan ve `aud` tek uygulama olan kısa ömürlü, gönderene bağlı (DPoP) bir belirteç. Karar girdisi aktörü tanır; ajanın yetkisi kişinin yetkisiyle ajanın izninin kesişimidir; iç içe `act` zincirleri reddedilir.
- **Onay.** Devreden kişi ya da sponsor, OpenIDX kökeninde kullanıcı doğrulamalı WebAuthn ile onaylar. Onayın özeti (hash) şunları kapsar: ajan, kişi, uygulama alan adı, yöntem, yol, sorgu, gövde özeti ve bitiş zamanı. Onay kartını OpenIDX, bekletilen istekten çizer; ajanın metninden değil. Bugünkü araç çağrısı onayı bunları kapsamaz ve bir yönetici uç noktasından karara bağlanır; olduğu gibi kullanılamaz.
- **Kayıt ve kesme.** Her satır kişiyi, ajanı, onayı, yöntemi, rotayı ve kararı taşır. Kesme üç düzeydedir (tek ajan, bir kişinin devirleri, tüm ajanlar) ve bekleyen onayları da geçersiz kılar.
- **Araçlar.** Gizli bir MCP sunucusu Kapı'da yayınlanan bir uygulamadır; Kapı korunan kaynak üst verisini (RFC 9728) sunar ve araç başına ilke zorlar.
- **Talep testi.** Bu yön bir ADR almadan önce en ucuz kanıt: sahibin kendi kodlama ajanlarının, Kapı üzerinden özel bir uygulamaya ya da MCP sunucusuna ulaşması.

### Devreye alma

Süre hedefi taslaktır ve ölçülene kadar hiçbir belgede söz olarak verilmez: alan adı, DNS kaydı ve sertifika hazırken ilk uygulama 25 dakika, sonraki her uygulama 5 dakika. Alan adı ve sertifika edinme süresi bu hedefin dışındadır.

1. **Bir kez:** uygulamalar için alan adı ve sertifika (karar 6). Ürünün kendi kodunda ACME istemcisi yok. Üretim compose'da HTTP-01 kullanan bir certbot yan kapsayıcısı var; joker sertifika alamaz. Helm, kümede cert-manager bulunduğunu varsayar; joker sertifika için DNS-01 kullanan bir cert-manager `Issuer`'ı gerekir.
2. **Ağ başına bir kez:** bağlayıcıyı kuran tek satırlık komut. Bağlayıcı yalnızca dışarı bağlanır. Bunun için denetleyicinin ve bir yönlendiricinin portu bağlayıcının sitesinden erişilebilir olmalıdır.
3. **Uygulama başına:** iç adresi yapıştır, kimin gireceğini seç. Kimse atanmamışsa kimse giremez. Yayın, kendi iki yönlü denemesini yapar (atanmış kişi girer, atanmamış giremez) ve sonucu gösterir.
4. **Uyumluluk yoklaması:** sunucu tarafı bir isteğin görebildiğiyle sınırlıdır (yönlendirme adresleri, çerez öznitelikleri, CSP, açılış sayfasındaki mutlak iç adresler, WebSocket yükseltme denemesi) ve tavsiye niteliğindedir.

Kurulum yolları: lite bir değerlendirme kurulumudur. Dilim 4'ten sonra yalnızca aynı makineden ulaşılabilen kaynaklara hizmet eder, çünkü OpenZiti denetleyicisi yalnızca yerel adrese bağlıdır ve başka bir sitedeki bağlayıcı kaydolamaz. Başka bir sitedeki kaynak için yol Helm ya da üretim compose'dur. Bir uygulamanın kendi girişi varsa kullanıcı iki kez oturum açar; Kapı'nın kimlik başlıklarına güvenen uygulamalar bundan kurtulur, diğerleri için bir şey vaat edilmez.

### Mevcut parçalara ne olacak

| Parça | Öneri |
|---|---|
| BrowZer | İmaj, etiket yerine özet değeriyle (digest) sabitlenir (karardan bağımsız). Karar 1 (a) gereği: yeni kurulumlarda varsayılan kapalı olur, var olan rotalar dilim 6'da Kapı'ya taşınır, sonra kaldırılır. O güne kadar konsol BrowZer rotalarında "bu yolda OpenIDX istek başına karar vermez; acil kesme yalnızca Ziti oturumlarını, hesap kapatılırsa Ziti kimliğini siler" der. |
| Kimlik denetimli vekil | Gömülü biçimi Kapı olur. |
| APISIX | Tam compose'da TLS ve alan adı kenarı olarak kalır ve uygulama alan adlarını access-service'e yönlendirir (dilim 3a); üretim compose'da `nginx-proxy`'nin arkasındadır (dilim 4c). Forward-auth ile yazılan (havuza bağlı) rotalarda veriyi APISIX taşır; bu rotalarda dilim 2b, 3c, 5 ve 8 çalışmaz. Bu rotalar bu belgede taşınmaz; konsol onları "karar access-service'te, veri yolu kenarda; açık bağlantı kesme, yanıt başlığı kuralları, istek engeli ve günlük bu yolda yok" diye gösterir (dilim 7a). |
| OpenZiti | Kalır; arka hat olur. Tarayıcıların 1280 ve 3023 portlarına erişimi BrowZer ile birlikte kalkar. Bağlayıcılar denetleyiciye (1280) ve bir yönlendirici portuna erişmeyi sürdürür. |
| Guacamole | RDP, SSH ve VNC için aynen kalır. |
| Cihaz ajanı ve tüneli | Kalır; "tam gizli" kip ve gerçek cihaz durumu içindir. Tünel rotalarında bağlanma izni bugünkü gibi kalır. |
| Tarayıcı eklentisi (12-14) | Karar 4. Üç işlevi: iç adrese Kapı üzerinden gitmek, dışa aktarılamayan anahtar, "Uygulamalarım". Kapı ilkini farklı bir adresle karşılar (uygulama kendi iç adresiyle açılmaz); ikincisini karşılamaz; üçüncüsünü konsolun bugünkü "Uygulamalarım ve Ağım" sayfası kısmen karşılar. |
| İki MCP yüzeyi | Dokunulmaz; birleştirme ajan şeridiyle birlikte ele alınır (yön). |

## Hedef dışı (öneri)

Karar 1'de (a) seçildi; buna göre aşağıdakilerin kapsam dışında tutulması önerilir.

- Tarayıcıda bir overlay ağ yığını sahiplenmek. (BrowZer'ı çatallamak karar 1'in (c) seçeneğidir; önerilmez.)
- WASM uygulama sanallaştırma. ROADMAP'te beklemededir; bu tasarım ona dokunmaz.
- İçerik yeniden yazma ve yanıt gövdesine betik enjekte etmek.
- Sayfaya enjekte edilen bir kontrolü "zorlanan" diye sunmak; tarayıcıdan cihaz durumu "ölçmek".
- Ajan tespiti ve içerik tarayan istem enjeksiyonu süzgeci.
- Web oturumları için pano ve ekran kontrolü vaadi.
- KVM ya da Kubernetes'i herhangi bir dilimin ön şartı yapmak.
- AGPL, GPL, SSPL ya da ticari lisanslı kod gömmek.

## Dilimler

Her dilim kendi uygulama planıyla yürür. Boyutlar tek geliştirici ve yapay zekâ ajanları için tahmindir: Küçük (K) 1-2 gün, Orta (O) 3-5 gün, Büyük (B) 1-2 hafta. Toplam: Aşama 0 yaklaşık 7-13 hafta, Aşama 1 yaklaşık 6-10 hafta. Önerilen sıra: 1, 2a, 0, 3, 4, 5, 2b; sonra 6, 7, 8, 9. Bağımlılıklar: dilim 5, dilim 4'ün TLS'ini; 2b, dilim 3'ün işleyici zincirini; dilim 8, ADR 0002 kararını ve 2b'yi; 9b, 9a'yı bekler. Kararlar verilince her dilim için bir issue açılır ve ait olduğu kilometre taşı yazılır. Güvenlik kusurlarını kapatan parçalar (dilim 1, 2, 5 ve 3a'nın iki maddesi) bunun dışındadır: [SECURITY.md](../../SECURITY.md) gereği özel güvenlik bildirimi (advisory) içinde yürütülür; açık issue ve PR, düzeltme yayımlanınca açılır. Her dilim `internal/access/` altına dokunur; çalışma anlaşması §2 gereği her PR sahibin incelemesini bekler. Her dilim ayrıca deponun CI'daki denetim araçlarının beklediği girdileri günceller: `tools/contractcheck`, `tools/inertswitch`, `tools/tablewriters`, `tools/orgscope`. Kabul satırlarında " / " işaretinin solundakiler çalışması gereken (izinli), sağındakiler reddedilmesi gereken (izinsiz) durumlardır.

### Aşama 0: bugünkü yolun açıkları kapatılır

**Dilim 0: BrowZer dondurulur** (K). İmaj, etiket yerine özet değeriyle (digest) sabitlenir. Karar 1 (a) gereği bayrağın varsayılanı yeni kurulumlarda kapalıya döner; BrowZer rotası olan kurulumda dilim 6'daki taşıma bitene kadar açık kalır ve sürüm yükseltme notu bunu söyler. Hızlı oluşturma (`handleQuickCreate`), Ziti ya da BrowZer adımı başarısız olduğunda hatayı yanıt alanına yazıp 201 dönmeyi bırakır ve BrowZer kapalıyken BrowZer rotası isteğini 4xx ile reddeder. Konsol BrowZer rotalarını yukarıdaki cümleyle işaretler.
Kabul: BrowZer kapalı bir kurulumda, access-service'in ağından ulaşılan bir uygulama yayınlanır ve atanmış kişi onu açar / BrowZer kapalıyken BrowZer rotası isteyen hızlı oluşturma çağrısı 4xx alır. Compose dosyalarında `:latest` etiketli BrowZer imajı kalmadığı CI'da denetlenir.
Not: bağlayıcı arkasındaki uygulamalara dilim 6'ya kadar yalnızca elle etkinleştirilen BrowZer ya da cihaz ajanının tüneliyle ulaşılır.

**Dilim 1: yayınlanan uygulama varsayılan olarak kapalıdır** (O). "Yalnızca atananlar" kuralı, bayraklardan bağımsız olarak, yayınlanmış her rotanın özelliğidir (karar 5); hakkında atama kararı verilemeyen her istek reddedilir (varsayılan ret). Var olan kurulumlar önce "kim reddedilecek" raporunu alır (12-14 dilim 1). Yayın sırasında verilen her adres, hangi alandan girilirse girilsin, platformun kendi adreslerine karşı sınanır. Sınama, adres kaydedilirken de bağlantı kurulurken de geçerlidir; Kapı'nın bağlantı anında sınayamadığı rotalarda hedef, kaydedilirken sınanan değerine sabitlenir. Yöntem ve sınanan adreslerin listesi dilimin uygulama planında ve özel bildirimdedir. Bedeli: yalnızca bağlayıcının sitesinde çözülen bir ad, adresiyle yayınlanır; adres değişirse yayın güncellenir.
Kabul: atanmış kullanıcı 200 alır; özel ağdaki meşru bir hedef yayınlanır ve açılır / oturum açmış ama atanmamış kullanıcı derlemenin varsayılanında, lite'ta, tam compose'da ve Helm'de, her yayın yolunda 403 alır; görevlendirmesi dışındaki tedarikçi reddedilir; platformun kendi adreslerinden hiçbiri, hangi alandan ve hangi yazımla verilirse verilsin, yayın adresi olarak kabul edilmez; kaydedilirken geçen ama bağlantı anında platformun kendi adresine varan hedefe bağlantı kurulmaz.

**Dilim 2: acil kesme Kapı'ya ulaşır; kabul edilen kimlik bilgisi daralır.**
2a, oturum ve kimlik bilgisi (O): kesme, kullanıcının vekil oturumlarını siler; oturumu taşıyan her yol iptal işaretini okur ve okuyamazsa reddeder. Kesilen ya da biten oturumun sonraki yanıtında Kapı kendi çerezini siler; rota isterse `Clear-Site-Data` ("cache", "storage") gönderir. Uygulama alan adında yalnızca o rota için verilmiş kimlik bilgisi kabul edilir. Kökenler arası istek kontrolü, hiçbir ayar yapılmadığında yalnızca aynı kökeni kabul eder. Bedeli: rotaya özgü olmayan kimlik bilgisiyle yapılan makine çağrıları çalışmaz olur; rotaya özgü belirteç bu dilimde eklenmez (yön).
2b, açık bağlantılar (B): her istek ve her yükseltilmiş bağlantı, oturuma bağlı ve iptal edilebilir bir bağlam (`context`) içinde çalışır. Sinyal her Kapı kopyasına gider; ulaşmadığında da kesilsin diye her uzun bağlantı en çok 5 saniyede bir iptal işaretini ve oturumu yeniden okur, okuyamazsa kapanır. Uzun bağlantılar oturum bitişinde, boşta kalmada, atama kalkınca, rota kapatılınca ve kullanıcının iptal işareti hangi yoldan yazılırsa yazılsın (devre dışı bırakma, işten çıkış, yaşam döngüsü; `internal/revocation/sever_census_test.go` bu yolları sayar) kesilir. Kesme sonucu ulaşamadığını listeler.
Kabul: erişimi kesilmeyen kullanıcı etkilenmez; aynı kökenden gelen istek çalışır / kesilen kullanıcının sonraki isteği 401 alır ve kimlik bilgisi girmeden yeni vekil oturumu alamaz; iptal işareti okunamadığında istek reddedilir ve kaynağa gitmez; o rota için verilmemiş hiçbir kimlik bilgisi uygulama alan adında kabul edilmez (401); ayar yapılmamış kurulumda başka kökenden gelen, durum değiştiren istek reddedilir; açık WebSocket, olay akışı ve devam eden büyük indirme 5 saniye içinde kesilir; A kopyasının işlediği kesme B kopyasındaki bağlantıyı, sinyal kanalı kesikken de, süre içinde kapatır; kimlik servisinden devre dışı bırakılan kullanıcının açık bağlantısı da kapanır.

**Dilim 3: saydam Kapı.**
3a, alan adı ayrımı (B): uygulama alan adları kendi işleyici zincirini alır. `/access/.auth/` öneki dışındaki her yol uygulamaya iletilir. Servis başlıkları, `Access-Control-Allow-Origin: *`, `OPTIONS` 204 ve genel hız sınırı bu zincirden çıkar. Çerezsiz gelen ön istek ve XHR kuralları (yukarıdaki tablo) burada gelir. APISIX kenarında uygulama alan adları access-service'e yönlendirilir. İki maddesi güvenlik düzeltmesidir ve ayrı, küçük bir değişiklik olarak öne alınabilir: rota kuralının yöntem ve yol koşulları gömülü vekilde de zorlanır; uygulama alan adında kimlik bilgisi formu sunulmaz.
3b, sınırlar ve akış (O): istek başına süre sınırı; servis başına havuzlanan Ziti aktarımı; uygulama alan adlarında istek başlığı sınırının yükseltilmesi; nginx ve Helm gövde sınırları; uygulama alan adlarında oturum başına, `/access/.auth/` uç noktalarında IP başına hız sınırı.
3c, başlık doğruluğu (O): `X-Forwarded-Proto` kenarın bildirdiği şemayı taşır. Kapı'nın yanıtta dokunduğu başlıklar şunlarla sınırlıdır: HSTS; kaynak göndermediyse `frame-ancestors 'self'` ve `nosniff` (rota başına kapatılabilir); `Set-Cookie` (Kapı'nın çerez adını taşıyan düşürülür; uygulama alan adından geniş `Domain` isteyenin `Domain` özniteliği silinir). Yalnızca `Upgrade: websocket` tünellenir; diğer protokol yükseltmeleri, `CONNECT` ve `TRACE` reddedilir.
Kabul: access-service'in kendi yollarıyla aynı adlı yolları sunan örnek uygulamanın kendi yanıtları gelir; yanıt başlıkları doğrudan erişimle aynıdır (sayılan istisnalar dışında); kaynağın kendi alan adına yazdığı çerez değişmeden geçer; 1 GB yükleme, 10 dakikalık olay akışı, 6 dakika sessiz kalan WebSocket, ilk baytı 40 saniye süren istek ve 32 KiB başlık taşıyan istek tamamlanır; kenarın arkasındaki yankı uygulaması `https` görür; kuralın izin verdiği yöntem geçer; sınırın altındaki oturum etkilenmez; oturumu dolmuş gezinme 302 alır; (b) kipindeki rotada listedeki kökenin ön isteği kaynağa ulaşır / access-service'in kendi işleyicileri uygulama alan adında `/access/.auth/` öneki dışında hiçbir yolda yanıt vermez; uygulama alan adında kimlik bilgisi formu sunulmaz; kuralın yasakladığı yöntem 403, sınırı aşan oturum 429 alır; oturumu dolmuş XHR işaret başlıklı 401 alır ve kaynağa gitmez; listede olmayan kökenden gelen ön istek ve ön istek olmayan `OPTIONS` kaynağa gitmez; kaynağın Kapı'nın çerez adıyla ya da üst alan adı için gönderdiği `Set-Cookie` tarayıcıya o hâliyle ulaşmaz; `websocket` dışı protokol yükseltmesi reddedilir.

**Dilim 4: kurulum yollarında uygulama alan adı.** Tam compose'da kenar APISIX'tir; yönlendirmesi dilim 3a'dadır.
4a, lite (O): uygulama alan adları için ayrı nginx bloğu (konsol bloğunun başlıklarını, sıkıştırmasını ve 10 MB sınırını devralmadan); operatörün sertifikasıyla TLS; dönüş adresi gerçekte sunulan şemayla kaydedilir. Kenar, istemcinin gönderdiği `X-Org-Slug` ve yönlendirme başlıklarını siler. Lite üzerinde saniye başına istek ve bellek ölçümü yayımlanır.
4b, Helm (O): access-service'e joker Ingress kuralı, gövde sınırı ve zaman aşımları; vekil kimliğinin bir Secret'ta durması.
4c, üretim compose (O): `nginx-proxy`'de uygulama alan adları için ayrı sunucu bloğu ve operatörün sertifikası; gövde sınırı ve zaman aşımları. Bugünkü yapılandırma tek bir alan adına hizmet eder.
Kabul (lite, Helm ve üretim compose'da): atanmış kullanıcı örnek uygulamayı açar / atanmamış açamaz; bilinmeyen alan adına yanıt verilmez (404 ya da bağlantının kapatılması); istemcinin gönderdiği kuruluş başlığı karara ulaşmaz. Dilim 6'dan önce bu senaryodaki uygulamaya "gizli" denmez.

**Dilim 5: çerezler ve uygulamalar arası istek engeli** (O). TLS varken çerezler `__Host-` önekiyle yazılır (vekil oturumu, `openidx_sso`, ve OAuth durumunu akışı başlatan tarayıcıya bağlayan yeni bir ön-giriş çerezi) ve Kapı yalnızca önekli adı okur; çerez adını bilen her yer adı tek bir yerden alır. Çıkış uç noktası yalnızca aynı kökenden gelen POST'u kabul eder. Kapı çerezi taşıyan her istekte karar şu sırayla verilir:
1. `Sec-Fetch-Site` değeri `same-origin` ya da `none` ise istek geçer.
2. Değer `same-site` ya da `cross-site` ise yalnızca iki istek geçer: üst düzey GET gezinmesi ve `Origin` başlığı rotada adı geçen bir kökenle birebir eşleşen istek.
3. `Sec-Fetch-Site` yoksa: güvenli olmayan yöntem ve WebSocket yükseltmesi, `Origin` (o da yoksa `Referer`) uygulamanın kendi kökeni ya da adı geçen bir köken değilse reddedilir; GET geçer. Bu, kalan risktir.

Engel önce gözlem kipinde yayınlanır; Aşama 0 çıkış ölçütlerinden önce zorlama kipine alınır.
Kabul (zorlama kipinde): meşru istek, kimlik sağlayıcıdan dönüş ve rotada adı geçen kökenin POST'u çalışır; önekli çerez çalışır / kardeş alan adındaki bir sayfanın çerezli WebSocket yükseltmesi, `fetch` GET'i, form POST'u ve gömülü çerçevesi Kapı'da 403 alır ve kaynağa hiç istek gitmez (deneme uygulaması isteğin kökenini `Access-Control-Allow-Origin` ile yansıtır ve çerçevelenmeye izin verir); Kapı'nın kendisinin yazmadığı bir çerez oturum açmaz; önekli çerez kaynağa iletilmez; oturum açma akışı yalnızca onu başlatan tarayıcıda tamamlanır.

**Aşama 0 çıkış ölçütleri.**
1. Uyumluluk kümesi: sahibin seçtiği on gerçek web uygulaması (ayrıcalıklı web konsolları ve üçüncü tarafların kullandığı uygulamalar; tasarım ortağı yokken sahibin kendi kurulumundan ve yaygın açık kaynak yönetim arayüzlerinden). İçinde Windows tümleşik kimlik doğrulamalı ve kendi service worker'ı olan birer uygulama bulunur. Geçme ölçütü: uygulamaya özel ayar yapılmadan en az sekizi oturum açma, gezinme ve form gönderme adımlarını tamamlar. Aşama 0'da desteklenmeyen türler kümeye "beklenen başarısızlık" olarak ayrıca eklenir ve sekize sayılmaz: SAML POST kullanan uygulama ve özel sertifika otoriteli `https` kaynağı (ikisi dilim 7), git ya da webhook uç noktası (kapsam dışı).
2. Gösterim: yayınla, atanmış kişi açar, atanmamış reddedilir, acil kesme 5 saniyede keser; istek engeli zorlama kipindedir. Bu gösterim M2'nin kılavuzlarına (#972) girdi olur.

| Dilim | M1 ile ilişkisi |
|---|---|
| 0 | BrowZer imajının sabitlenmesi bugün hiçbir M1 issue'sunun yazılı kapsamında yok; #960'a ya da #967'ye madde olarak eklenmesi önerilir. |
| 1 | #956'nın kabul ölçütü karşılanıyor (yeni Compose ve Helm kurulumunda atama zorlaması açık). Dilim 1'in kapattığı kusur varsayılan değil, kuralın her yayın yolunda zorlanmamasıdır; bu "gösterilen = zorlanan" kapsamındadır (#957, kapalı). #957'nin yeniden açılması ya da yeni bir kayıt sahibin kararıdır; kusurun ayrıntısı düzeltme yayımlanana kadar açık bir issue'ya yazılmaz. |
| 2, 3, 4, 5 | Hiçbir açık ölçüte karşılık gelmez. #961 (lite'ta 15 dakikada giriş) kapalıdır; dilim 4 yeni bir veri yolu ekler. #964 ve #965 için bu belgede dilim yok. |
| Tümü | #959 (bağımsız sızma testi, M1 ölçütü 5) açık: satıcı, bütçe ve tarih yok; önerilen kapsamında vekil yolu geçmiyor. Karar 9. |

### Aşama 1: Kapı

**Dilim 6: Kapı gizli kaynağa bağlanır** (B). İki günlük bir çalıştırma denemesiyle başlar, çünkü boşluk kod okumasının sonucudur; deneme ayrıca acil kesmenin kurulu Ziti devrelerini kesip kesmediğini ve Guacamole aracısının Kapı üzerinden çalıştığını doğrular. Her rotanın bir girişi olur: Kapı, tünel ya da ikisi; varsayılan Kapı. Girişi Kapı olan rotada bağlanma izni rol etiketiyle değil Kapı'nın kimlik numarasıyla verilir; barındırma izni yalnızca sitenin bağlayıcısına verilir. Bir siteye yayın `hosting_mode=direct` olarak kaydedilir; vekilin kendisinin barındırdığı kip ve hop kipi bu rotalarda kullanılmaz. Tünel rotalarında bugünkü `#app-<kimlik>` izni kalır. Cihaz güveni isteyen rota Kapı'da reddedilir. Var olan BrowZer rotaları taşınır, `#browzer-users` izni rota taşındıkça kaldırılır ve sürüm yükseltme notu yazılır. Son parça BrowZer'ı kaldırır: imaj, compose servisi, yapılandırma üreticisi, konsol ekranları ve BrowZer'ı anlatan belgeler. Konsol "gizli" sözünü yalnızca `tools/darkprobe` geçince kullanır.
Kabul: atanmış kişi, gelen portu olmayan ve access-service'in ağından ulaşılamayan bir uygulamaya ulaşır; var olan bir BrowZer rotası taşınır ve Kapı'dan açılır / Kapı'nın reddettiği istek kaynağa hiç varmaz; girişi yalnızca Kapı olan rotada, Kapı ile sitenin bağlayıcısı dışındaki kayıtlı bir Ziti kimliği servise ne bağlanabilir ne de onu barındırabilir; girişi "ikisi" olan rotada ek olarak yalnızca atanmış kişinin cihazı bağlanabilir; internetten kaynağa doğrudan bağlantı denemesi (`tools/darkprobe`) başarısız olur; taşınmamış rota varken kaldırma adımı çalışmaz.
Durdurma: Kapı bağlanamıyorsa ya da p95'te 150 ms'den fazla ekliyorsa sahibe dönülür.

**Dilim 7: yayın sihirbazı ve uyumluluk yoklaması.**
7a (B): "adresi yapıştır, kişiyi seç" akışı ve yayının iki yönlü kendi denemesi. Tavsiye niteliğinde uyumluluk yoklaması; kaynak için güven ayarı (sertifika otoritesi ya da sabitlenmiş sertifika). Yoklama isteği yönlendirme izlemez, boyutu ve süresi sınırlıdır, gövde döndürmez ve kullanıcının veri yolundan geçer. Konsol her kontrolü "Hangi kontrol nerede" tablosundaki nitelikle gösterir; forward-auth ile yazılan rotaları "Mevcut parçalara ne olacak" tablosundaki cümleyle işaretler. Uygulama alan adı OpenIDX kökeniyle aynı kayıtlı alan adındaysa sihirbaz bunu uyarı olarak gösterir.
7b (O): siteler arası POST için rota başına yollar ve kökenler (yukarıdaki tablo). CI'da zamanı ölçülen uçtan uca senaryo.
Kabul: uyumluluk kümesindeki uygulamalar (kapsam dışı olanlar hariç) sihirbazla yayınlanır; oturumu olan kullanıcının SAML POST'u adı geçen yolda uygulamaya ulaşır; CI iki süreyi (ilk uygulama, sonraki uygulama) ölçer ve yayımlar / uyumsuz uygulamada sihirbaz nedeni söyler; oturumsuz POST aynı yolda kaynağa gitmez; platformun kendi adresine yönlendirilen yoklama isteği durur ve gövde dönmez.

**Dilim 8: tedarikçinin web oturumu** (B). Ürünün giriş alanındaki (entry wedge, ADR 0001) "onaylı ve kayıtlı" erişim sözünü web uygulamalarına taşır; ADR 0002'ye ve #975'e dayanır. Tedarikçinin yayınlanmış bir web uygulamasına girebilmesi için sponsorun tek kullanımlık onayı gerekir. Her istek, kaynağa iletilmeden önce kalıcı bir günlüğe yazılır; yazma isteklerinin gövdesi mühürlenir. `Authorization`, `Cookie` ve `Set-Cookie` değerleri ile rotada adı geçen form alanları yazılmadan önce maskelenir. Günlüğü okumak ayrı bir yetkidir ve her okuma denetim kaydına yazılır. Günlük yazılamazsa istek reddedilir. WebSocket iletileri ve olay akışının içeriği günlüğe girmez: tedarikçi için WebSocket yükseltmesi varsayılan olarak reddedilir; rota izin verirse konsol o rotayı "kayıtsız kanal" diye gösterir. Sponsor oturumu sonlandırabilir; sonlandırma, görevlendirme bitişi ve onay süresinin dolması açık bağlantıları da keser. Günlük bir HTTP dökümüdür, ekran kaydı değildir. Saklama süresi, maskeleme ve bilgilendirme bu dilimin tasarımında KVKK'ya göre yazılır.
Kabul: görevlendirmesi içindeki onaylı tedarikçi uygulamayı kullanır ve her isteği günlükte görünür; okuma yetkisi olan kişinin okuması denetim kaydına düşer / onaysız, görevlendirme dışında ya da sponsor sonlandırdıktan sonra sonraki istek reddedilir ve açık bağlantı 5 saniye içinde kapanır; günlük yazılamadığında istek kaynağa gitmez; maskelenen başlık ve form alanlarının değeri günlükte görünmez; okuma yetkisi olmayan yönetici günlüğü okuyamaz (403); tedarikçinin WebSocket yükseltmesi izin verilmeyen rotada reddedilir.

**Dilim 9: insan-varlığı penceresi.**
9a (B): kullanıcı doğrulamalı oturum açma vekil oturumuna taşınır; böylece karar, ikinci etkenin ne zaman kanıtlandığını bilir. Rotada işaretli yöntem ve yollar, yalnızca aynı vekil oturumunda, o rota için istenmiş ve son N dakikada OpenIDX kökeninde yapılmış kullanıcı doğrulamalı bir WebAuthn doğrulamasından sonra geçer. Pencere başka uygulamaya ya da kişinin başka oturumuna taşınmaz. Pencereyi yalnızca Kapı'nın imzaladığı tek kullanımlık bir istek açtırır; OpenIDX sayfası hangi uygulamanın istediğini gösterir. Pencere dışındaki yazma işaretli 403 alır; yanıt, `/access/.auth/` önekindeki varlık adımının adresini taşır. Kişi o adrese gider, Kapı tek kullanımlık imzalı isteği üretip OpenIDX kökenine yönlendirir; dönüşte kişi işlemi yineler. OpenIDX'in WebAuthn kimliği kendi tam alan adı değilse ya da kabul edilen kökenler arasında bir uygulama alan adı varsa servis pencereyi açmaz ve bunu açılışta bildirir. Pencere içinde açılan WebSocket pencere kapanınca kesilir; işaretsiz GET ve WebSocket iletileri pencereye bağlı değildir. Denetim kaydı satırları "varlık kanıtlı" ya da "yalnızca oturum" diye etiketlenir.
9b (O): geçiş anahtarı kaydı, var olan bir kimlik bilgisiyle kullanıcı doğrulaması ya da sponsor veya yönetici kayıt bileti ister; parola, TOTP, sihirli bağlantı ve kurtarma akışları bunu karşılamaz.
Kabul: pencere içinde yazma çalışır / pencere dışında ve süre dolunca yazma 403 alır, okuma 200 alır; A uygulaması için açılan pencere B'de yazmaya izin vermez; WebAuthn kimliği bir uygulama alan adının üst alan adıysa pencere açılmaz; parola ve TOTP oturumu, kullanıcı doğrulama bayrağı olmayan doğrulama, uygulama alan adında üretilmiş doğrulama ve Kapı'nın imzalamadığı istek pencereyi açmaz; adımsız geçiş anahtarı kaydı reddedilir.

**Aşama 1 çıkış ölçütleri.** Tedarikçi senaryosu uçtan uca çalışır: tedarikçi, sponsor onayıyla, internete kapalı bir web konsoluna yalnızca tarayıcıyla girer; istekleri günlükte görünür; sponsor sonlandırınca 5 saniyede düşer. İki devreye alma süresi CI'da ölçülmüş ve yayımlanmıştır. BrowZer kaldırılmıştır.

### Yön (planlanmadı)

| Konu | Yeniden ele alma koşulu |
|---|---|
| DBSC ile oturum bağlama | Aşama 1 kapanınca ve bir deneme yapılınca. Kabul "kopyalanan çerez kısa ömrü dolunca çalışmaz" olur; CI'da gerçek tarayıcıyla test edilemez (Linux'ta DBSC yok). |
| OpenIDX kökeninde tarayıcı yardımcısı | Karar 3 (b). Anlık bildirim, tarayıcı satıcısının bildirim servisine çıkış ister; iOS'ta yalnızca Ana Ekran'a eklenen sitede çalışır, bu da bir kurulum adımıdır; kapalı ağda yalnızca açık sekmede çalışır. |
| Ajan kimliği, gizli MCP sunucusu yayınlama, web uygulamalarında ajan şeridi | Aşama 1 kapanınca, talep testi yapılınca ve kendi ADR'si yazılınca. |
| İzole web oturumu ve ajan çalıştırması | ROADMAP'in yeni sütun koşulu (M1 çıkar ve bir tasarım ortağı ister), maliyet ölçümü ve kendi ADR'si. |
| Salt-okunur kip, dosya aktarımı kuralları | Dilim 8 kullanımdayken. |
| Rotaya özgü belirteçle makine erişimi (CLI, uygulamadan uygulamaya) | Bir tasarım ortağı istediğinde; kaynak göstergesinin (RFC 8707) rotaları da kabul etmesini gerektirir. |
| Kaynağa imzalı kimlik beyanı; Kapı'nın yönetim arayüzünden ayrı bir süreç olması | Sızma testi bulgusu ya da çok kuruluşlu kurulum. |
| Havuza bağlı (forward-auth) rotaların Kapı'ya taşınması | Kapı'da birden çok hedefe dağıtım gerektiğinde. |
| Chrome ve Edge ajan politikası paketi; görünür şerit ve filigran | Yönetilen tarayıcı kullanan bir tasarım ortağı. |
| Yüksek erişilebilirlik ve acil durum erişimi (break-glass) | Yüksek erişilebilirlik ROADMAP'te "sonra"; acil durum erişimi ROADMAP'te yok. Aşağıdaki risk satırına bakın. |

## Önceki planlarla uzlaştırma

| 12-14 dilimi | Bu belgede |
|---|---|
| 1, kapıyı kapat | Dilim 1 yalnızca atama kısmını ve "kim reddedilecek" raporunu içerir. `ACCESS_API_REQUIRE_AUTH` açılışı ve dışarıdan yüzey sayımı bu belgede yok; 12-14'teki yerinde bekler. |
| 2, kaynak gizli yayın | Dilim 6 ve 7. 12-14'ün tarayıcı yolu için saydığı telafilerden yalnızca "atanmış kişi" karşılanır (dilim 1). "Her oturumda MFA" ve "kısa oturum" için bu belgede dilim yok: dilim 9 yalnızca işaretli yazmalarda doğrulama ister, çerez ömrü değişmez. İkisi için dilim eklenmesi ya da bedel olarak kabul edilmesi sahibin kararıdır. |
| 3, davet ve `/start`; 4, hızlı federasyon ve gelen SAML; 5, cihaz ajanıyla oturum açınca cihaz kaydı; 6, izle ve yönet | Karar 8'e bağlı; öneri: bekler. Bedeli: bu dört dilim gecikir; bunlardan 12-14 dilim 6, o belgenin "kapı tek hedef olur" riskine karşı saydığı karşılıktır. |
| 4b, eklenti | Karar 4 |

## Doğrulama

- Her dilimin iki yönlü testi CI'da çalışır; veritabanı gerektirenler gerçek PostgreSQL'e karşı.
- Tarayıcı testleri: CI'daki Playwright Chromium, insan-varlığı testleri için sanal doğrulayıcıyla; matris için Firefox ve WebKit derlemeleri; iOS elle, sürüm başına kaydedilerek.
- "Gösterilen = zorlanan" tablosuna Kapı satırları eklenir; olgunluk tablosuna erişim vekili ve uygulama yayınlama satırı eklenir.
- Sızma testi kapsamı (karar 9): kardeş alan adı saldırıları (WebSocket ele geçirme, üst alan adından çerez yerleştirme, çerçeveleme), yayın ve yoklama üzerinden sunucu tarafı istek sahteciliği, oturum açma CSRF'i, `Upgrade` başlığıyla tünel açma, kenar ile kaynak arasında istek kaçakçılığı, overlay'de barındırma izninin ele geçirilmesi.

## Riskler ve durdurma ölçütleri

| Risk | Karşılık | Durdurma ölçütü |
|---|---|---|
| Uygulama başına alan adı bazı uygulamaları bozar: sabit alan adı, mutlak adres, kayıtlı yönlendirme adresleri, alan adına bağlı geçiş anahtarları, Windows tümleşik kimlik doğrulama | Uyumluluk kümesi; uygulamayı kendi alan adında yayınlama seçeneği (karar 6) | Aşama 0 sonunda on uygulamadan en az sekizi uygulamaya özel ayar olmadan çalışmıyorsa Aşama 1 başlamaz |
| Kapı gizli kaynağa bağlanamaz ya da çok gecikme ekler | Dilim 6 iki günlük denemeyle başlar | Dilim 6'daki durdurma ölçütü |
| Kapı tek yüksek değerli hedeftir; TLS orada sonlanır | Aşama 0; karar 9'a göre test ya da öz değerlendirme | Karar 9'da seçilen inceleme tamamlanmadan ve bulduğu kritik bulgular kapanmadan Aşama 1 dilimi birleşmez |
| Kapı tek hata noktasıdır: OpenIDX durunca hiçbir web uygulamasına girilemez | Bugün karşılığı yok; yüksek erişilebilirlik ROADMAP'te "sonra" | Bir tasarım ortağı üretime almadan önce acil durum erişimi yazılır |
| İnsan-varlığı penceresi uygulamaların biçimine ve insanların sabrına bağlıdır | İki haftalık pilot; tasarım ortağı yoksa sahibin kendi kurulumunda, küçük örneklem olarak raporlanır | İnsan yazmalarının %5'inden fazlası reddedilirse pencere bırakılır; yalnızca oturum başında doğrulama kalır ve bunun oturuma binen ajanı durdurmadığı açıkça yazılır |
| İstek günlüğü ve TLS sonlandırma kişisel veri işler | Dilim 8'de saklama, maskeleme, bilgilendirme | KVKK değerlendirmesi yazılmadan günlük açılmaz |
| Kapsam kayması. M1 "yeni özellik yok" der; `main`'deki son 50 commit'in 35'i `feat` öneklidir (Kasım ve Aralık 2026) | Karar 10 | Aşama 0 çıkış ölçütleri karşılanmadan Aşama 1 başlamaz |

## Açık kararlar (sahip verir)

| # | Soru | Seçenekler | Öneri ve bedeli |
|---|---|---|---|
| 1 | Web uygulamalarına kurulumsuz tek yol Kapı olsun, BrowZer kullanımdan kaldırılsın mı? (Cihaz ajanının tüneli "tam gizli" rotalar için kalır.) | (a) Evet. (b) BrowZer sabitlenmiş, isteğe bağlı yol olarak kalsın. (c) BrowZer çatallansın. | **Karar verildi (2026-12-23, @mhmtgngr): (a).** ADR 0005 kabul edildi. Bedeli: tünel tarayıcıda bitmez; TLS Kapı'da sonlanır ve Kapı düz metni görür. Var olan BrowZer rotaları taşınır; ADR 0002'nin planı, #975, tedarikçi yol haritası, README ve `docs/PUBLISHING_A_SERVICE.md` güncellenir. |
| 2 | Bu işin M1 ile ilişkisi | (a) Aşama 0, M1'e yeni bir çıkış ölçütü olarak yazılır; Aşama 1, M3'ün başlama koşuluna bağlanır (#970: #956, #957, #964 ve #965 birleşince). (b) Yalnızca güvenlik düzeltmeleri (dilim 1, 2a ve 3a'nın iki maddesi) hemen yapılır; gerisi M1'den sonra. (c) M1 yeniden tanımlanır. (d) M1'e paralel yürür. Dilim 6 için ayrıca: (i) sağlamlaştırma sayılır ve Aşama 0 ile aynı kurala girer; (ii) özellik sayılır ve Aşama 1'de kalır. | **Karar verildi (2026-12-23, @mhmtgngr): güvenlik düzeltmeleri (dilim 1, 2a ve 3a'nın iki maddesi) hemen; kalanı için (a).** Dilim 6 için öneri (ii) değişmedi ve ayrıca onaylanmadı. Bedeli: M1 on yedi ölçüte çıkar ve açık on bir ölçütten hiçbiri bu işle kapanmaz; hedef tarihi zaten geçti. Bildirilen yedi kusurdan ikisinin birer yarısı Aşama 0'ın sonuna kalır: açık bağlantıların kesilmesi (2b) ve uygulamalar arası istek engeli (5). Aşama 1, #964 ve #965'in kapanmasını da bekler; bu belgede onlar için dilim yok. Dilim 6, 7 ve 9 ROADMAP'te yoktur; birer issue ve sahibin onayını ister. 12-14'ün "kaynak gizli" varsayılanı Aşama 1'e kalır. |
| 3 | Tarayıcıya ne yüklensin? | (a) Hiçbir şey. (b) OpenIDX kökeninde yardımcı: uygulama listesi, onay bildirimi. (c) Her uygulama kökeninde anahtar tutan service worker. | **Şimdi (a); Aşama 1'den sonra (b).** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). (c) önerilmez. Bedeli: (a) ve (b)'de hiçbir tarayıcıda oturum bağlama olmaz; çalınan çerez ömrü boyunca çalışır. DBSC planlanmadı (yön); gelse bile yalnızca Windows ve macOS'taki Chrome ile Edge'i kapsar. |
| 4 | Tarayıcı eklentisi (12-14: "geliştirilecek, önce deneme; deneme erken") | (a) Deneme Aşama 1'in sonuna ertelenir. (b) 12-14'teki sırasıyla yapılır. (c) Vazgeçilir. | **(a).** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). Bu, onaylanmış bir sırayı değiştirir. Bedeli: uygulama kendi iç adresiyle açılmaz; tarayıcıda tutulan anahtar gelmez. |
| 5 | Yayınlanan uygulamanın varsayılanı | (a) Her kurulumda yalnızca atananlar; rotanın özelliği. (b) Kurulum bayrakları belirler. | **(a).** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). Bedeli: var olan kurulumlarda herkese açık kalan rotalar sürüm yükseltmesinde kapanır; bu yüzden önce rapor. |
| 6 | Alan adı ve sertifika | (a) OpenIDX kökeninden ayrı bir kayıtlı alan adında uygulama başına alt alan adı; joker sertifika. (b) Tek alan adı altında yol. (c) Uygulamanın var olan alan adında yayın; alan adı başına sertifika. | **Varsayılan (a); (c) uygulama bazında seçenek.** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). (a)'nın bedeli: mutlak adres ve kayıtlı yönlendirme adresi kullanan uygulamalar ayar ister; joker sertifika için DNS-01 ya da hazır sertifika gerekir. (c) adresi korur; bedeli: uygulama kurumun öteki siteleriyle, çoğu kurulumda OpenIDX kökeniyle de aynı sitede kalır, ve alan adları sertifika şeffaflık kayıtlarında görünür. (b) uygulamaları bozar. Her seçenekte: OpenIDX'in WebAuthn kimliği bugün bir üst alan adıysa onu tam alan adına çevirmek kayıtlı geçiş anahtarlarını geçersiz kılar ve kullanıcılar yeniden kaydolur; çevrilmezse aynı üst alan adındaki bir uygulamanın betiği o kimlik için gerçek bir doğrulama istemi gösterebilir. |
| 7 | Hassas rotalardaki işaretli yazmalarda varlık kanıtı | (a) Kullanıcı doğrulamalı WebAuthn zorunlu. (b) TOTP de kabul. (c) Kapalı. | **(a).** Bedeli: geçiş anahtarı olmayan kullanıcı, tedarikçi dahil, o rotalarda yazamaz; önce kayıt gerekir (9b). (b) oturuma binen ajanı durdurmaz. Oturum açma etkeni bu kararın dışındadır; dış kullanıcılar için 09-28 planının D4 kararında kalır. |
| 8 | 12-14 planının 3, 4, 5 ve 6. dilimleri bu işin arkasına alınsın mı? (O sıra onaylanmıştı.) | (a) Evet, Aşama 1'den sonra. (b) 12-14 sırası korunur; Kapı dilimleri araya girer. (c) Yalnızca dilim 3 (davet) öne alınır. | **(a).** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). Bedeli: davet, hızlı federasyon, cihaz kaydı ve tek izleme ekranı gecikir. |
| 9 | Kapı yolunun bağımsız incelemesi (#959 açık; önerilen kapsamında vekil yolu yok) | (a) #959'un kapsamına vekil yolunun eklenmesi ya da Kapı yoluyla sınırlı ayrı bir sızma testi. (b) O yol için yazılı ASVS öz değerlendirmesi. (c) Beklemek. | **(a), olmazsa (b).** Bedeli: (a) para ve takvim ister; (b) bağımsız değildir; (c)'de "kusurlar kapandı" sözü yalnızca kod okumasına dayanır. |
| 10 | Aşama 0 sürerken `feat` önekli PR'lar birleştirilmesin mi? | (a) Uygulanır. (b) Uygulanmaz. | **(a).** Bedeli: Aşama 0 boyunca (tahminen 7-13 hafta) başka özellik işi durur. |
| 11 | "Kapı" adı konsolda ve belgelerde kullanılsın mı? | (a) Evet. (b) Yalnızca çalışma adı kalır; üründe "uygulama yayınlama" denir. | **(b).** **Devredildi (2026-12-23):** sahip bu iş paketinin seçimlerini oturuma devretti; öneri uygulandı ve birleştirme incelemesinde sahibin onayına tabidir ([plan](2026-12-23-proxy-path-hardening-plan.md) §3). Bedeli: yok; ad sonra da verilebilir. |

ADR 0005 yalnızca karar 1'i kaydeder ve 2026-12-23'te kabul edildi. Karar 2 ROADMAP'e işlendi: Aşama 0, M1'in 17. çıkış ölçütüdür ([#1323](https://github.com/mhmtgngr/openidx/issues/1323)); Aşama 1, M3'ün başlama koşulunu bekler. Karar 3, 4, 5, 6, 8 ve 11 yukarıda "Devredildi" diye işaretlidir; karar 7, 9 ve 10 açıktır.

## Kaynaklar

Kod atıfları `main` @ `8957acd` içindir. Dış kaynaklar 2026-12-22'de okundu.

- BrowZer'ın durumu: <https://openziti.discourse.group/t/could-anyone-explain-the-use-case-for-browzer/5054>, <https://openziti.discourse.group/t/5849>, <https://github.com/openziti/ziti-browzer-runtime> (arşiv notu); Frontdoor: <https://netfoundry.io/docs/frontdoor/intro>
- Service worker ve WebSocket: <https://websockets.spec.whatwg.org/>; WebTransport: <https://www.w3.org/TR/webtransport/>; Safari'nin yedi gün kuralı: <https://webkit.org/blog/10218/full-third-party-cookie-blocking-and-more/>
- DBSC: <https://www.w3.org/TR/dbsc/>, <https://developer.chrome.com/docs/web-platform/device-bound-session-credentials>, <https://chromestatus.com/feature/5140168270413824>
- Vekil ile tarayıcı içi kontrol: <https://learn.microsoft.com/en-us/defender-cloud-apps/in-browser-protection>
- Uygulama başına izolasyon: <https://developers.cloudflare.com/cloudflare-one/access-controls/policies/isolate-application/>
- Pomerium'un MCP rotaları: <https://www.pomerium.com/docs/capabilities/mcp>; resmî derlemelerin lisansı: <https://www.pomerium.com/blog/we-are-changing-how-we-license-pomerium-builds>
- Lisanslar: <https://raw.githubusercontent.com/fosrl/pangolin/HEAD/LICENSE>, <https://raw.githubusercontent.com/netbirdio/netbird/HEAD/LICENSE>
- Ajan tarayıcı tehditleri: <https://brave.com/blog/comet-prompt-injection/>, <https://blog.trailofbits.com/2026/01/13/lack-of-isolation-in-agentic-browsers-resurfaces-old-vulnerabilities/>; tarayıcıların ajan politikaları: <https://support.google.com/chrome/a/answer/16291696>, <https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/copilotbrowseruseallowlist>
- Ajan yetkilendirme: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization.md>, RFC 8693, RFC 8707, RFC 9449, RFC 9728
- OpenZiti'de iptal: <https://openziti.discourse.group/t/existing-session-remains-valid-after-account-is-deactivated-in-external-idp/5999>, <https://netfoundry.io/docs/openziti/learn/core-concepts/security/sessions>
