# Kolay dağıtım: davet et, tarayıcıdan aç, uygulamalar internete kapalı (tasarım)

Tarih: 2026-12-14. Durum: sahip onayladı. Her dilim kendi tasarımı ve uygulama planıyla yürür.

## Amaç ve neden

Yapay zekâ destekli saldırılar arttı; açıklıkları tek tek izleyip yamaya yetişmek zorlaştı. Hedef, yamaya yetişmek yerine yüzeyi küçültmek: uygulamalar internete kapatılır, internete açık tek şey OpenIDX'in kapısı olur. Bunun için OpenIDX kullanıcılara çok kolay dağıtılmalı, başka kimlik sistemleriyle hızlı bağlanmalı ve yöneticinin işi "erişimi izle ve yönet" olmalı. Bugünkü en büyük engel ajan dağıtımı.

## Sahip kararları

- İlk hedef: **kişisel / yönetilmeyen cihazlar** ve **dış kurum kullanıcıları**. Şirket cihazları (GPO/Intune ile sessiz ajan) mevcut planla sonra gelir.
- Kullanıcıların admin yetkisi karışık ya da bilinmiyor: iki durum da çalışmalı.
- Windows kurulum dosyası şimdilik genel bir sertifikayla imzalanmıyor.
- Federasyon önceliği: AD FS / başka kurum OIDC, sonra SAML.
- Merkez OpenIDX'tir; Entra ID ve diğer kimlik kaynakları onun arkasında durur. Uygulamalar yalnızca OpenIDX'i tanır.
- Tarayıcı eklentisi geliştirilecek (önce deneme).

## Araştırma özeti (2026-12)

- **Tehdit.** CSO'nun aktardığına göre CVE yayınından istismara kadar geçen ortanca süre 2025'te 120 günden 2026'nın ilk yarısında 80 güne indi. VulnCheck'e göre istismar edilen açıkların yaklaşık %23'ü yayın gününde ya da öncesinde istismar edildi. VPN ve güvenlik duvarı gibi kenar cihazları önde gelen hedef. Asıl hızlanan, yama yayınlandıktan sonraki istismar.
- **Rakipler ajanı nasıl dağıtıyor** (Tailscale, Cloudflare, NetBird, Twingate). Yönetilen cihazda MDM/GPO sessiz kurar. Kişinin kendi cihazında kullanıcı indirir ve ilk açılışta SSO ile oturum açar; cihaz o kimlikle kaydolur. Kod ya da sunucu adresi yazdıran yok. NetBird'in uyarısı: anahtarla kaydolan cihazın arkasında kullanıcı olmaz, kullanıcı bazlı ilke işlemez.
- **Yönetilmeyen cihaz ve dış kullanıcı.** Palo Alto, Check Point, Cisco, Versa ve Cloudflare bu grubu tarayıcıdan, kurulumsuz alıyor. Zayıf yanı cihaz durumunun güvenilir ölçülememesi; MFA ve dar yetkiyle telafi ediliyor.
- **Windows.** Tünel sürücüsü ve servis admin ister; genel sertifikayla imzalanmamış dosya SmartScreen uyarısı verir. İkisi birlikte, yönetilmeyen Windows'ta "tek tık ajan kurulumu"nu engelliyor.

## Bugün ne var

| Konu | Durum |
|---|---|
| Ajansız web erişimi | Var: BrowZer ve kimlik denetimli vekil (`web/admin-console/src/pages/app-publish.tsx`). RDP/SSH tarayıcıda Guacamole ile. |
| Gizli yayın (ajan tüneli) | Var: `POST /network-resources/publish`, `internal/access/dark_publish.go` |
| Cihaz ekleme sihirbazı | Var: `pages/add-device.tsx` (işletim sistemi algılama, indirme, `openidx://enroll` bağlantısı, QR, tek kullanımlık kod) |
| Sessiz kurulum | Var: MSI özellikleri, Intune/GPO kılavuzları (`docs/runbooks/agent-*.md`), filo anahtarları |
| Otomatik güncelleme | Var: imzalı `latest.json`, kanal, sabitleme, kademeli yayılım |
| Gelen OIDC federasyonu | Var: `internal/federation/oidcrp`, anında kullanıcı açma, grup eşleme, e-posta alan adına göre yönlendirme, kaynak başına "üst MFA'ya güven". Şablonlar: Entra ID, AD FS, Google, Keycloak, genel OIDC. |
| Gelen SAML | Yok (`docs/FEDERATION-INBOUND.md`) |
| Davet | Yalnızca hesap daveti; uygulamalara ya da cihaz kaydına götürmüyor |
| Ajanla oturum açınca kayıt | Yok: `openidx-agent login` oturum açar, cihazı kaydetmez |
| macOS / iOS | Dağıtılabilir paket yok. Android: APK elle; mağaza yok. |
| İzleme sayfaları | Var ama dağınık: `user-access-360`, `assignment-report`, `access-reviews`, `sessions-admin`, `unified-audit` |
| Tarayıcı eklentisi | Yok |

## Yaklaşımlar

| | Yaklaşım | Karar |
|---|---|---|
| **A (seçilen)** | Çoğu kullanıcı için ajanı gereksiz kıl: tarayıcıdan giriş varsayılan, eklenti hafif katman, ajan yalnızca gerekene | Hedef grupta kurulum engelini kaldırır; imza ve admin sorununa takılmaz. |
| B | Ajanı herkese kolaylaştır (imza, admin'siz sürücüsüz istemci) | Elendi: imza kararı yok; sürücüsüz tünel istemcisi büyük iş. İhtiyaç ölçülürse ayrı karar. |
| C | Önce şirket cihazları (GPO), kişisel cihazlar sonra | Elendi: sahibin ilk hedefi kişisel cihazlar ve dış kullanıcılar. |

## Erişim modeli

| Kim | Nasıl girer | Uygulama internette görünür mü |
|---|---|---|
| Dış kurum kullanıcısı | Tarayıcı, kendi kurumunun kimliğiyle + OpenIDX MFA. Kurulum yok. | Hayır; yalnızca OpenIDX kapısı açık |
| Kişisel cihazlı çalışan | Tarayıcı; isterse eklenti ya da ajan | Hayır |
| Telefon | Uygulama ya da tarayıcı | Hayır |
| Şirket cihazı | GPO/Intune ile sessiz ajan (ve zorla kurulan eklenti) | Hayır; ajan tüneli |

İki gizlilik düzeyi:
- **Kaynak gizli (yeni varsayılan):** uygulamanın internete açık portu yoktur; yalnızca OpenIDX üzerinden, oturum açmış ve atanmış kişiye tarayıcıda açılır.
- **Tam gizli:** yalnızca kayıtlı cihazdaki ajan tünelinden. Yönetici uygulama başına seçer (yönetim arayüzleri, hassas sistemler).

Bu, önceki "varsayılan yalnızca ajan tüneli, tarayıcı birkaç istisna" kararının yerini alır. Bedeli: OpenIDX kapısı tek hedef olur; bu yüzden kapının oturum öncesi yüzeyi küçültülür ve sürekli ölçülür (dilim 1 ve 6).

## Tarayıcı eklentisi

Mağazadan tek tıkla kurulur, admin istemez, paketi mağaza imzalar, güncellemeyi mağaza yapar. Şirket cihazlarında tarayıcı ilkesiyle zorla kurulabilir.

Ne yapar:
1. **Uygulamaya yönlendirme.** Belirli iç adresleri OpenIDX kapısındaki kimlik doğrulamalı uçtan geçirir. Uygulama kendi adresiyle, değiştirilmeden açılır.
2. **Tanınan tarayıcı.** Dışarı çıkarılamayan bir anahtar tutar; çalınan oturum çerezi başka tarayıcıda işe yaramaz.
3. **Uygulamalarım.** Araç çubuğunda liste, oturum durumu, "neden açılmıyor" cevabı.

Sınırları:
- Yalnızca tarayıcı trafiği; RDP/SSH tarayıcıda Guacamole ile ya da ajanla kalır.
- Antivirüs ve disk şifreleme gibi cihaz denetimlerini okuyamaz; bunu isteyen uygulama "tam gizli" kalır.
- Android Chrome'da çalışmaz.
- Kapıda yeni bir internet yüzü açar (yönlendirme ucu); yüzey sayımına girer ve açık vekil olmamalıdır.
- **Teknik risk:** Chrome'un Manifest V3 düzeninde vekile kimlik sunma olayının (`webRequest.onAuthRequired`) bazı sürümlerde tutarsız tetiklendiği bildirilmiş. Bu yüzden önce atılacak bir deneme yapılır; tutmazsa (1) düşer, (2) ve (3) kalır.

## Kapsam dışı

- Admin'siz çalışan sürücüsüz tünel istemcisi.
- İmzasız dosyayı güvenilir gösteren geçici çözümler. İmza kararı değişene kadar Windows ajanı kişisel cihazda isteğe bağlı kalır ve davet sayfası uyarıyı açıkça söyler.

## Dilimler

| # | Dilim | İçerik | Ana yerler |
|---|---|---|---|
| 1 | Kapıyı kapat | `ACCESS_API_REQUIRE_AUTH` ve `ACCESS_ASSIGNMENT_ENFORCE`: önce "açılsaydı kimi reddederdi" raporu, sonra açma. Dışarıdan yüzey sayımı. İnsan davet etmeden önce şart. | `docs/runbooks/enforce-rollout.md`, `pages/enforcement.tsx`, `docs/GOING_DARK_RUNBOOK.md` |
| 2 | Kaynak gizli yayın | Yayın formunda varsayılan "kaynak gizli", seçenek "tam gizli". Tarayıcı yolunda telafi: her oturumda MFA, kısa oturum, yalnızca atanmış kişi. Tek "İnternete açık kapılar" listesi. | `pages/app-publish.tsx`, `internal/access/dark_publish.go` |
| 3 | Davet et | Yönetici kişi ya da grup seçer; e-posta gider. Bağlantı `/start` sayfasına götürür: oturum aç → uygulamalar tarayıcıda açılır. İsteğe bağlı "bu cihaza kur" adımı. Toplu davet ve durum. | `internal/identity` (davet), `internal/email/templates`, yeni `pages/start.tsx`, `pages/add-device.tsx` |
| 4 | Hızlı federasyon | Sihirbaz (adres yapıştır → keşif → deneme girişi), gelen SAML, "ortak kurum ekle" tek ekranı, Entra ID kılavuzu. | `internal/federation/oidcrp`, yeni `internal/federation/samlsp`, `pages/federation-config.tsx` |
| 4b | Tarayıcı eklentisi | Deneme; tutarsa eklenti, sunucuda yönlendirme ucu ve tarayıcı kaydı, davet sayfasında adım, mağaza yayını, zorla kurulum kılavuzu. | yeni `extension/`, yeni `internal/access/browser_gateway.go` |
| 5 | Ajan: oturum aç, kaydol | İlk açılışta tarayıcıda oturum; cihaz o kişiye kaydolur, kod yazılmaz. Telefon için mağaza yayını. | `agent/cmd/openidx-agent`, `internal/access/agent_api.go`, `enroll_session.go`, `client/lib/ui/screens/enroll_screen.dart` |
| 6 | İzle ve yönet | Tek "Erişim" ekranı: kim neye yetkili, son kullanım, hangi yol, hangi kurum. Kullanılmayan yetkiler. Kapının internete açık bileşenleri için açıklık takibi. | `pages/user-access-360.tsx`, `internal/governance` |

Sıra: 1 → 2 → 3 → 4 → 4b → 5 → 6. Dilim 4, 2 ve 3 ile paralel yürüyebilir. 4b'nin denemesi dilim 1 ile birlikte, erken yapılır.

## Açık kararlar (engellemez)

- Telefon mağazası hesapları (Google Play, Apple).
- Windows için genel kod imzası.
- İlk ortak kurumun kimlik sistemi OIDC mi SAML mi: dilim 4'ün iç sırasını belirler.

## Doğrulama

- **1:** oturumsuz API çağrısı 401 alır; atanmamış kullanıcı uygulamayı açamaz. Dışarıdan tarama, bilinçli açık kapılar listesiyle birebir aynı.
- **2:** uygulamanın asıl adresine internetten bağlantı kurulamaz; OpenIDX üzerinden atanmış kişi açar, atanmamış açamaz.
- **3:** davet e-postasından ilk uygulamaya kadar kurulum yok, en çok bir oturum açma. Davet bağlantısı kişiye bağlı, süreli, tek kullanımlık.
- **4:** deneme kimlik sağlayıcısına karşı OIDC ve SAML girişi; sahte imza, yanlış alıcı ve süresi geçmiş yanıt reddedilir.
- **4b:** admin'siz bir Windows hesabında, Chrome ve Edge'de gizli bir uygulama kendi adresiyle açılır; eklenti ya da oturum yokken açılmaz; 50 ardışık açılışta kimlik sunma hatası sıfır; yönlendirme ucu listede olmayan adrese geçit vermez.
- **5:** kurulum sonrası tek oturum açmayla cihaz o kişiye bağlı görünür.
- Her dilim önce testle yazılır; birleştirme ve kuruluma her seferinde sahibin açık onayı gerekir.

## Kaynaklar

- [CSO: yapay zekâ n-day saldırılarını hızlandırıyor](https://www.csoonline.com/article/4230247/ai-accelerates-n-day-attacks-as-flaw-disclosures-and-exploits-double.html)
- [Cybernews: VulnCheck raporu](https://cybernews.com/news/vulnerabilities-exploited-before-disclosure/)
- [NetBird: MDM ile yayma](https://docs.netbird.io/use-cases/deployment/mdm-rollout)
- [Tailscale: Intune ile dağıtım](https://tailscale.com/kb/1327/mdm-microsoft-intune)
- [Cloudflare One istemcisi: MDM parametreleri](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/warp/deployment/mdm-deployment/parameters/)
- [Twingate: yönetilen Windows cihazları](https://www.twingate.com/docs/windows-managed-devices)
- [Cloudflare: istemcisiz erişim](https://developers.cloudflare.com/learning-paths/clientless-access/concepts/what-is-clientless-access/)
- [Fortinet: istemcili ve istemcisiz ZTNA](https://www.fortinet.com/blog/business-and-technology/client-vs-clientless-zero-trust-network-access)
- [Chrome: eklentiler için proxy API](https://developer.chrome.com/docs/extensions/reference/api/proxy)
- [Chromium eklenti grubu: vekil kimlik doğrulama](https://groups.google.com/a/chromium.org/g/chromium-extensions/c/2qnp9tzO3tk) ve [tutarsız tetiklenme bildirimi](https://groups.google.com/a/chromium.org/g/chromium-extensions/c/F4sl4I_se14)
