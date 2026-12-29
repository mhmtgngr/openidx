// The app's words for the server's diagnosis: a name per ladder stage and a
// title and an action per cause code. They are the tray's English words
// (agent/internal/tray/assist_causes.go), which are the console's
// (diagnose.cause.* and diagnose.stage.*) except where the page says "below".
// TestEveryCauseHasWordsInTheApp (internal/diagnose) fails when the server
// learns a cause this file has no words for.

/// A cause in words: what is wrong, and what to do about it.
class CauseWords {
  const CauseWords(this.title, this.action);
  final String title;
  final String action;
}

const stageWords = <String, String>{
  'network': 'Network',
  'agent': 'Agent',
  'tunnel': 'Tunnel',
  'device_trust': 'Device trust',
  'person': 'You',
  'entitlement': 'Access',
  'service': 'The server',
};

const causeWords = <String, CauseWords>{
  'DEVICE_REVOKED': CauseWords(
      'An administrator has removed this device\'s access.',
      'Contact IT to have the device reinstated.'),
  'DEVICE_SUSPENDED': CauseWords(
      'This device is suspended because it did not meet the security requirements in time.',
      'Fix the items listed for this device under My Devices in the OpenIDX portal, then ask IT to reinstate it.'),
  'DEVICE_PENDING': CauseWords(
      'This device is waiting for an administrator to approve it.',
      'Nothing to do on your side; ask IT to approve the device if it is urgent.'),
  'NO_DEVICE': CauseWords(
      'You have no device registered with OpenIDX.',
      'Choose "Add a device" and follow the steps on the computer you want to connect.'),
  'NOT_ENROLLED': CauseWords(
      'The agent on this device is not registered yet.',
      'Choose "Add a device" and follow the steps on that device.'),
  'AUTH_INVALID': CauseWords(
      'The server no longer accepts this device\'s sign-in.',
      'Register the device again with "Add a device".'),
  'SERVICE_NOT_RUNNING': CauseWords(
      'The OpenIDX agent is not running on the device.',
      'Restart the computer, or ask IT to start the OpenIDX Agent service.'),
  'DEVICE_OFFLINE': CauseWords(
      'The device has not been in touch with OpenIDX recently.',
      'Turn the device on, check that it is online and that the OpenIDX agent is running, then check again.'),
  'NO_NETWORK': CauseWords(
      'The device is not connected to any network.',
      'Turn on Wi-Fi or plug in the network cable, then check again.'),
  'CAPTIVE_PORTAL': CauseWords(
      'The network wants you to sign in on a web page first, as hotel and guest Wi-Fi do.',
      'Open a browser, sign in on the page it shows, then check again.'),
  'NO_INTERNET': CauseWords(
      'The device is on a network, but that network does not reach the internet.',
      'Try another network (a phone hotspot, for example) or restart the modem. If others on the same network have the same problem, tell whoever runs it.'),
  'CLOCK_SKEW': CauseWords(
      'The device\'s clock is wrong by more than five minutes.',
      'Turn on automatic date and time in the system settings.'),
  'DNS_FAIL': CauseWords(
      'The device cannot find the OpenIDX server on its network.',
      'Check that the device is online; if other sites work, try another network and tell IT.'),
  'TLS_INTERCEPTED': CauseWords(
      'The network is intercepting the secure connection, or wants you to sign in first.',
      'Open a browser on the device and complete any Wi-Fi sign-in page. On a company network, ask IT about TLS inspection.'),
  'PROXY_BLOCK': CauseWords(
      'The network\'s proxy asks for a user name and password.',
      'Ask IT for the proxy settings the OpenIDX agent should use.'),
  'NETWORK_BLOCKED': CauseWords(
      'The device\'s network does not let it reach OpenIDX.',
      'Try another network, for example a phone hotspot. If that works, tell IT which network blocked it.'),
  'SERVER_ERROR': CauseWords(
      'OpenIDX itself is reporting an error.',
      'Nothing is wrong with your device. Wait a few minutes and try again.'),
  'DNS_INTERCEPTED': CauseWords(
      'Other software on the device (usually a VPN client) answers DNS questions meant for the secure tunnel.',
      'Applications opened by address still work. For names, ask IT to exempt the tunnel\'s DNS range (100.64.0.0/10) in the VPN client\'s DNS enforcement.'),
  'IDENTITY_EXPIRED': CauseWords(
      'The device\'s network identity is missing or has expired.',
      'Register the device again with "Add a device".'),
  'TUNNEL_NOT_INSTALLED': CauseWords(
      'The secure tunnel component is not installed on the device.',
      'Reinstall the OpenIDX agent, or ask IT for the full installer.'),
  'TUNNEL_DOWN': CauseWords(
      'The secure tunnel on the device is not working.',
      'Restart the computer. If it still fails, tell IT and mention this message.'),
  'AGENT_OUTDATED': CauseWords(
      'The OpenIDX agent on the device is out of date.',
      'Leave the device on and online; it updates itself. Tell IT if this stays for more than a day.'),
  'POSTURE_FAIL': CauseWords(
      'The device does not meet the security requirements.',
      'Fix the items listed for this device under My Devices in the OpenIDX portal; access returns once they pass.'),
  'NOT_ASSIGNED': CauseWords(
      'You have not been given access to this application.',
      'Request access, or ask your manager or IT.'),
  'STEPUP_REQUIRED': CauseWords(
      'This application asks you to confirm your identity again.',
      'Sign in again and complete the extra verification step.'),
  'APPROVAL_REQUIRED': CauseWords(
      'This connection needs approval before each session.',
      'Ask for access; the session can start once an approver says yes.'),
  'MODERATOR_REQUIRED': CauseWords(
      'A moderator has to join this session.',
      'Start the session and wait; it opens when a moderator joins.'),
  'SERVICE_NO_TERMINATOR': CauseWords(
      'The application is not reachable from the OpenIDX network right now.',
      'Nothing is wrong on your side. Tell IT which application does not open.'),
  'POLICY_GAP': CauseWords(
      'The network rules do not yet let your device reach this application.',
      'Nothing is wrong on your side. Tell IT which application does not open.'),
  'TARGET_PORT_CLOSED': CauseWords(
      'The server is not accepting this kind of connection right now.',
      'Tell IT: the remote access service on that server is off or blocked by its own firewall.'),
  'CREDENTIAL_MISSING': CauseWords(
      'No sign-in details are set up for this connection.',
      'Tell IT; they add the account this connection signs in with.'),
  'UNKNOWN': CauseWords(
      'We could not tell what is wrong from here.',
      'On the device, open the OpenIDX tray icon and choose "Why can\'t I connect?", then give IT the support code it shows.'),
};

// The same in Turkish, the words of the tray's stageWordsTR and causeWordsTR.
const stageWordsTr = <String, String>{
  'network': 'Ağ',
  'agent': 'Ajan',
  'tunnel': 'Tünel',
  'device_trust': 'Cihaz güveni',
  'person': 'Kimlik',
  'entitlement': 'Yetki',
  'service': 'Sunucu tarafı',
};

const causeWordsTr = <String, CauseWords>{
  'DEVICE_REVOKED': CauseWords(
      'Bir yönetici bu cihazın erişimini kaldırmış.',
      'Cihazın yeniden etkinleştirilmesi için BT ile görüşün.'),
  'DEVICE_SUSPENDED': CauseWords(
      'Bu cihaz, güvenlik gereksinimlerini süresinde karşılamadığı için askıya alındı.',
      'OpenIDX portalında Cihazlarım altında bu cihaz için listelenen eksikleri giderin, sonra BT\'den yeniden etkinleştirmesini isteyin.'),
  'DEVICE_PENDING': CauseWords(
      'Bu cihaz bir yöneticinin onayını bekliyor.',
      'Sizin yapmanız gereken bir şey yok; acilse BT\'den cihazı onaylamasını isteyin.'),
  'NO_DEVICE': CauseWords(
      'OpenIDX\'e kayıtlı bir cihazınız yok.',
      '"Cihaz ekle"yi seçin ve bağlanmak istediğiniz bilgisayarda adımları izleyin.'),
  'NOT_ENROLLED': CauseWords(
      'Bu cihazdaki ajan henüz kaydedilmemiş.',
      '"Cihaz ekle"yi seçin ve o cihazda adımları izleyin.'),
  'AUTH_INVALID': CauseWords(
      'Sunucu bu cihazın oturumunu artık kabul etmiyor.',
      'Cihazı "Cihaz ekle" ile yeniden kaydedin.'),
  'SERVICE_NOT_RUNNING': CauseWords(
      'OpenIDX ajanı cihazda çalışmıyor.',
      'Bilgisayarı yeniden başlatın ya da BT\'den OpenIDX Agent servisini başlatmasını isteyin.'),
  'DEVICE_OFFLINE': CauseWords(
      'Cihaz bir süredir OpenIDX ile iletişim kurmadı.',
      'Cihazı açın, internete bağlı olduğunu ve OpenIDX ajanının çalıştığını kontrol edin, sonra yeniden denetleyin.'),
  'NO_NETWORK': CauseWords(
      'Cihaz hiçbir ağa bağlı değil.',
      'Wi-Fi\'yi açın ya da ağ kablosunu takın, sonra tekrar denetleyin.'),
  'CAPTIVE_PORTAL': CauseWords(
      'Ağ, otel ve misafir Wi-Fi\'larında olduğu gibi önce bir web sayfasında oturum açmanızı istiyor.',
      'Bir tarayıcı açın, gösterdiği sayfada oturum açın, sonra tekrar denetleyin.'),
  'NO_INTERNET': CauseWords(
      'Cihaz bir ağa bağlı, ama bu ağın internet bağlantısı yok.',
      'Başka bir ağ deneyin (örneğin telefon hotspot\'u) ya da modemi yeniden başlatın. Aynı ağdaki başkalarında da sorun varsa ağı yöneten kişiye bildirin.'),
  'CLOCK_SKEW': CauseWords(
      'Cihazın saati beş dakikadan fazla yanlış.',
      'Sistem ayarlarından otomatik tarih ve saati açın.'),
  'DNS_FAIL': CauseWords(
      'Cihaz bulunduğu ağda OpenIDX sunucusunu bulamıyor.',
      'Cihazın internete bağlı olduğunu kontrol edin; başka siteler açılıyorsa başka bir ağ deneyin ve BT\'ye bildirin.'),
  'TLS_INTERCEPTED': CauseWords(
      'Ağ güvenli bağlantının arasına giriyor ya da önce oturum açmanızı istiyor.',
      'Cihazda bir tarayıcı açıp varsa Wi-Fi giriş sayfasını tamamlayın. Şirket ağındaysanız BT\'ye TLS denetimini sorun.'),
  'PROXY_BLOCK': CauseWords(
      'Ağdaki vekil sunucu (proxy) kullanıcı adı ve parola istiyor.',
      'OpenIDX ajanının kullanacağı proxy ayarlarını BT\'den isteyin.'),
  'NETWORK_BLOCKED': CauseWords(
      'Cihazın bulunduğu ağ OpenIDX\'e ulaşmasına izin vermiyor.',
      'Başka bir ağ deneyin, örneğin telefon hotspot\'u. Orada çalışıyorsa hangi ağın engellediğini BT\'ye bildirin.'),
  'SERVER_ERROR': CauseWords(
      'OpenIDX\'in kendisi hata veriyor.',
      'Cihazınızda bir sorun yok. Birkaç dakika bekleyip tekrar deneyin.'),
  'DNS_INTERCEPTED': CauseWords(
      'Cihazdaki başka bir yazılım (genellikle bir VPN istemcisi) güvenli tünele giden DNS sorularını kendisi cevaplıyor.',
      'Adresle açılan uygulamalar çalışmaya devam eder. Adlar için BT\'den VPN istemcisinin DNS zorlamasında tünelin DNS aralığı (100.64.0.0/10) için istisna tanımlamasını isteyin.'),
  'IDENTITY_EXPIRED': CauseWords(
      'Cihazın ağ kimliği yok ya da süresi dolmuş.',
      'Cihazı "Cihaz ekle" ile yeniden kaydedin.'),
  'TUNNEL_NOT_INSTALLED': CauseWords(
      'Güvenli tünel bileşeni cihazda kurulu değil.',
      'OpenIDX ajanını yeniden kurun ya da BT\'den tam kurulum paketini isteyin.'),
  'TUNNEL_DOWN': CauseWords(
      'Cihazdaki güvenli tünel çalışmıyor.',
      'Bilgisayarı yeniden başlatın. Yine çalışmazsa BT\'ye bu iletiyle birlikte bildirin.'),
  'AGENT_OUTDATED': CauseWords(
      'Cihazdaki OpenIDX ajanı güncel değil.',
      'Cihazı açık ve çevrimiçi bırakın; kendini günceller. Bir günden uzun sürerse BT\'ye bildirin.'),
  'POSTURE_FAIL': CauseWords(
      'Cihaz güvenlik gereksinimlerini karşılamıyor.',
      'OpenIDX portalında Cihazlarım altında bu cihaz için listelenen eksikleri giderin; düzelince erişim geri gelir.'),
  'NOT_ASSIGNED': CauseWords(
      'Bu uygulama için size erişim verilmemiş.',
      'Erişim isteyin ya da yöneticinize veya BT\'ye sorun.'),
  'STEPUP_REQUIRED': CauseWords(
      'Bu uygulama kimliğinizi yeniden doğrulamanızı istiyor.',
      'Yeniden oturum açıp ek doğrulama adımını tamamlayın.'),
  'APPROVAL_REQUIRED': CauseWords(
      'Bu bağlantı her oturumdan önce onay istiyor.',
      'Erişim isteyin; onaylayan kabul edince oturum başlayabilir.'),
  'MODERATOR_REQUIRED': CauseWords(
      'Bu oturuma bir gözetmenin katılması gerekiyor.',
      'Oturumu başlatıp bekleyin; gözetmen katılınca açılır.'),
  'SERVICE_NO_TERMINATOR': CauseWords(
      'Uygulamaya şu anda OpenIDX ağından ulaşılamıyor.',
      'Sizin tarafınızda bir sorun yok. Hangi uygulamanın açılmadığını BT\'ye bildirin.'),
  'POLICY_GAP': CauseWords(
      'Ağ kuralları cihazınızın bu uygulamaya ulaşmasına henüz izin vermiyor.',
      'Sizin tarafınızda bir sorun yok. Hangi uygulamanın açılmadığını BT\'ye bildirin.'),
  'TARGET_PORT_CLOSED': CauseWords(
      'Sunucu şu an bu tür bağlantıyı kabul etmiyor.',
      'BT\'ye bildirin: o sunucudaki uzak erişim hizmeti kapalı ya da sunucunun kendi güvenlik duvarı engelliyor.'),
  'CREDENTIAL_MISSING': CauseWords(
      'Bu bağlantı için oturum açma bilgisi tanımlı değil.',
      'BT\'ye bildirin; bu bağlantının kullanacağı hesabı onlar ekler.'),
  'UNKNOWN': CauseWords(
      'Sorunun ne olduğunu buradan anlayamadık.',
      'Cihazda OpenIDX tepsi simgesini açıp "Neden bağlanamıyorum?"u seçin, sonra gösterdiği destek kodunu BT\'ye verin.'),
};
