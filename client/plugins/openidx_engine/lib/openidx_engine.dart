import 'package:flutter/services.dart';

/// Thin Dart wrapper over the platform [MethodChannel] that fronts the OpenIDX
/// Go engine's gomobile binding (`agent/mobile`).
///
/// Every method maps 1:1 to a package-level function of the gomobile binding,
/// which returns a **JSON string** (or throws a Go `error`). This class does no
/// JSON parsing — that lives in `MobileEngineClient` in the app package, which
/// reuses the Phase-1 `models.dart` `fromJson` factories. Keeping this layer
/// dumb means the desktop and mobile clients decode identical wire shapes.
///
/// Channel errors (a Go error surfaced as [PlatformException], or a `null`
/// where a string was expected) propagate to the caller, which converts them
/// into the app's `EngineException`.
///
/// > This plugin is written to the gomobile contract and **verified in CI**
/// > (see `.github/workflows/client-mobile-build.yml`); it is not built in the
/// > authoring checkout because no Flutter/Dart SDK is present here.
class OpenidxEngine {
  OpenidxEngine({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(_channelName);

  static const String _channelName = 'openidx_engine';

  final MethodChannel _channel;

  /// Invoke [method] and return its non-null String result.
  ///
  /// Throws [MissingPluginException]/[PlatformException] on channel failure and
  /// [StateError] if the native side returns a null/absent string (which would
  /// indicate a binding-contract violation).
  Future<String> _invokeString(String method, [Map<String, Object?>? args]) async {
    final result = await _channel.invokeMethod<String>(method, args);
    if (result == null) {
      throw StateError('openidx_engine.$method returned null');
    }
    return result;
  }

  /// Initialize the engine against the app's per-app config directory. The host
  /// passes the OS sandbox path (see `path_provider`). Idempotent on the Go
  /// side — safe to call on every launch. Returns nothing meaningful (the
  /// gomobile `Start` returns only an error), so we ignore the body.
  ///
  /// The gomobile `Start` takes a second argument this channel does not carry:
  /// the device keystore that seals everything the engine writes. It is
  /// constructed in the NATIVE plugin — `AndroidKeystoreSealer()` in Kotlin,
  /// `KeychainSealer()` in Swift — and never passes through Dart, because a key
  /// Dart could hold is a key in the app's own heap, which is exactly what the
  /// Android Keystore and the iOS Keychain exist to avoid.
  ///
  /// A failure here can therefore be the keystore refusing to prove itself, in
  /// which case the engine has deliberately not started rather than write the
  /// refresh token into the sandbox in the clear.
  Future<void> start(String configDir) async {
    await _channel.invokeMethod<void>('start', <String, Object?>{
      'configDir': configDir,
    });
  }

  /// Configure the target/enrollment server URL before [enroll] (mobile has no
  /// seeded config).
  Future<void> setServer(String url) async {
    await _channel.invokeMethod<void>('setServer', <String, Object?>{'url': url});
  }

  Future<String> status() => _invokeString('status');

  Future<String> login() => _invokeString('login');

  /// Begin the custom-scheme deep-link login (mobile): returns the OAuth
  /// authorize URL the app opens in the system browser. The server redirects to
  /// `openidx://oauth-callback?code=…&state=…`, which the OS routes back to the
  /// app; pass that full callback URL to [loginFinish].
  Future<String> loginStart() => _invokeString('loginStart');

  /// Complete the deep-link login from the received callback URL; returns the
  /// user JSON.
  Future<String> loginFinish(String callbackUrl) =>
      _invokeString('loginFinish', {'callbackUrl': callbackUrl});

  /// A valid OAuth access token for the signed-in user, refreshing transparently
  /// on the Go side if the cached one is expired. The Dart `ApiClient` uses this
  /// so the backend REST journeys authenticate against the SAME session the
  /// engine owns (the engine, not the Dart layer, performed the login). Throws a
  /// [PlatformException] ("not authenticated") when no session is present.
  Future<String> accessToken() => _invokeString('accessToken');

  /// What the server currently allows this device to do: `pending`, `active`,
  /// `suspended`, `revoked`, `not_enrolled`, or `unknown` when it could not be
  /// asked. Returns JSON; see DeviceState in client/lib/engine/models.dart.
  Future<String> deviceState() => _invokeString('deviceState');

  Future<void> logout() async {
    await _channel.invokeMethod<void>('logout');
  }

  Future<String> enroll(String code) =>
      _invokeString('enroll', <String, Object?>{'code': code});

  /// Redeems the pending push-MFA enrollment ticket (left by [enroll]) using
  /// this device's push token, so the enrolled phone becomes a push approver in
  /// one step (FastPass). Returns a small JSON status: `{"registered":true}` or
  /// `{"registered":false,"reason":...}` when there is nothing pending.
  Future<String> registerPushDevice(String deviceToken, String platform) =>
      _invokeString('registerPushDevice', <String, Object?>{
        'deviceToken': deviceToken,
        'platform': platform,
      });

  Future<String> posture() => _invokeString('posture');

  /// Diagnoses why this phone cannot connect: the agent's own checks (name
  /// lookup, reaching the server, the clock, credentials, identity), worded in
  /// [lang] ("en", "tr", or empty for the phone's own). Returns the report JSON
  /// (see DoctorReport in client/lib/engine/models.dart). It changes nothing.
  Future<String> doctor(String lang) =>
      _invokeString('doctor', <String, Object?>{'lang': lang});

  /// The doctor with what the platform's own connectivity report says about
  /// the network; the platform side reads it (Android), or runs the plain
  /// doctor where it cannot (iOS).
  Future<String> doctorOnNetwork(String lang) =>
      _invokeString('doctorOnNetwork', <String, Object?>{'lang': lang});

  Future<String> pamList() => _invokeString('pamList');

  Future<String> pamConnect(String entryId) =>
      _invokeString('pamConnect', <String, Object?>{'entryId': entryId});

  Future<void> pamRequest(String entryId, String reason) async {
    await _channel.invokeMethod<void>('pamRequest', <String, Object?>{
      'entryId': entryId,
      'reason': reason,
    });
  }

  Future<String> zitiDial(String service) =>
      _invokeString('zitiDial', <String, Object?>{'service': service});

  Future<void> zitiClose(String service) async {
    await _channel.invokeMethod<void>('zitiClose', <String, Object?>{
      'service': service,
    });
  }

  /// Tail of the on-device control log (engine/control activity). Used by the
  /// in-app log viewer so users can inspect control logs without adb.
  Future<String> logs() => _invokeString('logs');
}
