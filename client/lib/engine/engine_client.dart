import 'models.dart';

/// Thrown when the engine returns a non-2xx response.
class EngineException implements Exception {
  const EngineException(this.status, this.message);

  /// HTTP status code from the control server (or a synthetic code such as
  /// `0` when the socket could not be reached).
  final int status;
  final String message;

  @override
  String toString() => 'EngineException($status): $message';
}

/// Transport-agnostic contract for talking to the local `openidx-agent`
/// control server. The desktop implementation lives in
/// `desktop_engine_client.dart`; tests supply a loopback-HTTP fake.
abstract class EngineClient {
  Future<AgentStatus> status();

  Future<User> login();

  /// Deep-link login for mobile: [loginStart] returns the OAuth authorize URL
  /// the app opens in the system browser; the server redirects to
  /// `openidx://oauth-callback?code=…&state=…`, which the OS routes back to the
  /// app; [loginFinish] takes that full callback URL and returns the signed-in
  /// user. Desktop uses [login] and these throw [UnsupportedError].
  Future<String> loginStart();

  Future<User> loginFinish(String callbackUrl);

  /// Point the engine at [url] before login/enroll. Mobile has no seeded server
  /// config, so the authenticator sign-in and enroll flows call this first.
  /// Desktop resolves the server from its installed config and ignores this.
  Future<void> setServer(String url);

  /// A valid OAuth access token for the signed-in user, refreshed transparently
  /// if needed. The backend REST journeys (governance/mfa/notifications) use
  /// this so they authenticate against the SAME session the engine owns. Throws
  /// [EngineException] when not signed in.
  Future<String> accessToken();

  Future<void> logout();

  /// Enrolls this device with a one-time [code]. On mobile (no seeded config)
  /// [serverUrl] must be supplied so the engine knows which server to target;
  /// desktop resolves it from the installed sidecar config and ignores it.
  Future<EnrollResult> enroll(String code, {String? serverUrl});

  /// Redeems the pending push-MFA enrollment ticket (left by [enroll]) using
  /// this device's push token, so the enrolled phone becomes a push approver in
  /// one step (FastPass convergence). Returns true when a device was registered,
  /// false when there was nothing pending. Mobile-only; desktop is a no-op.
  ///
  /// [onSecret] receives the device secret the server issued, if it did, and the
  /// id of the account it was issued to.
  Future<bool> registerPushDevice(String deviceToken, String platform,
      {Future<void> Function(String secret, String userId)? onSecret});

  /// What the server currently allows this device to do: waiting for approval,
  /// working, trusted, or revoked. Never throws for an ordinary reason — an
  /// unreachable server is a [DeviceState] with `serverReachable: false`, not
  /// an exception, because "I could not ask" must not be shown as a refusal.
  Future<DeviceState> deviceState();

  Future<Posture> posture();

  /// Runs the agent's own diagnosis of why this device cannot connect. With
  /// [fix] it first applies the repairs that are safe to repeat (flush DNS,
  /// restart the agent service). [lang] is "en" or "tr"; null lets the agent
  /// choose from the user's own settings. Desktop only: the phone's engine has
  /// no service or tunnel to look at, so it throws [EngineException].
  Future<DoctorReport> doctor({String? lang, bool fix = false});

  Future<List<PamEntry>> pamList();

  Future<PamConnectResult> pamConnect(String entryId);

  Future<void> pamRequest(String entryId, String reason);

  /// Dials a Ziti service; returns the local address the tunnel is bound to.
  Future<String> zitiDial(String service);

  Future<void> zitiClose(String service);

  /// Release any pooled connections. No-op for stateless implementations.
  void close() {}
}
