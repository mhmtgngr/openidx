import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../engine/engine_client.dart';
import '../engine/engine_client_factory.dart';
import '../engine/engine_supervisor.dart';
import '../engine/models.dart';
import '../mobile/push_setup.dart';
import '../mobile/push_token_service.dart';

/// Resolves the push token used to auto-register the enrolled phone as a push
/// approver. Delivery is the self-hosted ntfy topic, so the token is a stable
/// synthetic id rather than a provider token. Overridable in tests.
final pushTokenServiceProvider = Provider<PushTokenService>(
  (ref) => PushTokenService(),
);

/// The active [EngineSupervisor] on **desktop**. Overridden at app boot in
/// `main.dart` with a supervisor that has already spawned/attached the engine.
///
/// On **mobile** there is no external engine process to supervise (the engine
/// is linked in-process via the gomobile plugin), so this provider is left
/// un-overridden and `engineClientProvider` falls back to the factory instead.
final engineSupervisorProvider = Provider<EngineSupervisor?>((ref) => null);

/// The [EngineClient] the UI talks to.
///
/// Desktop boot overrides [engineSupervisorProvider], so we reuse the
/// supervisor's already-started client. Mobile leaves it null, so we build the
/// transport for the current platform via [EngineClientFactory] (which returns
/// [MobileEngineClient] on iOS/Android).
final engineClientProvider = Provider<EngineClient>((ref) {
  final supervisor = ref.watch(engineSupervisorProvider);
  if (supervisor != null) return supervisor.client;
  final client = const EngineClientFactory().create();
  ref.onDispose(client.close);
  return client;
});

/// How often to re-poll `/status`.
const _statusPollInterval = Duration(seconds: 5);

/// Streams agent status, re-polling on an interval. Emits the last known good
/// value across transient failures so the UI does not flap.
final statusProvider = StreamProvider<AgentStatus>((ref) async* {
  final engine = ref.watch(engineClientProvider);
  AgentStatus? last;
  while (true) {
    try {
      last = await engine.status();
      yield last;
    } on EngineException {
      if (last != null) {
        yield last;
      } else {
        yield AgentStatus.unknown;
      }
    }
    await Future<void>.delayed(_statusPollInterval);
  }
});

/// Convenience: the current status value (or [AgentStatus.unknown]).
final currentStatusProvider = Provider<AgentStatus>((ref) {
  return ref.watch(statusProvider).valueOrNull ?? AgentStatus.unknown;
});

/// What the server currently allows this device to do. Auto-refreshes whenever
/// enrollment/login state flips, so the banner follows an approval or a revoke
/// without the user restarting the app.
final deviceStateProvider = FutureProvider<DeviceState>((ref) async {
  ref.watch(currentStatusProvider);
  final engine = ref.watch(engineClientProvider);
  return engine.deviceState();
});

/// Device posture. Auto-refreshes whenever status changes.
final postureProvider = FutureProvider<Posture>((ref) async {
  // Recompute posture when enrollment/login state flips.
  ref.watch(currentStatusProvider);
  final engine = ref.watch(engineClientProvider);
  return engine.posture();
});

/// PAM entries available to the signed-in user.
final pamEntriesProvider = FutureProvider<List<PamEntry>>((ref) async {
  final status = ref.watch(currentStatusProvider);
  if (!status.loggedIn) return const <PamEntry>[];
  final engine = ref.watch(engineClientProvider);
  return engine.pamList();
});

/// Imperative actions surfaced to the UI. Refreshes derived providers after
/// mutating engine state.
final engineActionsProvider = Provider<EngineActions>((ref) {
  return EngineActions(ref);
});

class EngineActions {
  EngineActions(this._ref);

  final Ref _ref;

  EngineClient get _engine => _ref.read(engineClientProvider);

  Future<void> _refreshAll() async {
    _ref.invalidate(statusProvider);
    _ref.invalidate(postureProvider);
    _ref.invalidate(pamEntriesProvider);
  }

  Future<User> login() async {
    final user = await _engine.login();
    await _refreshAll();
    return user;
  }

  /// Point the engine at [url] before signing in (mobile has no seeded server).
  Future<void> setServer(String url) => _engine.setServer(url);

  /// Mobile deep-link login: returns the OAuth authorize URL to open in a
  /// browser.
  Future<String> loginStart() => _engine.loginStart();

  /// Mobile deep-link login: exchanges the received `openidx://oauth-callback`
  /// URL for a session, then refreshes state.
  Future<User> loginFinish(String callbackUrl) async {
    final u = await _engine.loginFinish(callbackUrl);
    await _refreshAll();
    return u;
  }

  Future<void> logout() async {
    await _engine.logout();
    await _refreshAll();
  }

  Future<EnrollResult> enroll(String code, {String? serverUrl}) async {
    final result = await _engine.enroll(code, serverUrl: serverUrl);
    // FastPass convergence: the enrolled phone auto-registers as a push-MFA
    // approver in the same step. Best-effort — a failure here (no push token,
    // no pending ticket, transient network) must never fail the enrollment.
    unawaited(_autoRegisterPush());
    await _refreshAll();
    return result;
  }

  /// Resolves this device's push token and redeems the pending push-enroll
  /// ticket so the enrolled phone becomes an approver. Swallows all errors.
  Future<void> _autoRegisterPush() async {
    try {
      final push = await _ref.read(pushTokenServiceProvider).resolve();
      if (push == null) return; // desktop / unsupported platform
      await _ref
          .read(pushRegistrarProvider)
          .redeemTicket(_engine, push.token, push.platform);
      _ref.invalidate(statusProvider);
    } catch (_) {
      // Non-fatal: enrollment already succeeded; push can be set up later.
    }
  }

  Future<PamConnectResult> pamConnect(String entryId) =>
      _engine.pamConnect(entryId);

  Future<void> pamRequest(String entryId, String reason) =>
      _engine.pamRequest(entryId, reason);
}
