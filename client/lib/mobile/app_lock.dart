import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

/// Biometric app-lock state.
///
/// This is an authenticator app, so being locked out of it is worse than the
/// marginal protection a lock provides. Two safety rules follow:
///   1. **Opt-in** — the lock is OFF by default; the user enables it in Settings.
///   2. **Fail-open** — if biometrics/device-credential aren't available or the
///      prompt keeps failing (common on old Android), the lock overlay always
///      offers a "Continue" escape so the user is never trapped out.
///
/// [strict] turns the second rule around for whoever wants the lock to hold:
/// no escape, and a phone that cannot authenticate stays locked until it can.
/// It can only be turned on by unlocking, so it is never set on a phone where
/// unlocking does not work.
class AppLockState {
  const AppLockState({
    required this.enabled,
    required this.locked,
    required this.available,
    this.unlockFailed = false,
    this.strict = false,
    this.ready = true,
  });

  /// User preference: is the biometric lock turned on at all? Default false.
  final bool enabled;

  /// Whether the lock overlay is currently blocking the UI.
  final bool locked;

  /// Whether any local authentication (biometric or device credential) exists.
  final bool available;

  /// True once an unlock attempt has failed — surfaces the "Continue" escape so
  /// a device where auth doesn't work can still get in.
  final bool unlockFailed;

  /// The lock fails closed: there is no way around it but unlocking.
  final bool strict;

  /// False until the stored settings are read. The app is covered until then,
  /// so that a locked app does not show its content while it starts.
  final bool ready;

  /// The overlay offers the fail-open escape when auth isn't available at all,
  /// or after at least one failed unlock attempt. Never when [strict].
  bool get canBypass => !strict && (!available || unlockFailed);

  AppLockState copyWith({
    bool? enabled,
    bool? locked,
    bool? available,
    bool? unlockFailed,
    bool? strict,
  }) =>
      AppLockState(
        enabled: enabled ?? this.enabled,
        locked: locked ?? this.locked,
        available: available ?? this.available,
        unlockFailed: unlockFailed ?? this.unlockFailed,
        strict: strict ?? this.strict,
      );
}

class AppLockController extends StateNotifier<AppLockState> {
  AppLockController({
    LocalAuthentication? auth,
    FlutterSecureStorage? storage,
    this.idleTimeout = const Duration(minutes: 2),
  })  : _auth = auth ?? LocalAuthentication(),
        _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(encryptedSharedPreferences: true),
            ),
        // Start unlocked: the lock is opt-in, so nothing blocks until _init
        // confirms the user enabled it AND the device supports auth.
        super(const AppLockState(
            enabled: false, locked: false, available: false, ready: false)) {
    _init();
  }

  final LocalAuthentication _auth;
  final FlutterSecureStorage _storage;
  final Duration idleTimeout;
  DateTime? _backgroundedAt;

  static const _kEnabled = 'openidx.applock_enabled';
  static const _kStrict = 'openidx.applock_strict';

  Future<void> _init() async {
    final enabled = await _readFlag(_kEnabled);
    if (!enabled) {
      state = const AppLockState(enabled: false, locked: false, available: false);
      return;
    }
    final supported = await _isSupported();
    // Enabled + supported → lock and prompt. Enabled but the device can't
    // authenticate → fail-open (don't trap the user), unless the lock is strict.
    final strict = await _readFlag(_kStrict);
    state = AppLockState(
        enabled: true,
        available: supported,
        locked: supported || strict,
        strict: strict);
    if (supported) {
      await unlock();
    }
  }

  Future<bool> _readFlag(String key) async {
    try {
      return (await _storage.read(key: key)) == 'true';
    } on Object {
      return false;
    }
  }

  Future<bool> _isSupported() async {
    try {
      final canCheck = await _auth.canCheckBiometrics;
      final supported = await _auth.isDeviceSupported();
      return canCheck || supported;
    } on Object {
      // Old Android / plugin error → treat as unavailable (fail-open).
      return false;
    }
  }

  /// Turn the biometric lock on/off (persisted). Turning it on locks immediately
  /// (and prompts); turning it off clears the lock.
  Future<void> setEnabled(bool enabled) async {
    try {
      await _storage.write(key: _kEnabled, value: enabled ? 'true' : 'false');
    } on Object {
      // Non-fatal: apply in-memory even if persistence fails.
    }
    if (!enabled) {
      await _writeStrict(false);
      state = const AppLockState(enabled: false, locked: false, available: false);
      return;
    }
    final supported = await _isSupported();
    state = AppLockState(enabled: true, available: supported, locked: supported);
    if (supported) await unlock();
  }

  Future<bool> _writeStrict(bool strict) async {
    try {
      await _storage.write(key: _kStrict, value: strict ? 'true' : 'false');
      return true;
    } on Object {
      return false;
    }
  }

  /// Makes the lock fail closed, or open again. Turning it on needs a working
  /// unlock first; false means it was not turned on.
  Future<bool> setStrict(bool strict) async {
    if (!state.enabled) return false;
    if (strict) {
      if (!await _isSupported()) return false;
      state = state.copyWith(available: true);
      if (!await unlock()) {
        // Nothing was locked and nothing changes: the setting stays off.
        state = state.copyWith(unlockFailed: false);
        return false;
      }
    }
    if (!await _writeStrict(strict)) return false;
    state = state.copyWith(strict: strict);
    return true;
  }

  /// Prompt for biometrics/device credential. On success, unlock. On failure,
  /// set [AppLockState.unlockFailed] so the overlay reveals the escape.
  Future<bool> unlock() async {
    if (!state.available) {
      if (!state.strict) {
        state = state.copyWith(locked: false);
        return true;
      }
      // Strict: the person may have set up a screen lock since.
      if (!await _isSupported()) {
        state = state.copyWith(unlockFailed: true);
        return false;
      }
      state = state.copyWith(available: true);
    }
    try {
      final ok = await _auth.authenticate(
        localizedReason: 'Unlock OpenIDX',
        options: const AuthenticationOptions(
          biometricOnly: false,
          stickyAuth: true,
        ),
      );
      if (ok) {
        state = state.copyWith(locked: false, unlockFailed: false);
      } else {
        state = state.copyWith(unlockFailed: true);
      }
      return ok;
    } on PlatformException {
      // NotAvailable / NotEnrolled / PasscodeNotSet / old-API errors: the device
      // can't actually authenticate → don't trap the user, reveal the escape.
      // A strict lock stays.
      state = state.copyWith(
          available: false,
          locked: state.strict && state.locked,
          unlockFailed: true);
      return false;
    } on Object {
      state = state.copyWith(unlockFailed: true);
      return false;
    }
  }

  /// Fail-open escape: dismiss the lock without authenticating. Only reachable
  /// from the overlay when [AppLockState.canBypass] is true.
  void bypass() {
    if (state.strict) return;
    state = state.copyWith(locked: false);
  }

  /// Call from `didChangeAppLifecycleState`. Records background time; on resume
  /// re-locks if idle longer than [idleTimeout].
  void onLifecycle(AppLifecycleState lifecycle) {
    if (!state.enabled || (!state.available && !state.strict)) return;
    if (lifecycle == AppLifecycleState.paused ||
        lifecycle == AppLifecycleState.inactive) {
      _backgroundedAt ??= DateTime.now();
    } else if (lifecycle == AppLifecycleState.resumed) {
      final since = _backgroundedAt;
      _backgroundedAt = null;
      if (since != null && DateTime.now().difference(since) >= idleTimeout) {
        state = state.copyWith(locked: true, unlockFailed: false);
      }
    }
  }
}

final appLockProvider =
    StateNotifierProvider<AppLockController, AppLockState>((ref) {
  return AppLockController();
});

/// Wraps [child] with a blocking lock overlay while the app is locked.
///
/// Also bridges app-lifecycle events into the controller so idle re-locking
/// works. Place it just under the mobile shell.
class AppLockGate extends ConsumerStatefulWidget {
  const AppLockGate({super.key, required this.child});
  final Widget child;

  @override
  ConsumerState<AppLockGate> createState() => _AppLockGateState();
}

class _AppLockGateState extends ConsumerState<AppLockGate>
    with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    ref.read(appLockProvider.notifier).onLifecycle(state);
  }

  @override
  Widget build(BuildContext context) {
    final lock = ref.watch(appLockProvider);
    return Stack(
      children: [
        widget.child,
        if (!lock.ready)
          Positioned.fill(
              child: Material(color: Theme.of(context).colorScheme.surface)),
        if (lock.locked)
          _LockOverlay(
            canBypass: lock.canBypass,
            stuck: lock.strict && lock.unlockFailed,
            onUnlock: () => ref.read(appLockProvider.notifier).unlock(),
            onBypass: () => ref.read(appLockProvider.notifier).bypass(),
          ),
      ],
    );
  }
}

class _LockOverlay extends StatelessWidget {
  const _LockOverlay({
    required this.onUnlock,
    required this.onBypass,
    required this.canBypass,
    required this.stuck,
  });
  final VoidCallback onUnlock;
  final VoidCallback onBypass;
  final bool canBypass;

  /// Unlocking failed and there is no way around it.
  final bool stuck;

  @override
  Widget build(BuildContext context) {
    return Positioned.fill(
      child: Material(
        color: Theme.of(context).colorScheme.surface,
        child: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.lock_outline, size: 56),
              const SizedBox(height: 16),
              const Text('OpenIDX is locked',
                  style: TextStyle(fontSize: 18, fontWeight: FontWeight.w600)),
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: onUnlock,
                icon: const Icon(Icons.fingerprint),
                label: const Text('Unlock'),
              ),
              if (stuck)
                const Padding(
                  padding: EdgeInsets.fromLTRB(32, 16, 32, 0),
                  child: Text(
                    'Unlock with your fingerprint, face or screen lock. If '
                    'this phone has none, set one up in its settings and try '
                    'again.',
                    textAlign: TextAlign.center,
                  ),
                ),
              if (canBypass) ...[
                const SizedBox(height: 8),
                TextButton(
                  onPressed: onBypass,
                  child: const Text("Can't unlock? Continue"),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
