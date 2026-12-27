import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';
import 'package:openidx_client/mobile/app_lock.dart';
import 'package:openidx_client/ui/screens/settings_screen.dart';

/// Verifies the app-lock safety rules: opt-in (off by default), fail-open
/// (always escapable), and strict, which is never escapable. The platform's
/// authentication is a fake.
///
/// > Runs in CI via `.github/workflows/client-mobile-build.yml` (`flutter test`).

/// Stands in for the phone's biometric or screen-lock prompt.
class _FakeAuth extends LocalAuthentication {
  bool supported = true;
  bool succeeds = true;

  @override
  Future<bool> get canCheckBiometrics async => supported;
  @override
  Future<bool> isDeviceSupported() async => supported;
  @override
  Future<bool> authenticate({
    required String localizedReason,
    Iterable<Object> authMessages = const [],
    AuthenticationOptions options = const AuthenticationOptions(),
  }) async {
    if (!supported) throw PlatformException(code: 'NotAvailable');
    return succeeds;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const storageChannel =
      MethodChannel('plugins.it_nomads.com/flutter_secure_storage');
  final store = <String, String>{};

  void mockStorage() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(storageChannel, (call) async {
      final key = call.arguments['key'] as String;
      switch (call.method) {
        case 'read':
          return store[key];
        case 'write':
          store[key] = call.arguments['value'] as String;
          return null;
        case 'delete':
          store.remove(key);
          return null;
        default:
          return null;
      }
    });
  }

  setUp(() {
    store.clear();
    mockStorage();
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(storageChannel, null);
  });

  group('AppLockState.canBypass (fail-open)', () {
    test('offers escape when auth is unavailable', () {
      const s = AppLockState(enabled: true, locked: true, available: false);
      expect(s.canBypass, isTrue);
    });

    test('offers escape after a failed unlock, even when available', () {
      const s = AppLockState(
          enabled: true, locked: true, available: true, unlockFailed: true);
      expect(s.canBypass, isTrue);
    });

    test('no escape on a healthy locked state before any failure', () {
      const s = AppLockState(enabled: true, locked: true, available: true);
      expect(s.canBypass, isFalse);
    });
  });

  // Controller tests read state through a ProviderContainer (the public API),
  // avoiding the @protected/deprecated notifier internals.
  Future<ProviderContainer> settledContainer() async {
    final container = ProviderContainer();
    addTearDown(container.dispose);
    // Reading the notifier constructs it, kicking off the async _init.
    container.read(appLockProvider.notifier);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    return container;
  }

  test('lock is OFF by default (opt-in) — never locks until enabled', () async {
    final container = await settledContainer(); // storage read → null → disabled
    final state = container.read(appLockProvider);
    expect(state.enabled, isFalse);
    expect(state.locked, isFalse);
  });

  test('setEnabled(false) persists and clears the lock', () async {
    final container = await settledContainer();
    await container.read(appLockProvider.notifier).setEnabled(false);
    final state = container.read(appLockProvider);
    expect(state.enabled, isFalse);
    expect(state.locked, isFalse);
    expect(store['openidx.applock_enabled'], 'false');
  });

  test('bypass() unlocks (the escape hatch)', () async {
    final container = await settledContainer();
    container.read(appLockProvider.notifier).bypass();
    expect(container.read(appLockProvider).locked, isFalse);
  });

  group('strict', () {
    late _FakeAuth auth;
    setUp(() => auth = _FakeAuth());

    Future<AppLockController> started() async {
      final lock = AppLockController(auth: auth);
      addTearDown(lock.dispose);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      return lock;
    }

    void stored() {
      store['openidx.applock_enabled'] = 'true';
      store['openidx.applock_strict'] = 'true';
    }

    test('offers no escape and ignores bypass()', () async {
      stored();
      auth.succeeds = false;
      final lock = await started();
      expect(lock.state.locked, isTrue);
      expect(lock.state.unlockFailed, isTrue);
      expect(lock.state.canBypass, isFalse);
      lock.bypass();
      expect(lock.state.locked, isTrue);
    });

    test('stays locked on a phone that cannot authenticate, until it can',
        () async {
      stored();
      auth.supported = false;
      final lock = await started();
      expect(lock.state.locked, isTrue);
      expect(await lock.unlock(), isFalse);
      expect(lock.state.locked, isTrue);
      auth.supported = true;
      expect(await lock.unlock(), isTrue);
      expect(lock.state.locked, isFalse);
    });

    test('without it the same phone opens', () async {
      store['openidx.applock_enabled'] = 'true';
      auth.supported = false;
      final lock = await started();
      expect(lock.state.locked, isFalse);
    });

    test('is turned on only by unlocking', () async {
      store['openidx.applock_enabled'] = 'true';
      final lock = await started();
      auth.succeeds = false;
      expect(await lock.setStrict(true), isFalse);
      expect(lock.state.strict, isFalse);
      expect(store['openidx.applock_strict'], isNull);
      auth.succeeds = true;
      expect(await lock.setStrict(true), isTrue);
      expect(lock.state.strict, isTrue);
      expect(store['openidx.applock_strict'], 'true');
      await lock.setEnabled(false);
      expect(store['openidx.applock_strict'], 'false');
    });

    Future<AppLockController> pumpGate(WidgetTester tester) async {
      final lock = AppLockController(auth: auth);
      await tester.pumpWidget(ProviderScope(
        overrides: [appLockProvider.overrideWith((ref) => lock)],
        child: const MaterialApp(
          home: AppLockGate(
              child: Scaffold(body: Column(children: [
            Text('codes'),
            StrictLockTile(),
          ]))),
        ),
      ));
      await tester.pumpAndSettle();
      return lock;
    }

    testWidgets('the overlay says what to do instead of offering Continue',
        (tester) async {
      stored();
      auth.succeeds = false;
      await pumpGate(tester);
      expect(find.text('OpenIDX is locked'), findsOneWidget);
      expect(find.text("Can't unlock? Continue"), findsNothing);
      expect(find.textContaining('set one up in its settings'), findsOneWidget);
    });

    testWidgets('a lock that is not strict still offers Continue',
        (tester) async {
      store['openidx.applock_enabled'] = 'true';
      auth.succeeds = false;
      await pumpGate(tester);
      await tester.tap(find.text("Can't unlock? Continue"));
      await tester.pumpAndSettle();
      expect(find.text('OpenIDX is locked'), findsNothing);
    });

    testWidgets('the setting turns it on', (tester) async {
      store['openidx.applock_enabled'] = 'true';
      final lock = await pumpGate(tester);
      await tester.tap(find.byType(SwitchListTile));
      await tester.pumpAndSettle();
      expect(lock.state.strict, isTrue);
    });
  });
}
