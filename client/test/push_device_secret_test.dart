import 'dart:async';

// Material is deprecated only past the Flutter that CI pins.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/api_client.dart';
import 'package:openidx_client/api/mfa.dart';
import 'package:openidx_client/api/token_store.dart';
import 'package:openidx_client/engine/engine_client.dart';
import 'package:openidx_client/engine/models.dart';
import 'package:openidx_client/l10n/strings.dart';
import 'package:openidx_client/mobile/push_setup.dart';
import 'package:openidx_client/mobile/push_token_service.dart';
import 'package:openidx_client/state/api_providers.dart';
import 'package:openidx_client/state/providers.dart';
import 'package:openidx_client/ui/screens/mobile/push_approve_screen.dart';

/// The device secret: how the app gets one, and what it does without one.
///
/// > Runs in CI via `.github/workflows/client-mobile-build.yml` (`flutter test`).

class _EmptyTokens implements TokenStore {
  @override
  Future<String?> accessToken() async => null;
  @override
  Future<String?> refreshToken() async => null;
  @override
  Future<String?> orgSlug() async => null;
  @override
  Future<void> save({String? access, String? refresh, String? orgSlug}) async {}
  @override
  Future<void> clear() async {}
}

/// A server that wants [password] (null: the account has none) before it
/// registers a phone, and issues [secret].
class _Server extends MfaApi {
  _Server({this.password = 'pw', this.secret, this.issuesSecrets = false})
      : super(ApiClient(baseUrl: 'http://localhost', tokens: _EmptyTokens()));

  final String? password;
  final String? secret;
  final bool issuesSecrets;

  /// The phone is registered to someone else.
  bool foreign = false;

  /// The account the challenges are for.
  String account = 'u1';

  /// When set, registrations wait for it.
  Completer<void>? hold;

  final registrations = <String?>[];
  final approvals = <String?>[];

  @override
  Future<PushDeviceSecret?> registerPush({
    required String deviceToken,
    required String platform,
    String? currentPassword,
  }) async {
    registrations.add(currentPassword);
    await hold?.future;
    if (password == null) {
      throw const ApiException(403, 'reauthentication_unavailable');
    }
    if (currentPassword != password) {
      throw const ApiException(403, 'reauthentication_required');
    }
    // A phone another account registered is issued no secret.
    final issued = secret;
    return issued == null || foreign ? null : (secret: issued, userId: account);
  }

  @override
  Future<bool> pushServerIssuesSecrets() async => issuesSecrets;

  @override
  Future<PushChallenge> pushChallenge(String id) async =>
      PushChallenge.fromJson({'id': id, 'user_id': account});

  @override
  Future<void> pushVerify({
    required String challengeId,
    required PushDecision decision,
    String? challengeCode,
    String? deviceSecret,
  }) async {
    approvals.add(deviceSecret);
    if (deviceSecret != secret) {
      throw const ApiException(403, 'this approval does not prove the device',
          code: 'push_device_secret_invalid');
    }
  }
}

/// An engine holding an enrollment ticket for account u1.
class _TicketEngine implements EngineClient {
  Completer<void>? hold;

  @override
  Future<EnrollResult> enroll(String code, {String? serverUrl}) async =>
      EnrollResult.fromJson(const {});

  @override
  Future<bool> registerPushDevice(String deviceToken, String platform,
      {Future<void> Function(String secret, String userId)? onSecret}) async {
    await hold?.future;
    await onSecret?.call('ticket', 'u1');
    return true;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

const _storage = FlutterSecureStorage();
const _token = 'ntfy:install';

/// The app as it starts, with [stored] in the keystore.
Future<void> _start(WidgetTester tester, _Server server,
    Map<String, String> stored, Widget home,
    {EngineClient? engine}) async {
  FlutterSecureStorage.setMockInitialValues(
      {'openidx.push_synthetic_id': 'install', ...stored});
  await tester.pumpWidget(ProviderScope(
    key: UniqueKey(),
    overrides: [
      mfaApiProvider.overrideWithValue(server),
      if (engine != null) ...[
        engineClientProvider.overrideWithValue(engine),
        statusProvider.overrideWith((ref) => const Stream.empty()),
      ],
      pushTokenServiceProvider.overrideWithValue(
          PushTokenService(platformResolver: () => 'android')),
    ],
    child: MaterialApp(home: home),
  ));
  await tester.pumpAndSettle();
}

Future<void> _launch(WidgetTester tester, _Server server,
        Map<String, String> stored) =>
    _start(tester, server, stored,
        const PushSetupGate(child: Scaffold(body: SizedBox())));

String _en(Msg m) => enStrings[m]!;

Future<void> _submitPassword(WidgetTester tester) async {
  await tester.enterText(find.byType(TextField).last, 'pw');
  await tester.tap(find.text(_en(Msg.useThisPhone)));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('two registrations at once send one request', (tester) async {
    final server = _Server(password: '', secret: 's')..hold = Completer<void>();
    late WidgetRef ref;
    await _start(tester, server, {}, Consumer(builder: (_, r, __) {
      ref = r;
      return const SizedBox();
    }));

    final first = registerThisPhone(ref, password: null);
    final second = registerThisPhone(ref);
    await tester.pump();
    server.hold!.complete();
    await tester.pumpAndSettle();

    expect(await first, await second);
    expect(server.registrations, hasLength(1));
    // Once it is done, the next call registers again.
    await registerThisPhone(ref);
    expect(server.registrations, hasLength(2));
  });

  testWidgets('a phone without a secret stays quiet on a server without them',
      (tester) async {
    for (final stored in [
      {pushRegisteredKey: _token},
      {pushRegisteredKey: _token, pushDeviceSecretKey: ''},
    ]) {
      final server = _Server();
      await _launch(tester, server, stored);
      expect(server.registrations, [null]);
      expect(find.byType(AlertDialog), findsNothing);
    }
  });

  testWidgets('it tries again after a day, not before', (tester) async {
    String ago(Duration d) =>
        DateTime.now().toUtc().subtract(d).toIso8601String();
    var server = _Server(issuesSecrets: true, secret: 's');
    await _launch(tester, server, {
      pushRegisteredKey: _token,
      pushDeviceSecretKey: '',
      pushRetriedKey: ago(const Duration(hours: 2)),
    });
    expect(server.registrations, isEmpty);
    expect(find.byType(AlertDialog), findsNothing);

    server = _Server(issuesSecrets: true, secret: 's');
    await _launch(tester, server, {
      pushRegisteredKey: _token,
      pushDeviceSecretKey: '',
      pushRetriedKey: ago(const Duration(hours: 25)),
    });
    expect(find.text(_en(Msg.approveWithPhone)), findsOneWidget);
    await _submitPassword(tester);
    expect(await _storage.read(key: pushDeviceSecretKey), 's');
  });

  testWidgets('a phone with its secret does not register again',
      (tester) async {
    final server = _Server(issuesSecrets: true);
    await _launch(tester, server, {
      pushRegisteredKey: _token,
      pushDeviceSecretKey: 's',
      pushDeviceSecretUserKey: 'u1',
    });
    expect(server.registrations, isEmpty);
  });

  testWidgets('an account with no password is told what to do', (tester) async {
    final server = _Server(password: null);
    await _launch(tester, server, {});
    expect(find.text(_en(Msg.noPasswordForPush)), findsOneWidget);
    await tester.tap(find.text('OK'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
  });

  testWidgets('a refused secret is replaced and the phone registers once',
      (tester) async {
    final server = _Server(secret: 'new');
    await _start(
        tester,
        server,
        {
          pushRegisteredKey: _token,
          pushDeviceSecretKey: 'stale',
          pushDeviceSecretUserKey: 'u1',
        },
        const PushApproveScreen(challengeId: 'chal-1'));
    Future<void> approve() async {
      await tester.enterText(find.byType(TextField).first, '42');
      await tester.pump();
      await tester.tap(find.text(_en(Msg.approve)));
      await tester.pumpAndSettle();
    }

    await approve();
    // Kept until a new one is issued.
    expect(await _storage.read(key: pushDeviceSecretKey), 'stale');
    await _submitPassword(tester);
    expect(server.registrations, [null, 'pw']);
    expect(find.text(_en(Msg.phoneSetUpAgain)), findsOneWidget);

    await approve();
    expect(server.approvals, ['stale', 'new']);
  });

  testWidgets('a refusal that repeats is not answered by registering again',
      (tester) async {
    final refusing = _Refusing();
    await _start(tester, refusing, {pushDeviceSecretKey: 'stale'},
        const PushApproveScreen(challengeId: 'chal-1'));
    for (var i = 0; i < 2; i++) {
      await tester.enterText(find.byType(TextField).first, '42');
      await tester.pump();
      await tester.tap(find.text(_en(Msg.approve)));
      await tester.pumpAndSettle();
      if (i == 0) await _submitPassword(tester);
    }
    expect(refusing.registrations, [null, 'pw']);
    expect(find.text(_en(Msg.cannotApproveHere)), findsOneWidget);
  });

  testWidgets("another account's secret is neither sent nor dropped",
      (tester) async {
    final server = _Server(secret: 'theirs')
      ..account = 'u2'
      ..foreign = true;
    await _start(
        tester,
        server,
        {
          pushRegisteredKey: _token,
          pushDeviceSecretKey: 'mine',
          pushDeviceSecretUserKey: 'u1',
        },
        const PushApproveScreen(challengeId: 'chal-1'));
    await tester.enterText(find.byType(TextField).first, '42');
    await tester.pump();
    await tester.tap(find.text(_en(Msg.approve)));
    await tester.pumpAndSettle();
    await _submitPassword(tester);

    expect(server.approvals, [null]);
    expect(await _storage.read(key: pushDeviceSecretKey), 'mine');
    expect(await _storage.read(key: pushDeviceSecretUserKey), 'u1');
    expect(find.text(_en(Msg.cannotApproveHere)), findsOneWidget);
    expect(find.text(_en(Msg.phoneSetUpAgain)), findsNothing);
    expect(find.text(_en(Msg.phoneApproves)), findsNothing);
  });

  testWidgets('a secret issued to a second account leaves the first one its own',
      (tester) async {
    late WidgetRef ref;
    await _start(
        tester,
        _Server(secret: 'theirs')..account = 'u2',
        {
          pushRegisteredKey: _token,
          pushDeviceSecretKey: 'mine',
          pushDeviceSecretUserKey: 'u1',
        },
        Consumer(builder: (_, r, __) {
          ref = r;
          return const SizedBox();
        }));
    expect(await registerThisPhone(ref, password: 'pw'),
        PushSetupOutcome.registered);
    expect(await pushDeviceSecretFor(_storage, 'u2'), 'theirs');
    expect(await pushDeviceSecretFor(_storage, 'u1'), 'mine');
  });

  testWidgets('a phone enrolled with a ticket is left alone after sign-in',
      (tester) async {
    // The account's only factor is this phone and it has no password.
    final server = _Server(password: null, issuesSecrets: true);
    final signedIn = ValueNotifier(false);
    late WidgetRef ref;
    await _start(tester, server, {}, Consumer(builder: (_, r, __) {
      ref = r;
      return ValueListenableBuilder(
        valueListenable: signedIn,
        builder: (_, in_, __) => in_
            ? const PushSetupGate(child: Scaffold(body: SizedBox()))
            : const SizedBox(),
      );
    }), engine: _TicketEngine());

    await ref.read(engineActionsProvider).enroll('code');
    await tester.pumpAndSettle();
    expect(await _storage.read(key: pushRegisteredKey), _token);
    expect(await pushDeviceSecretFor(_storage, 'u1'), 'ticket');

    signedIn.value = true;
    await tester.pumpAndSettle();
    expect(server.registrations, isEmpty);
    expect(find.byType(AlertDialog), findsNothing);
  });

  testWidgets('a registration waits for the ticket being redeemed',
      (tester) async {
    final server = _Server(password: null);
    final engine = _TicketEngine()..hold = Completer<void>();
    late WidgetRef ref;
    await _start(tester, server, {}, Consumer(builder: (_, r, __) {
      ref = r;
      return const SizedBox();
    }));

    final redeemed =
        ref.read(pushRegistrarProvider).redeemTicket(engine, _token, 'android');
    final signIn = registerThisPhone(ref);
    await tester.pump();
    engine.hold!.complete();
    await tester.pumpAndSettle();

    expect(await redeemed, isTrue);
    expect(await signIn, PushSetupOutcome.registered);
    expect(server.registrations, isEmpty);
  });
}

class _Refusing extends _Server {
  _Refusing() : super(secret: 'new');

  @override
  Future<void> pushVerify({
    required String challengeId,
    required PushDecision decision,
    String? challengeCode,
    String? deviceSecret,
  }) async {
    throw const ApiException(403, 'this approval does not prove the device',
        code: 'push_device_secret_invalid');
  }
}
