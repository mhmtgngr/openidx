import 'dart:async';

import 'package:app_links/app_links.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/engine/engine_client.dart';
import 'package:openidx_client/engine/models.dart';
import 'package:openidx_client/l10n/strings.dart';
import 'package:openidx_client/mobile/deep_links.dart';
import 'package:openidx_client/mobile/push_token_service.dart';
import 'package:openidx_client/state/providers.dart';
import 'package:openidx_client/ui/screens/enroll_screen.dart';

/// An `openidx://enroll` link can come from anyone, so the app shows the server
/// it names and sends nothing until the person agrees.

/// The engine records what it was asked to enrol with. Any other call throws.
class _Engine extends Fake implements EngineClient {
  final enrolled = <String>[];

  @override
  Future<EnrollResult> enroll(String code, {String? serverUrl}) async {
    enrolled.add('$code $serverUrl');
    return EnrollResult(
        agentId: 'a', deviceId: 'd', serverUrl: serverUrl!, zitiIdentity: '');
  }
}

class _Links extends Fake implements AppLinks {
  _Links(this.initial);

  final Uri? initial;
  final later = StreamController<Uri>.broadcast();

  @override
  Future<Uri?> getInitialLink() async => initial;

  @override
  Stream<Uri> get uriLinkStream => later.stream;
}

const _server = 'https://idp.example.com';
final _link = Uri.parse(
    'openidx://enroll?code=ABCD2345&server=https%3A%2F%2Fidp.example.com');

const _yes = Key('enroll-consent-yes');
const _no = Key('enroll-consent-no');

Future<void> _pump(WidgetTester tester, _Engine engine, _Links links,
    {Locale locale = const Locale('en'), Key? key}) async {
  await tester.pumpWidget(ProviderScope(
    key: key,
    overrides: [
      engineClientProvider.overrideWithValue(engine),
      // One status, not the real poll with its timer.
      statusProvider.overrideWith((ref) => Stream.value(AgentStatus.unknown)),
      deepLinkServiceProvider
          .overrideWithValue(DeepLinkService(appLinks: links)),
      pushTokenServiceProvider.overrideWithValue(
          PushTokenService(platformResolver: () => null)),
    ],
    child: MaterialApp(
      locale: locale,
      supportedLocales: Strings.supportedLocales,
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      home: const EnrollScreen(),
    ),
  ));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a link shows the server and sends nothing before an answer',
      (tester) async {
    final engine = _Engine();
    await _pump(tester, engine, _Links(_link));

    expect(find.text('Enroll this device?'), findsOneWidget);
    expect(find.text(_server), findsOneWidget);
    expect(engine.enrolled, isEmpty);
  });

  testWidgets('a refusal sends nothing and leaves the form empty',
      (tester) async {
    final engine = _Engine();
    await _pump(tester, engine, _Links(_link));

    await tester.tap(find.byKey(_no));
    await tester.pumpAndSettle();
    expect(engine.enrolled, isEmpty);
    expect(find.text(_server), findsNothing);

    // The button must not send what was just refused.
    await tester.tap(find.text('Enroll'));
    await tester.pumpAndSettle();
    expect(find.text('Enter an enrollment code.'), findsOneWidget);
    expect(engine.enrolled, isEmpty);
  });

  testWidgets('dismissing the question is a refusal', (tester) async {
    final engine = _Engine();
    await _pump(tester, engine, _Links(_link));

    await tester.tapAt(const Offset(5, 5));
    await tester.pumpAndSettle();
    expect(find.text('Enroll this device?'), findsNothing);
    expect(engine.enrolled, isEmpty);
  });

  testWidgets('consent enrols with the server that was shown', (tester) async {
    final engine = _Engine();
    await _pump(tester, engine, _Links(_link));

    await tester.tap(find.byKey(_yes));
    await tester.pumpAndSettle();
    expect(engine.enrolled, ['ABCD2345 $_server']);
  });

  testWidgets('a link that arrives while the screen is up asks too',
      (tester) async {
    final engine = _Engine();
    final links = _Links(null);
    await _pump(tester, engine, links);
    expect(find.text('Enroll this device?'), findsNothing);

    links.later.add(_link);
    await tester.pumpAndSettle();
    expect(find.text(_server), findsOneWidget);
    expect(engine.enrolled, isEmpty);
  });

  testWidgets('a link with no server, and none typed, sends nothing',
      (tester) async {
    final engine = _Engine();
    await _pump(
        tester, engine, _Links(Uri.parse('openidx://enroll?code=ABCD2345')));

    expect(find.text('Enter the server URL.'), findsOneWidget);
    expect(engine.enrolled, isEmpty);
  });

  testWidgets('an address that does not read as it goes is not offered',
      (tester) async {
    const addresses = [
      // The host is what follows the @, not the name before it.
      'https://idp.example.com@other.example.net',
      // A character that reorders what is drawn after it.
      'https://idp.example.com/\u202E',
      // A Cyrillic letter that looks like a Latin one.
      'https://\u0456dp.example.com',
      'https://idp.example.com\nsecond line',
      'https://other.example.net\\@idp.example.com',
      'ftp://idp.example.com',
      'idp.example.com',
    ];
    for (final address in addresses) {
      final engine = _Engine();
      final link = Uri(
          scheme: 'openidx',
          host: 'enroll',
          queryParameters: {'code': 'ABCD2345', 'server': address});
      // A new key each time, so that every address gets a fresh screen.
      await _pump(tester, engine, _Links(link), key: UniqueKey());

      expect(find.text('Enroll this device?'), findsNothing, reason: address);
      expect(find.textContaining('not a plain web address'), findsOneWidget,
          reason: address);
      expect(engine.enrolled, isEmpty, reason: address);
    }
  });

  testWidgets('the question is asked in Turkish on a Turkish system',
      (tester) async {
    final engine = _Engine();
    await _pump(tester, engine, _Links(_link), locale: const Locale('tr'));

    expect(find.text('Bu cihaz kaydedilsin mi?'), findsOneWidget);
    expect(find.text(_server), findsOneWidget);
    expect(engine.enrolled, isEmpty);
  });
}
