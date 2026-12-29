import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/diagnose_words.dart';
import 'package:openidx_client/engine/models.dart';
import 'package:openidx_client/l10n/strings.dart';
import 'package:openidx_client/ui/widgets/device_state_banner.dart';

/// The catalogue: every text in both languages, with the same placeholders.

List<String> _placeholders(String s) =>
    RegExp(r'\{\w+\}').allMatches(s).map((m) => m[0]!).toList()..sort();

void main() {
  test('both languages have every key, and no text is empty', () {
    for (final table in [enStrings, trStrings]) {
      expect(table.keys.toSet(), Msg.values.toSet());
      for (final e in table.entries) {
        expect(e.value.trim(), isNotEmpty, reason: '${e.key}');
      }
    }
  });

  test('both languages have the same placeholders', () {
    for (final k in Msg.values) {
      expect(_placeholders(trStrings[k]!), _placeholders(enStrings[k]!),
          reason: '$k');
    }
  });

  test('the diagnosis words cover the same stages and causes', () {
    expect(stageWordsTr.keys.toSet(), stageWords.keys.toSet());
    expect(causeWordsTr.keys.toSet(), causeWords.keys.toSet());
    for (final name in stageWordsTr.values) {
      expect(name.trim(), isNotEmpty);
    }
    for (final e in causeWordsTr.entries) {
      expect(e.value.title.trim(), isNotEmpty, reason: e.key);
      expect(e.value.action.trim(), isNotEmpty, reason: e.key);
    }
  });

  test('the Turkish device states are the words of the Go shells', () {
    final go = File('../agent/internal/devicestate/devicestate.go')
        .readAsStringSync()
        .split('"tr": {')[1];
    final words = {
      for (final m in RegExp(r'(\w+):\s+\{"([^"]+)",').allMatches(go))
        m[1]!: m[2]!
    };
    const titles = {
      'NotEnrolled': Msg.bannerNotEnrolledTitle,
      'Pending': Msg.bannerPendingTitle,
      'Enrolled': Msg.enrolled,
      'Trusted': Msg.bannerTrustedTitle,
      'Revoked': Msg.bannerRevokedTitle,
      'Suspended': Msg.bannerSuspendedTitle,
      'CredentialInvalid': Msg.bannerCredentialTitle,
      'Unknown': Msg.bannerUnknownTitle,
    };
    expect(words.keys.toSet(), titles.keys.toSet());
    for (final e in titles.entries) {
      expect(trStrings[e.value], words[e.key], reason: e.key);
    }
  });

  test('the language follows the system, with English for anything else', () {
    String lang(List<String> codes) =>
        Strings.forLocales(codes.map(Locale.new)).lang;
    expect(lang(['tr']), 'tr');
    expect(lang(['en']), 'en');
    expect(lang(['de']), 'en');
    expect(lang([]), 'en');
    expect(lang(['de', 'tr']), 'tr');
    expect(lang(['en', 'tr']), 'en');
  });

  test('a placeholder is filled once, and what fills it is left alone', () {
    expect(
      Strings.english.t(
          Msg.couldNotConnect, {'name': '{error}', 'error': 'refused'}),
      'Could not connect to {error}: refused',
    );
  });

  test('a word the server sent is translated only when the app knows it', () {
    expect(Strings.english.value('Approved'), 'Approved');
    expect(Strings.turkish.value('Approved'), 'onaylandı');
    expect(Strings.turkish.value('something_newer'), 'something_newer');
  });

  Future<void> pump(WidgetTester tester, Locale locale) async {
    await tester.pumpWidget(MaterialApp(
      locale: locale,
      supportedLocales: Strings.supportedLocales,
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      home: const Scaffold(
        body: DeviceStateBanner(
          state: DeviceState(
            enrolled: true,
            state: 'revoked',
            deviceTrusted: false,
            serverReachable: true,
          ),
        ),
      ),
    ));
    await tester.pumpAndSettle();
  }

  testWidgets('a Turkish system reads Turkish', (tester) async {
    await pump(tester, const Locale('tr'));
    expect(find.text('İptal edildi'), findsOneWidget);
    expect(find.textContaining('yeniden etkinleştirmesini isteyin'),
        findsOneWidget);
    expect(find.textContaining('revoked'), findsNothing);
  });

  testWidgets('any other system reads English', (tester) async {
    await pump(tester, const Locale('de'));
    expect(find.text('This device has been revoked'), findsOneWidget);
  });
}
