import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/assist.dart';
import 'package:openidx_client/api/diagnose_words.dart';
import 'package:openidx_client/state/api_providers.dart';
import 'package:openidx_client/ui/widgets/connect_assistant_panel.dart';

/// A scripted assistant: what the server would answer, and what was pressed.
class _FakeAssist implements AssistApi {
  List<Destination> found = const [];
  AssistCard? nextCard;
  CardOutcome outcome = const CardOutcome();
  AssistAnswer answer =
      const AssistAnswer(sessionId: '', reply: '', assistant: false, cards: []);
  final ran = <AssistCard>[];
  final asked = <String>[];
  TargetDiagnosis? diagnosis;
  final diagnosed = <String>[];
  bool cardFails = false;

  @override
  Future<TargetDiagnosis> diagnoseTarget(String target) async {
    diagnosed.add(target);
    final d = diagnosis;
    if (d == null) throw Exception('refused');
    return d;
  }

  @override
  Future<List<Destination>> destinations(String query) async => found;

  @override
  Future<AssistCard?> card(String target, CardKind kind) async {
    if (cardFails) throw Exception('refused');
    return nextCard;
  }

  @override
  Future<CardOutcome> run(AssistCard card, {String reason = ''}) async {
    ran.add(card);
    return outcome;
  }

  @override
  Future<AssistAnswer> ask(String message,
      {String? sessionId, String? lang}) async {
    asked.add(message);
    return answer;
  }
}

const _prtg = Destination(
    id: 'pam:e1',
    name: 'PRTG Server 1',
    kind: 'remote_desktop',
    group: ['Servers', 'Türk Telekom'],
    status: 'ready');
const _approval = Destination(
    id: 'pam:e2',
    name: 'Approval Server',
    kind: 'remote_desktop',
    group: [],
    status: 'request_access');
const _card = AssistCard(
    intentId: 'i-1',
    kind: CardKind.connect,
    targetId: 'pam:e1',
    name: 'PRTG Server 1',
    group: ['Servers'],
    method: 'POST',
    path: '/api/v1/access/pam/entries/e1/connect');

Future<List<String>> _pump(WidgetTester tester, _FakeAssist fake) async {
  final opened = <String>[];
  await tester.pumpWidget(ProviderScope(
    overrides: [assistApiProvider.overrideWithValue(fake)],
    child: MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
            child: ConnectAssistantPanel(onOpen: (u) async => opened.add(u))),
      ),
    ),
  ));
  return opened;
}

Future<void> _search(WidgetTester tester, String q) async {
  await tester.enterText(find.byKey(const Key('connect-assistant-query')), q);
  await tester.tap(find.text('Find'));
  await tester.pumpAndSettle();
}

const _unavailable = Destination(
    id: 'pam:e3',
    name: 'Locked Server',
    kind: 'remote_desktop',
    group: [],
    status: 'unavailable');

const _postureLadder = TargetDiagnosis(
  name: 'Locked Server',
  healthy: false,
  causes: ['POSTURE_FAIL'],
  deviceName: 'ADA-LAPTOP',
  ladder: [
    Rung(stage: 'network', state: 'pass', causes: []),
    Rung(stage: 'agent', state: 'pass', causes: []),
    Rung(stage: 'device_trust', state: 'fail', causes: ['POSTURE_FAIL']),
    Rung(stage: 'person', state: 'skipped', causes: []),
  ],
);

void main() {
  testWidgets('finds places on the person’s map, with folder and status',
      (tester) async {
    final fake = _FakeAssist()..found = [_prtg, _approval];
    await _pump(tester, fake);
    await _search(tester, 'prtg');
    expect(find.text('PRTG Server 1'), findsOneWidget);
    expect(find.text('Servers / Türk Telekom'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Connect'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Request access'), findsOneWidget);
  });

  testWidgets('says plainly when nothing matches', (tester) async {
    await _pump(tester, _FakeAssist());
    await _search(tester, 'secret');
    expect(find.textContaining('could not find a place'), findsOneWidget);
  });

  testWidgets('connect presses the server’s card and opens the session',
      (tester) async {
    final fake = _FakeAssist()
      ..found = [_prtg]
      ..nextCard = _card
      ..outcome = const CardOutcome(openUrl: 'https://x/guac');
    final opened = await _pump(tester, fake);
    await _search(tester, 'prtg');
    await tester.tap(find.widgetWithText(FilledButton, 'Connect'));
    await tester.pumpAndSettle();
    expect(fake.ran.single.intentId, 'i-1');
    expect(opened, ['https://x/guac']);
  });

  testWidgets('without a card the person is sent to the list, nothing opens',
      (tester) async {
    final fake = _FakeAssist()..found = [_prtg];
    final opened = await _pump(tester, fake);
    await _search(tester, 'prtg');
    await tester.tap(find.widgetWithText(FilledButton, 'Connect'));
    await tester.pumpAndSettle();
    expect(fake.ran, isEmpty);
    expect(opened, isEmpty);
    expect(find.textContaining('Open it from the list'), findsOneWidget);
  });

  testWidgets('the assistant answers in words and with its cards',
      (tester) async {
    final fake = _FakeAssist()
      ..answer = const AssistAnswer(
          sessionId: 's-1',
          reply: 'PRTG is ready. Press Connect.',
          assistant: true,
          cards: [_card]);
    await _pump(tester, fake);
    await tester.enterText(
        find.byKey(const Key('connect-assistant-query')), 'beni PRTG ye bağla');
    await tester.tap(find.text('Ask the assistant'));
    await tester.pumpAndSettle();
    expect(fake.asked, ['beni PRTG ye bağla']);
    expect(find.text('PRTG is ready. Press Connect.'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Connect'), findsOneWidget);
  });

  testWidgets('with no model the assistant says to use the search',
      (tester) async {
    await _pump(tester, _FakeAssist());
    await tester.enterText(find.byKey(const Key('connect-assistant-query')), 'x');
    await tester.tap(find.text('Ask the assistant'));
    await tester.pumpAndSettle();
    expect(find.textContaining('not available here'), findsOneWidget);
  });

  testWidgets('a place that is not available says why, in words, step by step',
      (tester) async {
    final fake = _FakeAssist()
      ..found = const [_unavailable]
      ..diagnosis = _postureLadder;
    await _pump(tester, fake);
    await _search(tester, 'locked');
    await tester.tap(find.text('Why?'));
    await tester.pumpAndSettle();
    expect(fake.diagnosed, ['pam:e3']);
    expect(find.text('✓ Network'), findsOneWidget);
    expect(find.text('✗ Device trust'), findsOneWidget);
    expect(find.text('– You'), findsOneWidget);
    expect(find.textContaining(causeWords['POSTURE_FAIL']!.title),
        findsOneWidget);
    expect(find.textContaining(causeWords['POSTURE_FAIL']!.action),
        findsOneWidget);
    // Which device it is, by its name; and never a raw code.
    expect(find.textContaining('ADA-LAPTOP'), findsOneWidget);
    expect(find.textContaining('POSTURE_FAIL'), findsNothing);
    // A phone is not the device that re-checks: no "again" button here.
    expect(find.textContaining('again'), findsNothing);
  });

  testWidgets('a cause this app has no words for is worded as unknown',
      (tester) async {
    final fake = _FakeAssist()
      ..found = const [_unavailable]
      ..diagnosis = const TargetDiagnosis(
          name: 'Locked Server',
          healthy: false,
          causes: ['SOMETHING_NEWER'],
          deviceName: '',
          ladder: [
            Rung(
                stage: 'stage_from_the_future',
                state: 'fail',
                causes: ['SOMETHING_NEWER'])
          ]);
    await _pump(tester, fake);
    await _search(tester, 'locked');
    await tester.tap(find.text('Why?'));
    await tester.pumpAndSettle();
    expect(find.textContaining(causeWords['UNKNOWN']!.title), findsOneWidget);
    expect(find.textContaining('SOMETHING_NEWER'), findsNothing);
    expect(find.textContaining('stage_from_the_future'), findsNothing);
  });

  testWidgets('a place that would not open offers Why? next to it',
      (tester) async {
    final fake = _FakeAssist()
      ..found = const [_prtg]
      ..cardFails = true;
    await _pump(tester, fake);
    await _search(tester, 'prtg');
    expect(find.text('Why?'), findsNothing);
    await tester.tap(find.text('Connect'));
    await tester.pumpAndSettle();
    expect(find.text('Why?'), findsOneWidget);
  });

  testWidgets('when the checks cannot be run it says so', (tester) async {
    final fake = _FakeAssist()..found = const [_unavailable];
    await _pump(tester, fake);
    await _search(tester, 'locked');
    await tester.tap(find.text('Why?'));
    await tester.pumpAndSettle();
    expect(find.textContaining('could not be run'), findsOneWidget);
  });

  testWidgets('a new search does not bring back an old answer', (tester) async {
    final fake = _FakeAssist()
      ..found = const [_unavailable]
      ..diagnosis = _postureLadder;
    await _pump(tester, fake);
    await _search(tester, 'locked');
    await tester.tap(find.text('Why?'));
    await tester.pumpAndSettle();
    expect(find.text('✗ Device trust'), findsOneWidget);
    await _search(tester, 'locked');
    expect(find.text('✗ Device trust'), findsNothing);
  });

  testWidgets('a place in a folder that cannot be opened still says so',
      (tester) async {
    final fake = _FakeAssist()
      ..found = const [
        Destination(
            id: 'pam:e4',
            name: 'Locked In Folder',
            kind: 'remote_desktop',
            group: ['Servers'],
            status: 'unavailable')
      ];
    await _pump(tester, fake);
    await _search(tester, 'locked');
    expect(find.textContaining('Not available'), findsOneWidget);
    expect(find.textContaining('Servers'), findsOneWidget);
  });

  testWidgets('the words are about the step that fails, not an advisory one',
      (tester) async {
    final fake = _FakeAssist()
      ..found = const [_unavailable]
      ..diagnosis = const TargetDiagnosis(
          name: 'Locked Server',
          healthy: false,
          causes: ['DNS_INTERCEPTED', 'NOT_ASSIGNED'],
          deviceName: '',
          ladder: [
            Rung(stage: 'tunnel', state: 'advisory', causes: ['DNS_INTERCEPTED']),
            Rung(stage: 'entitlement', state: 'fail', causes: []),
          ]);
    await _pump(tester, fake);
    await _search(tester, 'locked');
    await tester.tap(find.text('Why?'));
    await tester.pumpAndSettle();
    expect(find.textContaining(causeWords['DNS_INTERCEPTED']!.title), findsNothing);
    expect(find.textContaining(causeWords['NOT_ASSIGNED']!.title), findsOneWidget);
  });

  testWidgets('fits a narrow phone with large text', (tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final fake = _FakeAssist()
      ..found = const [_approval]
      ..cardFails = true;
    await tester.pumpWidget(ProviderScope(
      overrides: [assistApiProvider.overrideWithValue(fake)],
      child: MaterialApp(
        home: MediaQuery(
          data: const MediaQueryData(
              size: Size(320, 640), textScaler: TextScaler.linear(1.3)),
          child: Scaffold(
              body: SingleChildScrollView(
                  child: ConnectAssistantPanel(onOpen: (u) async {}))),
        ),
      ),
    ));
    await _search(tester, 'approval');
    await tester.tap(find.text('Request access'));
    await tester.pumpAndSettle();
    expect(find.text('Why?'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
