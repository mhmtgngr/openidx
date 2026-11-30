import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/assist.dart';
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

  @override
  Future<List<Destination>> destinations(String query) async => found;

  @override
  Future<AssistCard?> card(String target, CardKind kind) async => nextCard;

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
}
