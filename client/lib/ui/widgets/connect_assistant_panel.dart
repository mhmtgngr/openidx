import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../api/assist.dart';
import '../../api/diagnose_words.dart';
import '../../state/api_providers.dart';

/// "Where do you want to go?" — the connect assistant in the app, on phone
/// and desktop alike. The person types a name; "Find" searches their own map
/// (no model needed), "Ask the assistant" asks the organization's assistant,
/// which answers in words and with the server's cards. Every button presses a
/// card the server made, with the person's own session, so every gate of a
/// plain click applies; nothing here decides access.
class ConnectAssistantPanel extends ConsumerStatefulWidget {
  const ConnectAssistantPanel({super.key, this.onOpen});

  /// Opens a session or an address; the browser by default.
  final Future<void> Function(String url)? onOpen;

  @override
  ConsumerState<ConnectAssistantPanel> createState() =>
      _ConnectAssistantPanelState();
}

class _ConnectAssistantPanelState extends ConsumerState<ConnectAssistantPanel> {
  final _query = TextEditingController();
  bool _busy = false;
  List<Destination>? _found;
  AssistAnswer? _answer;
  String _sessionId = '';
  String? _note;

  /// Places whose button did not work: they offer "Why?" too.
  final _failed = <String>{};

  /// The place "Why?" was last asked for, and the server's answer.
  String? _whyFor;
  TargetDiagnosis? _why;

  @override
  void dispose() {
    _query.dispose();
    super.dispose();
  }

  Future<void> _open(String url) async {
    final onOpen = widget.onOpen;
    if (onOpen != null) return onOpen(url);
    await launchUrl(Uri.parse(url), mode: LaunchMode.externalApplication);
  }

  Future<void> _guard(Future<void> Function() work, String failure) async {
    setState(() {
      _busy = true;
      _note = null;
    });
    try {
      await work();
    } catch (_) {
      if (mounted) setState(() => _note = failure);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _find() async {
    final q = _query.text.trim();
    if (q.isEmpty) return;
    await _guard(() async {
      final found = await ref.read(assistApiProvider).destinations(q);
      if (mounted) {
        setState(() {
          _found = found;
          _answer = null;
          // A new search starts clean: an old answer may be minutes old.
          _whyFor = null;
          _why = null;
          _failed.clear();
        });
      }
    }, 'The search could not be run. Try again in a moment.');
  }

  Future<void> _ask() async {
    final q = _query.text.trim();
    if (q.isEmpty) return;
    await _guard(() async {
      final answer = await ref
          .read(assistApiProvider)
          .ask(q, sessionId: _sessionId, lang: Localizations.localeOf(context).languageCode);
      if (mounted) {
        setState(() {
          _answer = answer;
          if (answer.sessionId.isNotEmpty) _sessionId = answer.sessionId;
        });
      }
    }, 'The assistant could not answer. Try again in a moment.');
  }

  Future<void> _press(AssistCard card) async {
    final url = card.browserUrl;
    if (url != null) return _open(url);
    final outcome = await ref.read(assistApiProvider).run(card);
    if (outcome.requested) {
      if (mounted) {
        setState(() => _note =
            'Your request was sent. You can connect once it is approved.');
      }
      return;
    }
    final open = outcome.openUrl;
    if (open != null) return _open(open);
    if (mounted) setState(() => _note = 'There was nothing to open for this place.');
  }

  Future<void> _pressPlace(Destination place) async {
    await _guard(() async {
      try {
        final kind = place.needsRequest ? CardKind.requestAccess : CardKind.connect;
        final card = await ref.read(assistApiProvider).card(place.id, kind);
        if (card == null) {
          if (mounted) setState(() => _note = 'Open it from the list below.');
          return;
        }
        await _press(card);
        if (mounted) setState(() => _failed.remove(place.id));
      } catch (_) {
        if (mounted) setState(() => _failed.add(place.id));
        rethrow;
      }
    }, 'That did not work. Press “Why?” to see what stands in the way.');
  }

  Future<void> _explain(Destination place) async {
    setState(() {
      _whyFor = place.id;
      _why = null;
    });
    await _guard(() async {
      final d = await ref.read(assistApiProvider).diagnoseTarget(place.id);
      if (mounted && _whyFor == place.id) setState(() => _why = d);
    }, 'The checks could not be run. Try again in a moment.');
  }

  Widget _placeTile(Destination place) {
    final canPress = place.ready || place.needsRequest;
    final offersWhy = !canPress || _failed.contains(place.id);
    final why = TextButton(
        onPressed: _busy ? null : () => _explain(place), child: const Text('Why?'));
    final press = FilledButton(
      onPressed: _busy ? null : () => _pressPlace(place),
      child: Text(place.needsRequest ? 'Request access' : 'Connect'),
    );
    final answer = _whyFor == place.id ? _why : null;
    final about = [
      if (place.group.isNotEmpty) place.group.join(' / '),
      if (!canPress) 'Not available',
    ].join(' · ');
    // The buttons go under the name, not beside it: a narrow phone with large
    // text has no room for a name and two buttons on one line.
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(place.name),
          subtitle: about.isEmpty ? null : Text(about),
        ),
        Wrap(spacing: 8, runSpacing: 4, children: [
          if (canPress) press,
          if (offersWhy) why,
        ]),
        if (answer != null) DiagnosisView(diagnosis: answer),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final found = _found;
    final answer = _answer;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('Where do you want to go?',
                style: TextStyle(fontWeight: FontWeight.w600, fontSize: 16)),
            const SizedBox(height: 8),
            TextField(
              key: const Key('connect-assistant-query'),
              controller: _query,
              maxLength: 200,
              decoration: const InputDecoration(
                hintText: 'For example: PRTG, payroll, TDV applications',
                counterText: '',
              ),
              onSubmitted: (_) => _find(),
            ),
            const SizedBox(height: 8),
            Wrap(spacing: 8, children: [
              FilledButton.tonal(
                  onPressed: _busy ? null : _find, child: const Text('Find')),
              OutlinedButton(
                  onPressed: _busy ? null : _ask,
                  child: const Text('Ask the assistant')),
            ]),
            if (_busy) const LinearProgressIndicator(),
            if (answer != null) ...[
              const SizedBox(height: 8),
              Text(answer.assistant && answer.reply.isNotEmpty
                  ? answer.reply
                  : 'The assistant is not available here. Use Find: it shows only places you can open.'),
              for (final card in answer.cards)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(card.name),
                  subtitle: card.group.isEmpty ? null : Text(card.group.join(' / ')),
                  trailing: FilledButton(
                    onPressed: _busy ? null : () => _guard(() => _press(card), 'That did not work.'),
                    child: Text(card.kind == CardKind.requestAccess ? 'Request access' : 'Connect'),
                  ),
                ),
            ],
            if (found != null && answer == null) ...[
              const SizedBox(height: 8),
              if (found.isEmpty)
                const Text(
                    'I could not find a place by that name that you can open. If you need it, ask IT for access.'),
              for (final place in found) _placeTile(place),
            ],
            if (_note != null) ...[
              const SizedBox(height: 8),
              Text(_note!, style: TextStyle(color: Theme.of(context).hintColor)),
            ],
          ],
        ),
      ),
    );
  }
}

/// The server's ladder for one place, in words: each step with its mark, then
/// the first thing in the way and what to do about it. Only fixed words from
/// diagnose_words.dart and the names the server took from the person's own
/// map; never a raw code. A phone does not offer "check again": it is not the
/// device that reports its checks.
class DiagnosisView extends StatelessWidget {
  const DiagnosisView({super.key, required this.diagnosis});

  final TargetDiagnosis diagnosis;

  static const _marks = {
    'pass': '✓',
    'fail': '✗',
    'skipped': '–',
    'unknown': '?',
    'advisory': '!',
  };
  static const _deviceStages = {'network', 'agent', 'tunnel', 'device_trust'};

  @override
  Widget build(BuildContext context) {
    final d = diagnosis;
    Rung? failing;
    for (final r in d.ladder) {
      if (r.state == 'fail') {
        failing = r;
        break;
      }
    }
    // The failing step's own cause; if it names none, the first cause that
    // is not only advice from a step that did not fail.
    final advice = {
      for (final r in d.ladder)
        if (r.state != 'fail') ...r.causes
    };
    final code = (failing != null && failing.causes.isNotEmpty)
        ? failing.causes.first
        : d.causes.where((c) => !advice.contains(c)).firstOrNull;
    final words = code == null ? null : (causeWords[code] ?? causeWords['UNKNOWN']!);
    final muted = TextStyle(color: Theme.of(context).hintColor);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          for (final r in d.ladder)
            Text('${_marks[r.state] ?? '?'} ${stageWords[r.stage] ?? 'Another check'}'),
          if (d.healthy && words == null)
            const Text('Nothing stands in the way of this place.'),
          if (words != null) ...[
            const SizedBox(height: 4),
            if (failing != null && _deviceStages.contains(failing.stage) && d.deviceName.isNotEmpty)
              Text('Device: ${d.deviceName}', style: muted),
            Text(words.title, style: const TextStyle(fontWeight: FontWeight.w600)),
            Text(words.action, style: muted),
          ],
        ],
      ),
    );
  }
}
