import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../api/assist.dart';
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
      final kind = place.needsRequest ? CardKind.requestAccess : CardKind.connect;
      final card = await ref.read(assistApiProvider).card(place.id, kind);
      if (card == null) {
        if (mounted) setState(() => _note = 'Open it from the list below.');
        return;
      }
      await _press(card);
    }, 'That did not work. Open it from the list below to see why.');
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
              for (final place in found)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(place.name),
                  subtitle: place.group.isEmpty ? null : Text(place.group.join(' / ')),
                  trailing: place.ready || place.needsRequest
                      ? FilledButton(
                          onPressed: _busy ? null : () => _pressPlace(place),
                          child: Text(place.needsRequest ? 'Request access' : 'Connect'),
                        )
                      : const Text('Not available'),
                ),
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
