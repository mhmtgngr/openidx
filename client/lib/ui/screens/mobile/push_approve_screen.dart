import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../api/api_client.dart';
import '../../../api/mfa.dart';
import '../../../l10n/strings.dart';
import '../../../mobile/push_setup.dart';
import '../../../state/api_providers.dart';

/// Number-match push approval. Reached via the `openidx://approve/<challengeId>`
/// deep link (or a push tap). Shows the sign-in context and asks the person to
/// type the two-digit number the sign-in screen shows; the server approves only
/// when that number matches. The person can also deny the request, or report
/// it as a sign-in they did not start. Backed by the push verify endpoint.
class PushApproveScreen extends ConsumerStatefulWidget {
  const PushApproveScreen({super.key, required this.challengeId});

  final String challengeId;

  @override
  ConsumerState<PushApproveScreen> createState() => _PushApproveScreenState();
}

class _PushApproveScreenState extends ConsumerState<PushApproveScreen> {
  late Future<PushChallenge> _challenge;
  final _code = TextEditingController();
  bool _submitting = false;

  /// Set when the server says the request can no longer be answered, so the
  /// screen stops offering answers that cannot work.
  bool _closed = false;

  /// Set when the server says this device may not approve this request. A
  /// deny or report can still be recorded, so only Approve is taken away.
  bool _approveRefused = false;

  /// Set once this screen has registered the phone again, so that a refusal
  /// that repeats is not answered by registering forever.
  bool _setUpAgain = false;

  /// Why the server refused the last answer, in words the person can act on.
  String? _problem;

  @override
  void initState() {
    super.initState();
    _challenge =
        ref.read(mfaApiProvider).pushChallenge(widget.challengeId);
  }

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  bool get _canApprove =>
      !_submitting &&
      !_closed &&
      !_approveRefused &&
      isPushChallengeCode(_code.text);

  /// The secret this phone was issued for [userId], or null. A keystore that
  /// cannot be read sends none, and the server decides.
  Future<String?> _deviceSecret(String userId) async {
    try {
      return await pushDeviceSecretFor(ref.read(secureStorageProvider), userId);
    } catch (_) {
      return null;
    }
  }

  Future<void> _decide(PushDecision decision) async {
    final l10n = Strings.of(context);
    setState(() {
      _submitting = true;
      _problem = null;
    });
    var userId = '';
    String? sent;
    try {
      if (decision == PushDecision.approve) {
        userId = (await _challenge).userId;
        sent = await _deviceSecret(userId);
      }
      await ref.read(mfaApiProvider).pushVerify(
            challengeId: widget.challengeId,
            decision: decision,
            challengeCode: decision == PushDecision.approve ? _code.text : null,
            deviceSecret: sent,
          );
      if (!mounted) return;
      final label = l10n.t(switch (decision) {
        PushDecision.approve => Msg.approved,
        PushDecision.deny => Msg.denied,
        PushDecision.report => Msg.reported,
      });
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(label)));
      Navigator.of(context).maybePop();
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.code == pushDeviceSecretRefused && !_setUpAgain) {
        await _setUpPhoneAgain(userId, sent);
      } else {
        _showRefusal(e);
      }
    } catch (e) {
      if (mounted) {
        setState(
            () => _problem = l10n.t(Msg.answerFailed, {'error': e}));
      }
    } finally {
      if (mounted) setState(() => _submitting = false);
    }
  }

  /// The server did not accept what this phone sent: register again, with the
  /// password if the server asks for it. The request stays open, to be approved
  /// with a new secret. The stored one may be another account's, so only a new
  /// one replaces it.
  Future<void> _setUpPhoneAgain(String userId, String? sent) async {
    final l10n = Strings.of(context);
    _setUpAgain = true;
    PushSetupOutcome? outcome;
    String? now;
    try {
      outcome = await registerThisPhone(ref);
      if (outcome == PushSetupOutcome.needsPassword && mounted) {
        outcome = await askForPushPassword(context, ref, confirm: false);
      }
      if (mounted) now = await _deviceSecret(userId);
    } catch (_) {
      outcome = PushSetupOutcome.failed;
    }
    if (!mounted) return;
    setState(() {
      final registered = outcome == PushSetupOutcome.registered;
      if (registered && now != null && now != sent) {
        _problem = l10n.t(Msg.phoneSetUpAgain);
        _code.clear();
      } else {
        _problem = l10n.t(registered
            ? Msg.cannotApproveHere
            : outcome == PushSetupOutcome.unavailable
                ? Msg.noPasswordForPush
                : Msg.phoneNotSetUp);
        _approveRefused = true;
      }
    });
  }

  /// Explains a refusal from the push verify endpoint. The statuses and error
  /// texts matched here are the ones handleVerifyPushChallenge and
  /// VerifyPushMFAChallenge return (internal/identity/handlers_mfa.go and
  /// pushmfa.go). The one refusal with a code is handled before this.
  void _showRefusal(ApiException e) {
    final l10n = Strings.of(context);
    setState(() {
      if (e.status == 400 && e.message.contains('too many attempts')) {
        // The server denies the request after too many wrong numbers.
        _problem = l10n.t(Msg.tooManyNumbers);
        _closed = true;
      } else if (e.status == 400 &&
          e.message.startsWith('invalid challenge code')) {
        // The request stays open, so the field is cleared for the right
        // number to be typed in fresh.
        _problem = l10n.t(Msg.numberMismatch);
        _code.clear();
      } else if (e.status == 403) {
        _problem = l10n.t(Msg.cannotApproveHere);
        _approveRefused = true;
      } else if (e.status == 400) {
        // Expired, already answered, or no longer known to the server.
        _problem = l10n.t(Msg.requestExpired);
        _closed = true;
      } else if (e.status == 401) {
        _problem = l10n.t(Msg.signedOutOnPhone);
      } else {
        _problem = l10n.t(Msg.answerFailedRetry, {'error': e.message});
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l10n.t(Msg.approveSignIn))),
      body: FutureBuilder<PushChallenge>(
        future: _challenge,
        builder: (context, snap) {
          if (snap.connectionState != ConnectionState.done) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snap.hasError) {
            return Center(
                child: Text(l10n.t(Msg.challengeLoadFailed,
                    {'error': snap.error.toString()})));
          }
          final c = snap.data!;
          return _body(context, c);
        },
      ),
    );
  }

  Widget _body(BuildContext context, PushChallenge c) {
    final canAnswer = !_submitting && !_closed;
    final l10n = Strings.of(context);
    // A ListView rather than a fixed Column, so the keyboard the number field
    // opens cannot push the buttons off a small screen.
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        _contextCard(context, c),
        const SizedBox(height: 24),
        Text(l10n.t(Msg.typeNumber), textAlign: TextAlign.center),
        const SizedBox(height: 12),
        Center(
          child: SizedBox(
            width: 140,
            child: TextField(
              controller: _code,
              enabled: !_closed && !_approveRefused,
              autofocus: true,
              keyboardType: TextInputType.number,
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 32, letterSpacing: 8),
              inputFormatters: [
                FilteringTextInputFormatter.digitsOnly,
                LengthLimitingTextInputFormatter(2),
              ],
              decoration: const InputDecoration(hintText: '--'),
              onChanged: (_) => setState(() {}),
              onSubmitted: (_) {
                if (_canApprove) _decide(PushDecision.approve);
              },
            ),
          ),
        ),
        if (_problem != null) ...[
          const SizedBox(height: 12),
          Text(
            _problem!,
            textAlign: TextAlign.center,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ],
        const SizedBox(height: 16),
        FilledButton.icon(
          onPressed: _canApprove ? () => _decide(PushDecision.approve) : null,
          icon: const Icon(Icons.check),
          label: Text(l10n.t(Msg.approve)),
        ),
        const SizedBox(height: 24),
        OutlinedButton.icon(
          onPressed: canAnswer ? () => _decide(PushDecision.deny) : null,
          icon: const Icon(Icons.close),
          label: Text(l10n.t(Msg.deny)),
        ),
        const SizedBox(height: 8),
        TextButton.icon(
          onPressed: canAnswer ? () => _decide(PushDecision.report) : null,
          icon: const Icon(Icons.report_gmailerrorred),
          label: Text(l10n.t(Msg.notMeReport)),
        ),
      ],
    );
  }

  Widget _contextCard(BuildContext context, PushChallenge c) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
                c.appName.isEmpty
                    ? Strings.of(context).t(Msg.signInRequest)
                    : c.appName,
                style: const TextStyle(
                    fontSize: 18, fontWeight: FontWeight.w600)),
            const SizedBox(height: 8),
            if (c.location.isNotEmpty) _kv(Icons.place_outlined, c.location),
            if (c.ipAddress.isNotEmpty) _kv(Icons.wifi, c.ipAddress),
            if (c.browser.isNotEmpty) _kv(Icons.web, c.browser),
            if (c.requestedAt.isNotEmpty)
              _kv(Icons.schedule, _when(context, c.requestedAt)),
          ],
        ),
      ),
    );
  }

  /// The server sends an RFC 3339 timestamp; show it in the phone's local
  /// time and format, and fall back to the raw text if it does not parse.
  String _when(BuildContext context, String raw) {
    final t = DateTime.tryParse(raw)?.toLocal();
    if (t == null) return raw;
    final l = MaterialLocalizations.of(context);
    return '${l.formatShortDate(t)} '
        '${l.formatTimeOfDay(TimeOfDay.fromDateTime(t))}';
  }

  Widget _kv(IconData icon, String value) => Padding(
        padding: const EdgeInsets.only(top: 4),
        child: Row(children: [
          Icon(icon, size: 16),
          const SizedBox(width: 8),
          Expanded(child: Text(value)),
        ]),
      );
}
