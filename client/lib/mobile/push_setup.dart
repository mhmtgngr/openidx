import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../api/api_client.dart';
import '../api/mfa.dart';
import '../engine/engine_client.dart';
import '../l10n/strings.dart';
import '../state/api_providers.dart';
import '../state/providers.dart';

// Signing in is meant to make this phone the person's push approver. The
// sign-in handler registers it, but the server asks for the account password
// before adding a second factor to an account that already has one
// (internal/identity/factor_proof.go): a stolen token must not be able to add
// an authenticator of its own. The handler sent no password, so for anyone
// with TOTP or a key the registration was refused with 403 and the app said
// nothing; the phone never became an approver. The gate below asks for the
// password once, in the app, and registers the phone with it.
//
// A registration also issues the secret an approval presents. A phone without
// one (registered earlier, or on a server that issued none) asks again, at most
// once a day.

/// The outcome of one registration attempt.
enum PushSetupOutcome {
  registered,
  needsPassword,
  wrongPassword,
  locked,

  /// The change needs a password and the account has none on this server.
  unavailable,
  failed,
}

/// Maps a registration error to an outcome. The server answers every refusal
/// to prove ownership with 403 and a machine-readable code in `error`.
PushSetupOutcome pushSetupOutcomeOf(Object error) {
  if (error is ApiException && error.status == 403) {
    switch (error.message) {
      case 'reauthentication_required':
        return PushSetupOutcome.needsPassword;
      case 'reauthentication_failed':
        return PushSetupOutcome.wrongPassword;
      case 'reauthentication_locked':
        return PushSetupOutcome.locked;
      case 'reauthentication_unavailable':
        return PushSetupOutcome.unavailable;
    }
  }
  return PushSetupOutcome.failed;
}

/// Where the app remembers that this install's push token is registered. The
/// server never returns tokens, so the app cannot ask it; a reinstall mints a
/// new token and clears this with the rest of the keystore.
const pushRegisteredKey = 'openidx.push_registered';

/// Where the secret the server issued for this phone is kept; an approval
/// presents it. Missing or empty while the server has issued none.
const pushDeviceSecretKey = 'openidx.push_device_secret';

/// The id of the account that secret was issued to.
const pushDeviceSecretUserKey = 'openidx.push_device_secret_user';

/// The stored secret if it was issued to [userId], else null.
Future<String?> pushDeviceSecretFor(
    FlutterSecureStorage storage, String userId) async {
  if (userId.isEmpty) return null;
  if (await storage.read(key: pushDeviceSecretUserKey) != userId) {
    return storage.read(key: _earlierSecretKey(userId));
  }
  return storage.read(key: pushDeviceSecretKey);
}

/// Where an account's secret goes when another account is issued one on this
/// phone: on another server, or in another organization, both stay valid.
String _earlierSecretKey(String userId) => '$pushDeviceSecretKey.$userId';

/// When a phone without a secret last asked for one, or was last told why it
/// cannot have one.
const pushRetriedKey = 'openidx.push_setup_retried';

/// The `code` of the server's refusal of an approval whose secret is missing or
/// wrong.
const pushDeviceSecretRefused = 'push_device_secret_invalid';

/// Registers this phone as the signed-in person's push approver.
Future<PushSetupOutcome> registerThisPhone(WidgetRef ref, {String? password}) =>
    ref.read(pushRegistrarProvider).register(password: password);

final pushRegistrarProvider = Provider<PushRegistrar>(PushRegistrar.new);

/// One registration at a time. Two in flight would each be issued a secret,
/// and the phone could keep the one the server had already replaced.
class PushRegistrar {
  PushRegistrar(this._ref);
  final Ref _ref;

  Future<PushSetupOutcome>? _running;

  /// An enrollment ticket being redeemed; true if it registered the phone.
  Future<bool>? _redeeming;

  /// Whether the password dialog is open, so that a second one is not.
  bool _asking = false;

  /// Without a [password], joins a registration already under way. With one,
  /// waits for it and then sends its own.
  Future<PushSetupOutcome> register({String? password}) {
    final before = _running;
    if (before != null && password == null) return before;
    final ticket = _redeeming;
    late final Future<PushSetupOutcome> mine;
    mine = () async {
      if (before != null) {
        await before.catchError((Object _) => PushSetupOutcome.failed);
      }
      if (ticket != null &&
          await ticket.catchError((Object _) => false) &&
          password == null) {
        return PushSetupOutcome.registered;
      }
      return _register(password);
    }()
        .whenComplete(() {
      if (identical(_running, mine)) _running = null;
    });
    return _running = mine;
  }

  /// Redeems the ticket enrollment left, if any. It is a registration like the
  /// others: it takes its turn, and what it was issued is kept the same way.
  Future<bool> redeemTicket(EngineClient engine, String token, String platform) {
    final before = _running;
    late final Future<bool> mine;
    mine = () async {
      if (before != null) {
        await before.catchError((Object _) => PushSetupOutcome.failed);
      }
      PushDeviceSecret? issued;
      final registered = await engine.registerPushDevice(token, platform,
          onSecret: (secret, userId) async =>
              issued = (secret: secret, userId: userId));
      if (registered) await _keep(token, issued);
      return registered;
    }()
        .whenComplete(() {
      if (identical(_redeeming, mine)) _redeeming = null;
    });
    return _redeeming = mine;
  }

  Future<PushSetupOutcome> _register(String? password) async {
    final push = await _ref.read(pushTokenServiceProvider).resolve();
    if (push == null) return PushSetupOutcome.failed; // not a phone
    final PushDeviceSecret? issued;
    try {
      issued = await _ref.read(mfaApiProvider).registerPush(
            deviceToken: push.token,
            platform: push.platform,
            currentPassword: password,
          );
    } catch (e) {
      return pushSetupOutcomeOf(e);
    }
    await _keep(push.token, issued);
    return PushSetupOutcome.registered;
  }

  /// Records a registration. A stored secret is replaced only by a new one.
  Future<void> _keep(String token, PushDeviceSecret? issued) async {
    final storage = _ref.read(secureStorageProvider);
    if (issued != null) {
      final owner = await storage.read(key: pushDeviceSecretUserKey) ?? '';
      final held = await storage.read(key: pushDeviceSecretKey) ?? '';
      if (owner.isNotEmpty && owner != issued.userId && held.isNotEmpty) {
        await storage.write(key: _earlierSecretKey(owner), value: held);
      }
      // The owner goes last, so a secret is never paired with the wrong one.
      await storage.delete(key: pushDeviceSecretUserKey);
      await storage.write(key: pushDeviceSecretKey, value: issued.secret);
      await storage.write(key: pushDeviceSecretUserKey, value: issued.userId);
    } else if (await storage.read(key: pushDeviceSecretKey) == null) {
      await storage.write(key: pushDeviceSecretKey, value: '');
    }
    await storage.write(key: pushRegisteredKey, value: token);
  }
}

/// Asks for the account password and registers the phone with it. Null when the
/// person puts it off, or the dialog is already open. [confirm] says on success
/// that this phone now approves sign-ins.
Future<PushSetupOutcome?> askForPushPassword(
    BuildContext context, WidgetRef ref,
    {bool confirm = true}) async {
  final registrar = ref.read(pushRegistrarProvider);
  if (registrar._asking) return null;
  registrar._asking = true;
  try {
    return await showDialog<PushSetupOutcome>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _PasswordDialog(confirm: confirm),
    );
  } finally {
    registrar._asking = false;
  }
}

/// Wraps the signed-in mobile shell. If this phone is not yet a push approver,
/// it registers it, asking for the account password when the server needs it.
class PushSetupGate extends ConsumerStatefulWidget {
  const PushSetupGate({super.key, required this.child});

  final Widget child;

  @override
  ConsumerState<PushSetupGate> createState() => _PushSetupGateState();
}

class _PushSetupGateState extends ConsumerState<PushSetupGate> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(_ensure()));
  }

  Future<void> _ensure() async {
    final storage = ref.read(secureStorageProvider);
    final push = await ref.read(pushTokenServiceProvider).resolve();
    if (push == null) return;
    final registered =
        await storage.read(key: pushRegisteredKey) == push.token;
    if (registered) {
      final secret = await storage.read(key: pushDeviceSecretKey);
      final owner = await storage.read(key: pushDeviceSecretUserKey);
      final held = (secret ?? '').isNotEmpty && (owner ?? '').isNotEmpty;
      if (held || !await _dueAgain(storage)) return;
    }
    if (!mounted) return;
    final first = await registerThisPhone(ref);
    if (!mounted ||
        (first != PushSetupOutcome.needsPassword &&
            first != PushSetupOutcome.unavailable)) {
      return;
    }
    // A phone that already approves sign-ins is interrupted only for a server
    // that will give it a secret.
    if (registered &&
        !await ref.read(mfaApiProvider).pushServerIssuesSecrets()) {
      return;
    }
    if (!mounted) return;
    if (first == PushSetupOutcome.needsPassword) {
      await askForPushPassword(context, ref);
    } else if (registered || await _dueAgain(storage)) {
      if (!mounted) return;
      final l10n = Strings.of(context);
      await showDialog<void>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: Text(l10n.t(Msg.approveWithPhone)),
          content: Text(l10n.t(Msg.noPasswordForPush)),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialog).pop(),
              child: Text(MaterialLocalizations.of(dialog).okButtonLabel),
            ),
          ],
        ),
      );
    }
  }

  /// True once a day, and records that it was.
  Future<bool> _dueAgain(FlutterSecureStorage storage) async {
    final last =
        DateTime.tryParse(await storage.read(key: pushRetriedKey) ?? '');
    final now = DateTime.now().toUtc();
    if (last != null &&
        !last.isAfter(now) &&
        now.difference(last) < const Duration(days: 1)) {
      return false;
    }
    await storage.write(key: pushRetriedKey, value: now.toIso8601String());
    return true;
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

class _PasswordDialog extends ConsumerStatefulWidget {
  const _PasswordDialog({required this.confirm});

  final bool confirm;

  @override
  ConsumerState<_PasswordDialog> createState() => _PasswordDialogState();
}

class _PasswordDialogState extends ConsumerState<_PasswordDialog> {
  final _password = TextEditingController();
  bool _busy = false;
  String? _problem;

  @override
  void dispose() {
    _password.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    setState(() {
      _busy = true;
      _problem = null;
    });
    final outcome = await registerThisPhone(ref, password: _password.text);
    if (!mounted) return;
    final l10n = Strings.of(context);
    switch (outcome) {
      case PushSetupOutcome.registered:
        Navigator.of(context).pop(outcome);
        if (widget.confirm) {
          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
            SnackBar(content: Text(l10n.t(Msg.phoneApproves))),
          );
        }
        return;
      case PushSetupOutcome.wrongPassword:
        _problem = l10n.t(Msg.wrongPassword);
      case PushSetupOutcome.locked:
        _problem = l10n.t(Msg.tooManyAttempts);
      case PushSetupOutcome.needsPassword:
        _problem = l10n.t(Msg.enterPassword);
      case PushSetupOutcome.unavailable:
        _problem = l10n.t(Msg.noPasswordForPush);
      case PushSetupOutcome.failed:
        _problem = l10n.t(Msg.registerFailed);
    }
    setState(() => _busy = false);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return AlertDialog(
      title: Text(l10n.t(Msg.approveWithPhone)),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(l10n.t(Msg.secondFactorHelp)),
          const SizedBox(height: 12),
          TextField(
            controller: _password,
            obscureText: true,
            autocorrect: false,
            enableSuggestions: false,
            autofocus: true,
            decoration: InputDecoration(
                labelText: l10n.t(Msg.password), errorText: _problem),
            onSubmitted: (_) => _busy ? null : _submit(),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
          child: Text(l10n.t(Msg.notNow)),
        ),
        FilledButton(
          onPressed: _busy ? null : _submit,
          child: Text(l10n.t(Msg.useThisPhone)),
        ),
      ],
    );
  }
}
