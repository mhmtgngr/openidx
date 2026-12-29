import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../l10n/strings.dart';
import '../../mobile/deep_links.dart';
import '../../state/providers.dart';
import 'qr_scan_screen.dart';

/// Shown when the device is not yet enrolled. The user pastes an enrollment
/// code, which the engine exchanges via `/enroll`.
class EnrollScreen extends ConsumerStatefulWidget {
  const EnrollScreen({super.key});

  @override
  ConsumerState<EnrollScreen> createState() => _EnrollScreenState();
}

class _EnrollScreenState extends ConsumerState<EnrollScreen> {
  final _controller = TextEditingController();
  // The engine has no seeded server on a fresh install, so the user provides it.
  final _serverController =
      // Empty unless the build names a server:
      //   flutter build ... --dart-define=OPENIDX_DEFAULT_SERVER=https://idp.example.com
      TextEditingController(text: const String.fromEnvironment('OPENIDX_DEFAULT_SERVER'));
  bool _busy = false;
  bool _asking = false;
  String? _error;
  StreamSubscription<OpenidxDeepLink>? _linkSub;

  @override
  void initState() {
    super.initState();
    // QR-free enrollment: if the app was opened by an openidx://enroll link
    // (cold start) or one arrives while this screen is up, prefill + enroll.
    Future.microtask(() async {
      final svc = ref.read(deepLinkServiceProvider);
      final initial = await svc.initialEnrollLink();
      if (initial != null) {
        svc.clearEnrollLink();
        _applyEnrollLink(initial);
      }
      _linkSub = svc.links
          .where((l) => l is EnrollLink)
          .cast<EnrollLink>()
          .listen(_applyEnrollLink);
    });
  }

  /// A link (or QR) can come from anyone, so when there is a server to enrol
  /// with, nothing is sent and the form is left as it was until the person has
  /// seen that address and said yes.
  Future<void> _applyEnrollLink(EnrollLink link) async {
    if (!mounted || _busy || _asking) return;
    if (link.server.isNotEmpty && !_readsAsItGoes(link.server.trim())) {
      setState(() => _error = Strings.of(context).t(Msg.badLinkServer));
      return;
    }
    final server =
        (link.server.isNotEmpty ? link.server : _serverController.text).trim();
    // With no server there is nothing to ask about: _enroll asks for one.
    if (server.isNotEmpty) {
      _asking = true;
      final agreed = await _confirmEnroll(server);
      _asking = false;
      if (!agreed || !mounted) return;
    }
    _controller.text = link.code;
    _serverController.text = server;
    await _enroll();
  }

  /// Whether a link's server address goes where it reads: a web address in
  /// plain ASCII (nothing that hides or reorders characters, or looks like
  /// another letter) with no `name@` in front of the host.
  static bool _readsAsItGoes(String server) {
    if (!RegExp(r'^[\x21-\x7E]+$').hasMatch(server) || server.contains(r'\')) {
      return false;
    }
    final uri = Uri.tryParse(server);
    return uri != null &&
        (uri.scheme == 'https' || uri.scheme == 'http') &&
        uri.host.isNotEmpty &&
        uri.userInfo.isEmpty;
  }

  Future<bool> _confirmEnroll(String server) async {
    final l10n = Strings.of(context);
    final agreed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.t(Msg.consentTitle)),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l10n.t(Msg.consentBody)),
              const SizedBox(height: 12),
              Text(server, style: const TextStyle(fontWeight: FontWeight.w600)),
            ],
          ),
        ),
        actions: [
          TextButton(
            key: const Key('enroll-consent-no'),
            onPressed: () => Navigator.pop(context, false),
            child: Text(l10n.t(Msg.cancel)),
          ),
          FilledButton(
            key: const Key('enroll-consent-yes'),
            onPressed: () => Navigator.pop(context, true),
            child: Text(l10n.t(Msg.enroll)),
          ),
        ],
      ),
    );
    // Back, or a tap outside, is a no.
    return agreed == true;
  }

  Future<void> _scanQr() async {
    final link = await Navigator.of(context).push<EnrollLink>(
      MaterialPageRoute<EnrollLink>(builder: (_) => const QrScanScreen()),
    );
    if (link != null && mounted) await _applyEnrollLink(link);
  }

  @override
  void dispose() {
    _linkSub?.cancel();
    _controller.dispose();
    _serverController.dispose();
    super.dispose();
  }

  Future<void> _enroll() async {
    // Codes are short + uppercase from an unambiguous alphabet, and are shown
    // grouped (ABCD-2345-EFGH). Normalize hand-typed input — uppercase and drop
    // any spaces/dashes — so it matches the raw code the server issued. The
    // QR/deep-link paths already carry the exact code, so this is idempotent.
    final code = _controller.text
        .toUpperCase()
        .replaceAll(RegExp(r'[^A-Z0-9]'), '');
    final server = _serverController.text.trim();
    if (code.isEmpty) {
      setState(() => _error = Strings.of(context).t(Msg.enterEnrollCode));
      return;
    }
    if (server.isEmpty) {
      setState(() => _error = Strings.of(context).t(Msg.enterServerUrl));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(engineActionsProvider).enroll(code, serverUrl: server);
      // On the fresh-install flow this screen is the router's home and the
      // status change advances it. When it was PUSHED (e.g. from Settings →
      // "Set up network access" by an already-signed-in user), pop back so the
      // user returns to the app rather than being stranded on the enroll form.
      if (mounted && Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    } on Object catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return Scaffold(
      // Scrollable so the on-screen keyboard doesn't overflow the layout.
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(32),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Icon(Icons.qr_code_2, size: 56),
                const SizedBox(height: 16),
                Text(
                  l10n.t(Msg.enrollThisDevice),
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
                const SizedBox(height: 8),
                Text(
                  l10n.t(Msg.enrollHelp),
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 20),
                // Primary on mobile: point the camera at the console's QR.
                if (Platform.isAndroid || Platform.isIOS)
                  OutlinedButton.icon(
                    onPressed: _busy ? null : _scanQr,
                    icon: const Icon(Icons.qr_code_scanner),
                    label: Text(l10n.t(Msg.scanQrCode)),
                  ),
                const SizedBox(height: 12),
                TextField(
                  controller: _controller,
                  autofocus: false,
                  enabled: !_busy,
                  decoration: InputDecoration(
                    labelText: l10n.t(Msg.enrollCode),
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.vpn_key_outlined),
                  ),
                  onSubmitted: (_) => _enroll(),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _serverController,
                  enabled: !_busy,
                  keyboardType: TextInputType.url,
                  autocorrect: false,
                  decoration: InputDecoration(
                    labelText: l10n.t(Msg.serverUrl),
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.dns_outlined),
                  ),
                  onSubmitted: (_) => _enroll(),
                ),
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: _busy ? null : _enroll,
                  icon: _busy
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.check),
                  label: Text(l10n.t(Msg.enroll)),
                ),
                if (_error != null) ...[
                  const SizedBox(height: 16),
                  Text(
                    _error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                      fontSize: 13,
                    ),
                    textAlign: TextAlign.center,
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
