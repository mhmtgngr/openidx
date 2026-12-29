import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../engine/models.dart';
import '../../l10n/strings.dart';
import '../../state/providers.dart';
import '../widgets/device_state_banner.dart';
import 'my_access_screen.dart';
import 'settings_screen.dart';

/// Landing screen once enrolled + signed in: status card, posture summary,
/// and navigation to PAM / Settings.
class HomeScreen extends ConsumerWidget {
  const HomeScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final status = ref.watch(currentStatusProvider);
    final postureAsync = ref.watch(postureProvider);
    final deviceStateAsync = ref.watch(deviceStateProvider);
    final l10n = Strings.of(context);

    return Scaffold(
      appBar: AppBar(
        title: const Text('OpenIDX'),
        actions: [
          IconButton(
            tooltip: l10n.t(Msg.refresh),
            icon: const Icon(Icons.refresh),
            onPressed: () {
              ref.invalidate(statusProvider);
              ref.invalidate(postureProvider);
              ref.invalidate(deviceStateProvider);
            },
          ),
          IconButton(
            tooltip: l10n.t(Msg.settings),
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => const SettingsScreen(),
              ),
            ),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // What this device is allowed to do, first, because it decides
          // whether anything below it will work.
          DeviceStateBanner(
            state: deviceStateAsync.valueOrNull ?? DeviceState.unknown,
            onRefresh: () => ref.invalidate(deviceStateProvider),
          ),
          const SizedBox(height: 16),
          _StatusCard(status: status),
          const SizedBox(height: 16),
          _PostureCard(postureAsync: postureAsync),
          const SizedBox(height: 16),
          Card(
            child: ListTile(
              leading: const Icon(Icons.grid_view),
              title: Text(l10n.t(Msg.myAccess)),
              subtitle: Text(l10n.t(Msg.myAccessSubtitle)),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => Navigator.of(context).push(
                MaterialPageRoute<void>(builder: (_) => const MyAccessScreen()),
              ),
            ),
          ),
          const SizedBox(height: 16),
          // Windows Hello / passkey sign-in: opens the browser to the
          // security-keys page, where the WebAuthn ceremony uses the platform
          // authenticator (Windows Hello on Windows, Touch ID on macOS). No
          // phone needed — subsequent logins offer this passkey.
          Card(
            child: ListTile(
              leading: const Icon(Icons.fingerprint),
              title: Text(l10n.t(Msg.helloTitle)),
              subtitle: Text(l10n.t(Msg.helloSubtitle)),
              trailing: const Icon(Icons.open_in_new),
              onTap: status.serverUrl.isEmpty
                  ? null
                  : () {
                      final base =
                          status.serverUrl.replaceAll(RegExp(r'/+$'), '');
                      launchUrl(
                        Uri.parse('$base/security-keys'),
                        mode: LaunchMode.externalApplication,
                      );
                    },
            ),
          ),
        ],
      ),
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({required this.status});

  final AgentStatus status;

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.verified_user_outlined),
                const SizedBox(width: 8),
                Text(
                  l10n.t(Msg.deviceStatus),
                  style: Theme.of(context).textTheme.titleMedium,
                ),
              ],
            ),
            const Divider(height: 24),
            _kv(context, l10n.t(Msg.user), status.userEmail.isNotEmpty
                ? status.userEmail
                : status.userSub),
            _kv(context, l10n.t(Msg.server), status.serverUrl),
            _kv(context, l10n.t(Msg.enrolled),
                l10n.t(status.enrolled ? Msg.yes : Msg.no)),
            _kv(context, 'Ziti',
                l10n.t(status.zitiEnrolled ? Msg.connected : Msg.off)),
            if (status.tokenExpired)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  l10n.t(Msg.sessionExpired),
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _kv(BuildContext context, String k, String v) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 84,
            child: Text(k, style: Theme.of(context).textTheme.bodySmall),
          ),
          Expanded(
            child: Text(v.isEmpty ? '—' : v),
          ),
        ],
      ),
    );
  }
}

class _PostureCard extends StatelessWidget {
  const _PostureCard({required this.postureAsync});

  final AsyncValue<Posture> postureAsync;

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: postureAsync.when(
          loading: () => const SizedBox(
            height: 48,
            child: Center(child: CircularProgressIndicator()),
          ),
          error: (e, _) =>
              Text(l10n.t(Msg.postureUnavailable, {'error': e})),
          data: (posture) {
            // Three headline states, not two. "Not compliant" and "we could
            // not look" are different sentences, and until v1.34.0 the second
            // was rendered as a green "Compliant": every check that has no
            // implementation for the running OS answers with a warning, warns
            // did not count against compliance, and on Android and iOS seven
            // of the ten checks are in that position -- including disk
            // encryption, which is configured critical. A user reading the
            // badge would reasonably conclude their phone had been examined.
            final unmeasured = posture.unsupported > 0 || !posture.assessable;
            final color = unmeasured
                ? Colors.orange
                : posture.compliant
                    ? Colors.green
                    : Theme.of(context).colorScheme.error;
            final icon = unmeasured
                ? Icons.help_outline
                : posture.compliant
                    ? Icons.check_circle_outline
                    : Icons.error_outline;
            final headline = l10n.t(unmeasured
                ? Msg.cannotBeChecked
                : posture.compliant
                    ? Msg.compliant
                    : Msg.notCompliant);
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(icon, color: color),
                    const SizedBox(width: 8),
                    Text(
                      headline,
                      style: Theme.of(context)
                          .textTheme
                          .titleMedium
                          ?.copyWith(color: color),
                    ),
                  ],
                ),
                if (unmeasured) ...[
                  const SizedBox(height: 6),
                  Text(
                    posture.assessable
                        ? l10n.t(Msg.postureSomeUnchecked, {
                            'n': posture.unsupported,
                            'total': posture.checks.length,
                          })
                        : l10n.t(Msg.postureCannotExamine),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 12,
                  runSpacing: 8,
                  children: [
                    _chip(context, l10n.t(Msg.passed), posture.passed, Colors.green),
                    _chip(context, l10n.t(Msg.failed), posture.failed,
                        Theme.of(context).colorScheme.error),
                    _chip(context, l10n.t(Msg.warned), posture.warned, Colors.orange),
                    _chip(context, l10n.t(Msg.errored), posture.errored, Colors.grey),
                    if (posture.unsupported > 0)
                      _chip(context, l10n.t(Msg.notChecked), posture.unsupported,
                          Colors.orange),
                  ],
                ),
                if (posture.checks.isNotEmpty) ...[
                  const Divider(height: 24),
                  ...posture.checks.map(
                    (c) => ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(
                        c.unsupported ? Icons.remove_circle_outline : _iconFor(c.status),
                        size: 20,
                      ),
                      title: Text(c.type),
                      subtitle: c.unsupported
                          ? Text(l10n.t(Msg.notOnPlatform))
                          : c.message.isEmpty
                              ? null
                              : Text(c.message),
                      trailing: Text(l10n.value(c.severity)),
                    ),
                  ),
                ],
              ],
            );
          },
        ),
      ),
    );
  }

  Widget _chip(BuildContext context, String label, int n, Color color) {
    return Chip(
      label: Text('$label: $n'),
      side: BorderSide(color: color.withValues(alpha: 0.5)),
    );
  }

  IconData _iconFor(String status) {
    switch (status.toLowerCase()) {
      case 'pass':
      case 'passed':
        return Icons.check_circle_outline;
      case 'fail':
      case 'failed':
        return Icons.cancel_outlined;
      case 'warn':
      case 'warned':
        return Icons.warning_amber_outlined;
      default:
        return Icons.help_outline;
    }
  }
}
