import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../l10n/strings.dart';
import '../../mobile/app_lock.dart';
import '../../state/providers.dart';
import 'doctor_screen.dart';
import 'enroll_screen.dart';
import 'mobile/control_logs_screen.dart';

/// Turns the app lock's way around off: without it a failed unlock offers
/// "Continue", so that nobody is locked out of their codes.
class StrictLockTile extends ConsumerWidget {
  const StrictLockTile({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = Strings.of(context);
    return SwitchListTile(
      secondary: const Icon(Icons.lock_outline),
      title: Text(l10n.t(Msg.neverSkipLock)),
      subtitle: Text(l10n.t(Msg.neverSkipLockHelp)),
      value: ref.watch(appLockProvider).strict,
      onChanged: (v) async {
        final messenger = ScaffoldMessenger.of(context);
        final done = await ref.read(appLockProvider.notifier).setStrict(v);
        if (!done) {
          messenger.showSnackBar(
              SnackBar(content: Text(l10n.t(Msg.lockNotChanged))));
        }
      },
    );
  }
}

/// Settings: shows the connected server, signs out, or quits the app.
class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  Future<void> _signOut(BuildContext context, WidgetRef ref) async {
    final l10n = Strings.of(context);
    try {
      await ref.read(engineActionsProvider).logout();
      // On desktop Settings is a pushed page: close it. On a phone it is a tab
      // of the root screen, and popping it popped the app's only route -- the
      // navigator was left empty and the screen went black after sign-out. The
      // status poll swaps the root screen for sign-in by itself.
      if (context.mounted && Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    } on Object catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(
            content: Text(l10n.t(Msg.signOutFailed, {'error': e}))));
      }
    }
  }

  Future<void> _quit(BuildContext context, WidgetRef ref) async {
    // Let the supervisor tear down a spawned engine before we exit. On mobile
    // there is no supervisor (the engine is in-process) and no "quit", so this
    // is desktop-only — see the tile's visibility guard below.
    await ref.read(engineSupervisorProvider)?.dispose();
    exit(0);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final status = ref.watch(currentStatusProvider);
    final l10n = Strings.of(context);

    return Scaffold(
      appBar: AppBar(title: Text(l10n.t(Msg.settings))),
      body: ListView(
        children: [
          ListTile(
            leading: const Icon(Icons.cloud_outlined),
            title: Text(l10n.t(Msg.server)),
            subtitle: Text(status.serverUrl.isEmpty ? '—' : status.serverUrl),
          ),
          ListTile(
            leading: const Icon(Icons.badge_outlined),
            title: Text(l10n.t(Msg.signedInAs)),
            subtitle: Text(
              status.userEmail.isNotEmpty ? status.userEmail : status.userSub,
            ),
          ),
          ListTile(
            leading: const Icon(Icons.devices_other_outlined),
            title: Text(l10n.t(Msg.deviceId)),
            subtitle: Text(status.deviceId.isEmpty ? '—' : status.deviceId),
          ),
          // Network access (OpenZiti) is a separate step from the authenticator:
          // it needs device enrollment with a code. Signed-in-but-not-enrolled
          // users reach it here (scan QR / tap link / paste code). Once enrolled,
          // show the overlay status instead.
          if (Platform.isIOS || Platform.isAndroid)
            status.enrolled
                ? ListTile(
                    leading: const Icon(Icons.hub_outlined),
                    title: Text(l10n.t(Msg.networkAccess)),
                    subtitle: Text(l10n.t(status.zitiEnrolled
                        ? Msg.zitiConnected
                        : Msg.deviceEnrolled)),
                    trailing: Icon(
                      status.zitiEnrolled ? Icons.check_circle : Icons.check,
                      color: Theme.of(context).colorScheme.primary,
                    ),
                  )
                : ListTile(
                    leading: const Icon(Icons.hub_outlined),
                    title: Text(l10n.t(Msg.setUpNetwork)),
                    subtitle: Text(l10n.t(Msg.setUpNetworkHelp)),
                    trailing: const Icon(Icons.chevron_right),
                    onTap: () => Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => const EnrollScreen(),
                      ),
                    ),
                  ),
          const Divider(),
          // Biometric app-lock — opt-in (off by default) so an authenticator
          // app never traps the user out on a device where biometrics fail.
          if (Platform.isIOS || Platform.isAndroid)
            SwitchListTile(
              secondary: const Icon(Icons.fingerprint),
              title: Text(l10n.t(Msg.requireBiometric)),
              subtitle: Text(l10n.t(Msg.requireBiometricHelp)),
              value: ref.watch(appLockProvider).enabled,
              onChanged: (v) => ref.read(appLockProvider.notifier).setEnabled(v),
            ),
          if ((Platform.isIOS || Platform.isAndroid) &&
              ref.watch(appLockProvider).enabled)
            const StrictLockTile(),
          // Control logs viewer — mobile only (the engine runs in-process via
          // the gomobile plugin, which exposes its log tail over the channel).
          if (Platform.isIOS || Platform.isAndroid)
            ListTile(
              leading: const Icon(Icons.article_outlined),
              title: Text(l10n.t(Msg.controlLogs)),
              subtitle: Text(l10n.t(Msg.controlLogsHelp)),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => const ControlLogsScreen(),
                ),
              ),
            ),
          // The doctor runs the agent's own checks on this device: on a computer
          // it can also try the safe repairs, on a phone it only says what is
          // wrong and what to do.
          ListTile(
            leading: const Icon(Icons.medical_services_outlined),
            title: Text(l10n.t(Msg.whyCantConnect)),
            subtitle: Text(l10n.t(Msg.whyCantConnectHelp)),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const DoctorScreen()),
            ),
          ),
          ListTile(
            leading: const Icon(Icons.logout),
            title: Text(l10n.t(Msg.signOut)),
            onTap: () => _signOut(context, ref),
          ),
          // "Quit" is a desktop-only concept (mobile apps are backgrounded,
          // not quit, and there is no spawned engine to tear down).
          if (!Platform.isIOS && !Platform.isAndroid)
            ListTile(
              leading: const Icon(Icons.power_settings_new),
              title: Text(l10n.t(Msg.quitOpenidx)),
              onTap: () => _quit(context, ref),
            ),
        ],
      ),
    );
  }
}
