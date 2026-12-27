import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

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
    return SwitchListTile(
      secondary: const Icon(Icons.lock_outline),
      title: const Text('Never skip the lock'),
      subtitle: const Text(
          'No "Continue" when unlocking fails. If this phone cannot unlock, '
          'you cannot reach your codes on it.'),
      value: ref.watch(appLockProvider).strict,
      onChanged: (v) async {
        final messenger = ScaffoldMessenger.of(context);
        final done = await ref.read(appLockProvider.notifier).setStrict(v);
        if (!done) {
          messenger.showSnackBar(const SnackBar(
              content: Text('Not changed: unlock once to turn this on.')));
        }
      },
    );
  }
}

/// Settings: shows the connected server, signs out, or quits the app.
class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  Future<void> _signOut(BuildContext context, WidgetRef ref) async {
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
            .showSnackBar(SnackBar(content: Text('Sign out failed: $e')));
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

    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        children: [
          ListTile(
            leading: const Icon(Icons.cloud_outlined),
            title: const Text('Server'),
            subtitle: Text(status.serverUrl.isEmpty ? '—' : status.serverUrl),
          ),
          ListTile(
            leading: const Icon(Icons.badge_outlined),
            title: const Text('Signed in as'),
            subtitle: Text(
              status.userEmail.isNotEmpty ? status.userEmail : status.userSub,
            ),
          ),
          ListTile(
            leading: const Icon(Icons.devices_other_outlined),
            title: const Text('Device ID'),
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
                    title: const Text('Network access'),
                    subtitle: Text(status.zitiEnrolled
                        ? 'OpenZiti overlay connected'
                        : 'Device enrolled'),
                    trailing: Icon(
                      status.zitiEnrolled ? Icons.check_circle : Icons.check,
                      color: Theme.of(context).colorScheme.primary,
                    ),
                  )
                : ListTile(
                    leading: const Icon(Icons.hub_outlined),
                    title: const Text('Set up network access'),
                    subtitle: const Text(
                        'Enroll this device for OpenZiti access (needs a code)'),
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
              title: const Text('Require biometric unlock'),
              subtitle: const Text(
                  'Lock the app with Face ID / fingerprint / device PIN'),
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
              title: const Text('Control logs'),
              subtitle: const Text('Engine / control-plane activity'),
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
            title: const Text("Why can't I connect?"),
            subtitle: const Text('Check this device and see how to fix it'),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const DoctorScreen()),
            ),
          ),
          ListTile(
            leading: const Icon(Icons.logout),
            title: const Text('Sign out'),
            onTap: () => _signOut(context, ref),
          ),
          // "Quit" is a desktop-only concept (mobile apps are backgrounded,
          // not quit, and there is no spawned engine to tear down).
          if (!Platform.isIOS && !Platform.isAndroid)
            ListTile(
              leading: const Icon(Icons.power_settings_new),
              title: const Text('Quit OpenIDX'),
              onTap: () => _quit(context, ref),
            ),
        ],
      ),
    );
  }
}
