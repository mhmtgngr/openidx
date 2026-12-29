import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../l10n/strings.dart';
import '../mobile/app_lock.dart';
import 'screens/mobile/approvals_screen.dart';
import 'screens/mobile/authenticator_screen.dart';
import 'screens/my_access_screen.dart';
import 'screens/settings_screen.dart';

/// Bottom-navigation shell used on iOS/Android (desktop keeps its window/tray
/// shell in `main.dart`). Tabs: Codes / Approvals / Access / Settings.
///
/// "Access" is the one place that answers "what can I reach": sign-in apps,
/// network apps, other resources and privileged connections all live there, so
/// privileged access is no longer a separate destination.
///
/// The whole shell is wrapped in an [AppLockGate] so biometric app-lock covers
/// every tab. Notifications and push-approval are reached via deep links /
/// the notifications action rather than a dedicated tab, to keep the bar to
/// four primary destinations.
class MobileShell extends ConsumerStatefulWidget {
  const MobileShell({super.key});

  @override
  ConsumerState<MobileShell> createState() => _MobileShellState();
}

class _MobileShellState extends ConsumerState<MobileShell> {
  int _index = 0;

  static const _tabs = <Widget>[
    AuthenticatorScreen(),
    ApprovalsScreen(),
    MyAccessScreen(),
    SettingsScreen(),
  ];

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return AppLockGate(
      child: Scaffold(
        body: IndexedStack(index: _index, children: _tabs),
        bottomNavigationBar: NavigationBar(
          selectedIndex: _index,
          onDestinationSelected: (i) => setState(() => _index = i),
          destinations: [
            NavigationDestination(
                icon: const Icon(Icons.pin_outlined),
                selectedIcon: const Icon(Icons.pin),
                label: l10n.t(Msg.codes)),
            NavigationDestination(
                icon: const Icon(Icons.approval_outlined),
                selectedIcon: const Icon(Icons.approval),
                label: l10n.t(Msg.approvals)),
            NavigationDestination(
                icon: const Icon(Icons.vpn_key_outlined),
                selectedIcon: const Icon(Icons.vpn_key),
                label: l10n.t(Msg.access)),
            NavigationDestination(
                icon: const Icon(Icons.settings_outlined),
                selectedIcon: const Icon(Icons.settings),
                label: l10n.t(Msg.settings)),
          ],
        ),
      ),
    );
  }
}
