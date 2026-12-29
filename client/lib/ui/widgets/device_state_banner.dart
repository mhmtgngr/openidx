import 'package:flutter/material.dart';

import '../../engine/models.dart';
import '../../l10n/strings.dart';

/// The one surface that tells the user what this device is allowed to do.
///
/// The design's first rule is that a device starts with the minimum and earns
/// more by proving things, and that its user always sees which of those it has.
/// Before this, the client showed "Enrolled: Yes" and nothing else, so a device
/// waiting for an administrator looked exactly like a device that was working,
/// and a revoked one looked like a network problem.
///
/// Each state gets one line of what it means and one line of what changes it.
/// Nothing here spins: an unreachable server says so, because a spinner on a
/// state the user cannot influence is just a lie with an animation.
class DeviceStateBanner extends StatelessWidget {
  const DeviceStateBanner({super.key, required this.state, this.onRefresh});

  final DeviceState state;
  final VoidCallback? onRefresh;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final l10n = Strings.of(context);
    final v = _view(state, scheme, l10n);

    return Card(
      color: v.background,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(v.icon, color: v.foreground, semanticLabel: v.title),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    v.title,
                    style: Theme.of(context)
                        .textTheme
                        .titleMedium
                        ?.copyWith(color: v.foreground, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 4),
                  Text(v.detail, style: TextStyle(color: v.foreground)),
                  if (v.next.isNotEmpty) ...[
                    const SizedBox(height: 8),
                    Text(
                      v.next,
                      style: Theme.of(context)
                          .textTheme
                          .bodySmall
                          ?.copyWith(color: v.foreground),
                    ),
                  ],
                ],
              ),
            ),
            if (onRefresh != null)
              IconButton(
                tooltip: l10n.t(Msg.checkAgain),
                icon: Icon(Icons.refresh, color: v.foreground),
                onPressed: onRefresh,
              ),
          ],
        ),
      ),
    );
  }

  static _BannerView _view(
      DeviceState s, ColorScheme scheme, Strings l10n) {
    if (!s.enrolled && s.state == 'not_enrolled') {
      return _BannerView(
        icon: Icons.phonelink_setup,
        title: l10n.t(Msg.bannerNotEnrolledTitle),
        detail: l10n.t(Msg.bannerNotEnrolledDetail),
        next: l10n.t(Msg.bannerNotEnrolledNext),
        background: scheme.surface,
        foreground: scheme.onSurface,
      );
    }
    switch (s.state) {
      case 'pending':
        return _BannerView(
          icon: Icons.hourglass_top,
          title: l10n.t(Msg.bannerPendingTitle),
          detail: l10n.t(Msg.bannerPendingDetail),
          next: l10n.t(Msg.bannerPendingNext),
          background: scheme.tertiaryContainer,
          foreground: scheme.onTertiaryContainer,
        );
      case 'active':
        if (s.deviceTrusted) {
          return _BannerView(
            icon: Icons.verified_user,
            title: l10n.t(Msg.bannerTrustedTitle),
            detail: l10n.t(Msg.bannerTrustedDetail),
            next: '',
            background: scheme.primaryContainer,
            foreground: scheme.onPrimaryContainer,
          );
        }
        return _BannerView(
          icon: Icons.check_circle_outline,
          title: l10n.t(Msg.enrolled),
          detail: l10n.t(Msg.bannerEnrolledDetail),
          next: l10n.t(Msg.bannerEnrolledNext),
          background: scheme.secondaryContainer,
          foreground: scheme.onSecondaryContainer,
        );
      case 'suspended':
        return _BannerView(
          icon: Icons.pause_circle_outline,
          title: l10n.t(Msg.bannerSuspendedTitle),
          detail: l10n.t(Msg.bannerSuspendedDetail),
          next: l10n.t(Msg.contactAdministrator),
          background: scheme.tertiaryContainer,
          foreground: scheme.onTertiaryContainer,
        );
      case 'revoked':
        return _BannerView(
          icon: Icons.gpp_bad,
          title: l10n.t(Msg.bannerRevokedTitle),
          detail: l10n.t(Msg.bannerRevokedDetail),
          next: l10n.t(Msg.bannerRevokedNext),
          background: scheme.errorContainer,
          foreground: scheme.onErrorContainer,
        );
      case 'credential_invalid':
        // The server answered and refused this device's credential. Not
        // revoked, and not a network problem: enrolling again fixes it.
        return _BannerView(
          icon: Icons.key_off,
          title: l10n.t(Msg.bannerCredentialTitle),
          detail: l10n.t(Msg.bannerCredentialDetail),
          next: l10n.t(Msg.bannerCredentialNext),
          background: scheme.errorContainer,
          foreground: scheme.onErrorContainer,
        );
      default:
        // "unknown": the server could not be asked. Never render this as a
        // refusal — the device may be perfectly fine and simply offline.
        return _BannerView(
          icon: Icons.cloud_off,
          title: l10n.t(Msg.bannerUnknownTitle),
          detail: l10n.t(s.serverReachable
              ? Msg.bannerUnknownAnswered
              : Msg.bannerUnknownNotAsked),
          next: l10n.t(Msg.bannerUnknownNext),
          background: scheme.surface,
          foreground: scheme.onSurface,
        );
    }
  }
}

class _BannerView {
  const _BannerView({
    required this.icon,
    required this.title,
    required this.detail,
    required this.next,
    required this.background,
    required this.foreground,
  });

  final IconData icon;
  final String title;
  final String detail;
  final String next;
  final Color background;
  final Color foreground;
}
