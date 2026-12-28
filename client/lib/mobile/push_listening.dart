import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

/// Whether sign-in approvals can reach this phone right now. NtfyInbox sets
/// it; the Approvals tab shows it, because an empty list looks the same
/// whether nothing is waiting or nothing can arrive.
enum PushListening {
  /// Not known yet.
  starting,

  /// The topic answers.
  listening,

  /// The server has no push channel: nothing will ever arrive here.
  notConfigured,

  /// The server or its push channel does not answer.
  unreachable,
}

final pushListeningProvider =
    StateProvider<PushListening>((ref) => PushListening.starting);

/// Says why sign-in approvals are not arriving; nothing while they can.
class PushListeningBanner extends ConsumerWidget {
  const PushListeningBanner({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final text = switch (ref.watch(pushListeningProvider)) {
      PushListening.notConfigured =>
        'Your organization has not set up push notifications. Sign-in '
            'requests will not appear here; use a code from the Codes tab.',
      PushListening.unreachable =>
        'Cannot reach the push service, so new sign-in requests may not '
            'appear. Still trying.',
      PushListening.starting || PushListening.listening => null,
    };
    if (text == null) return const SizedBox.shrink();
    final scheme = Theme.of(context).colorScheme;
    return Material(
      color: scheme.secondaryContainer,
      child: ListTile(
        leading: Icon(Icons.notifications_off_outlined,
            color: scheme.onSecondaryContainer),
        title: Text(text,
            style:
                TextStyle(fontSize: 13, color: scheme.onSecondaryContainer)),
      ),
    );
  }
}
