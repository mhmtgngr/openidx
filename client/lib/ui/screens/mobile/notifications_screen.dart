import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../api/notifications.dart';
import '../../../l10n/strings.dart';
import '../../../state/api_providers.dart';

/// Notification inbox: list with unread markers and a mark-all-read action.
class NotificationsScreen extends ConsumerWidget {
  const NotificationsScreen({super.key});

  /// Runs one mark-read call and reloads the list, or says that it failed.
  Future<void> _mark(
      BuildContext context, WidgetRef ref, Future<void> Function() call) async {
    final messenger = ScaffoldMessenger.of(context);
    final l10n = Strings.of(context);
    try {
      await call();
      ref.invalidate(notificationsProvider);
    } on Object catch (e) {
      messenger.showSnackBar(SnackBar(
          content: Text(l10n.t(Msg.markReadFailed, {'error': e}))));
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final notifications = ref.watch(notificationsProvider);
    final l10n = Strings.of(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.t(Msg.notifications)),
        actions: [
          IconButton(
            tooltip: l10n.t(Msg.markAllRead),
            icon: const Icon(Icons.mark_email_read_outlined),
            onPressed: () => _mark(
                context, ref, ref.read(notificationsApiProvider).markAllRead),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () async => ref.invalidate(notificationsProvider),
        child: notifications.when(
          loading: () => const Center(child: CircularProgressIndicator()),
          error: (e, _) => ListView(children: [
            const SizedBox(height: 120),
            Center(
                child: Text(l10n.t(Msg.notificationsFailed, {'error': e}))),
          ]),
          data: (items) {
            if (items.isEmpty) {
              return ListView(children: [
                const SizedBox(height: 120),
                Center(child: Text(l10n.t(Msg.allCaughtUp))),
              ]);
            }
            return ListView.separated(
              itemCount: items.length,
              separatorBuilder: (_, __) => const Divider(height: 1),
              itemBuilder: (context, i) => _NotificationTile(
                notification: items[i],
                onTap: () {
                  if (items[i].read) return;
                  _mark(
                      context,
                      ref,
                      () => ref
                          .read(notificationsApiProvider)
                          .markRead([items[i].id]));
                },
              ),
            );
          },
        ),
      ),
    );
  }
}

class _NotificationTile extends StatelessWidget {
  const _NotificationTile({required this.notification, required this.onTap});
  final AppNotification notification;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return ListTile(
      leading: Icon(
        notification.read
            ? Icons.notifications_none
            : Icons.notifications_active,
        color: notification.read
            ? Theme.of(context).disabledColor
            : Theme.of(context).colorScheme.primary,
      ),
      title: Text(
        notification.title,
        style: TextStyle(
          fontWeight:
              notification.read ? FontWeight.normal : FontWeight.w600,
        ),
      ),
      subtitle: Text(notification.body),
      trailing: notification.createdAt.isEmpty
          ? null
          : Text(notification.createdAt,
              style: const TextStyle(fontSize: 11)),
      onTap: onTap,
    );
  }
}
