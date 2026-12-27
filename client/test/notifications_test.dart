import 'package:dio/dio.dart' show Options;
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/api_client.dart';
import 'package:openidx_client/api/governance.dart';
import 'package:openidx_client/api/notifications.dart';
import 'package:openidx_client/api/token_store.dart';
import 'package:openidx_client/mobile/deep_links.dart';
import 'package:openidx_client/mobile/ntfy_inbox.dart';
import 'package:openidx_client/state/api_providers.dart';
import 'package:openidx_client/ui/screens/mobile/approvals_screen.dart';

/// The Approvals tab leads to the notifications and says when sign-in requests
/// cannot arrive, and marking as read sends what the server reads
/// (internal/notifications/service.go handleMarkAsRead).

class _EmptyTokens implements TokenStore {
  @override
  Future<String?> accessToken() async => null;
  @override
  Future<String?> refreshToken() async => null;
  @override
  Future<String?> orgSlug() async => null;
  @override
  Future<void> save({String? access, String? refresh, String? orgSlug}) async {}
  @override
  Future<void> clear() async {}
}

/// Answers the notification routes from memory and records every POST.
class _FakeServer extends ApiClient {
  _FakeServer() : super(baseUrl: 'http://localhost', tokens: _EmptyTokens());

  final posts = <(String, Object?)>[];
  final read = <String>{};
  bool refuse = false;
  Map<String, dynamic> push = {'enabled': false};
  bool offline = false;

  @override
  Future<T> get<T>(String path, {Map<String, dynamic>? query}) async {
    if (offline) throw const ApiException(0, 'offline');
    if (path.endsWith('/push-config')) return push as T;
    return {
      'notifications': [
        for (final id in ['n1', 'n2'])
          {
            'id': id,
            'title': 'Title $id',
            'body': 'Body',
            'type': 'security',
            'link': null,
            'read': read.contains(id),
            'created_at': '2026-12-01T10:00:00Z',
          },
      ],
      'total': 2,
    } as T;
  }

  @override
  Future<T> post<T>(String path, {Object? data, Options? options}) async {
    if (refuse) throw const ApiException(500, 'refused');
    posts.add((path, data));
    if (path.endsWith('/mark-all-read')) {
      read.addAll(['n1', 'n2']);
    } else {
      read.addAll(((data! as Map)['notification_ids'] as List).cast<String>());
    }
    return <String, dynamic>{'message': 'ok'} as T;
  }
}

class _Links extends DeepLinkService {
  @override
  Future<void> init() async {}
}

class _Poller extends NtfyTopicPoller {
  _Poller(PushConfig c) : super(baseUrl: c.baseUrl, topic: c.topic);
  bool fails = false;
  @override
  Future<List<String>> poll() async =>
      fails ? throw StateError('no answer') : const [];
}

void main() {
  late _FakeServer server;
  setUp(() => server = _FakeServer());

  Future<void> open(WidgetTester tester, Widget child) => tester.pumpWidget(
        ProviderScope(
          overrides: [
            apiClientProvider.overrideWithValue(server),
            myApprovalsProvider.overrideWith((ref) async => <ApprovalItem>[]),
            deepLinkServiceProvider.overrideWithValue(_Links()),
          ],
          child: MaterialApp(home: child),
        ),
      );

  testWidgets('the bell counts the unread ones and opens the list',
      (tester) async {
    await open(tester, const ApprovalsScreen());
    await tester.pumpAndSettle();
    expect(find.text('2'), findsOneWidget);

    await tester.tap(find.byTooltip('Notifications'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Title n1'));
    await tester.pumpAndSettle();
    expect(server.posts.single.$1, '/api/v1/identity/notifications/mark-read');
    expect(server.posts.single.$2, {
      'notification_ids': ['n1'],
    });

    // Already read: nothing to send.
    await tester.tap(find.text('Title n1'));
    await tester.pumpAndSettle();
    expect(server.posts, hasLength(1));

    await tester.tap(find.byTooltip('Mark all read'));
    await tester.pumpAndSettle();
    expect(
        server.posts.last.$1, '/api/v1/identity/notifications/mark-all-read');
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('2'), findsNothing);
  });

  testWidgets('a refused mark-read is said', (tester) async {
    server.refuse = true;
    await open(tester, const ApprovalsScreen());
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Notifications'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Mark all read'));
    await tester.pump();
    expect(find.textContaining('Could not mark as read'), findsOneWidget);
  });

  group('why no sign-in request arrives', () {
    const notSetUp = 'has not set up push notifications';
    const unreachable = 'Cannot reach the push service';
    late _Poller poller;

    Future<void> start(WidgetTester tester) => open(
        tester,
        NtfyInbox(
          pollerFor: (c) => poller = _Poller(c),
          child: const ApprovalsScreen(),
        ));

    testWidgets('the server has no push channel', (tester) async {
      await start(tester);
      await tester.pumpAndSettle();
      expect(find.textContaining(notSetUp), findsOneWidget);
    });

    testWidgets('the push channel stops answering, and answers again',
        (tester) async {
      server.push = {
        'enabled': true,
        'base_url': 'https://push.example.test',
        'topic': 'topic',
      };
      await start(tester);
      await tester.pumpAndSettle();
      expect(find.byIcon(Icons.notifications_off_outlined), findsNothing);

      poller.fails = true;
      await tester.pump(ntfyPollInterval);
      await tester.pump();
      expect(find.textContaining(unreachable), findsNothing,
          reason: 'one missed poll is the network');
      for (var i = 0; i < ntfyFailuresBeforeNotice; i++) {
        await tester.pump(ntfyPollInterval);
      }
      await tester.pump();
      expect(find.textContaining(unreachable), findsOneWidget);

      poller.fails = false;
      await tester.pump(ntfyPollInterval);
      await tester.pump();
      expect(find.textContaining(unreachable), findsNothing);
    });

    testWidgets('the server does not answer, and is asked again',
        (tester) async {
      server.offline = true;
      await start(tester);
      await tester.pump();
      await tester.pump();
      expect(find.textContaining(unreachable), findsOneWidget);
      server.offline = false;
      await tester.pump(ntfyPollInterval * 5);
      await tester.pump();
      expect(find.textContaining(notSetUp), findsOneWidget);
    });
  });
}
