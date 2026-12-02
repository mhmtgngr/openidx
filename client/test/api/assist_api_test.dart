import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:openidx_client/api/api_client.dart';
import 'package:openidx_client/api/assist.dart';
import 'package:openidx_client/api/token_store.dart';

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

/// One request as the fake server saw it.
class _Seen {
  _Seen(this.method, this.path, this.query, this.headers, this.body);
  final String method;
  final String path;
  final Map<String, String> query;
  final HttpHeaders headers;
  final Object? body;
}

/// Serves canned answers per "METHOD path" and records what was asked.
Future<(HttpServer, String, List<_Seen>)> _serve(
    Map<String, (int, Object?)> routes) async {
  final seen = <_Seen>[];
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((req) async {
    final raw = await utf8.decoder.bind(req).join();
    seen.add(_Seen(req.method, req.uri.path, req.uri.queryParameters,
        req.headers, raw.isEmpty ? null : jsonDecode(raw)));
    final answer = routes['${req.method} ${req.uri.path}'];
    if (answer == null) {
      req.response.statusCode = 404;
      req.response.headers.contentType = ContentType.json;
      req.response.write(jsonEncode({'error': 'not found'}));
      await req.response.close();
      return;
    }
    req.response.statusCode = answer.$1;
    req.response.headers.contentType = ContentType.json;
    req.response.write(jsonEncode(answer.$2));
    await req.response.close();
  });
  return (server, 'http://${server.address.address}:${server.port}', seen);
}

AssistApi _api(String base) =>
    AssistApi(ApiClient(baseUrl: base, tokens: _EmptyTokens()));

const _card = {
  'intent_id': 'i-1',
  'kind': 'connect',
  'target_id': 'pam:e1',
  'name': 'PRTG Server 1',
  'what': 'remote_desktop',
  'group': ['Servers'],
  'action': {
    'method': 'POST',
    'path': '/api/v1/access/pam/entries/e1/connect'
  },
  'expires_at': '2026-11-30T10:00:00Z',
};

void main() {
  test('destinations finds places on the person’s own map', () async {
    final (server, base, seen) = await _serve({
      'GET /api/v1/access/my/destinations': (
        200,
        {
          'matches': [
            {
              'id': 'pam:e1',
              'name': 'PRTG Server 1',
              'kind': 'remote_desktop',
              'group': ['Servers', 'Türk Telekom'],
              'reach': 'broker',
              'status': 'ready',
              'score': 70
            },
            {
              'id': 'pam:e2',
              'name': 'Approval Server',
              'kind': 'remote_desktop',
              'group': [],
              'reach': 'broker',
              'status': 'request_access',
              'score': 60
            },
          ],
          'total_visible': 9
        }
      ),
    });
    addTearDown(server.close);
    final found = await _api(base).destinations('prtg sunucu');
    expect(seen.single.query['q'], 'prtg sunucu');
    expect(found, hasLength(2));
    expect(found.first.name, 'PRTG Server 1');
    expect(found.first.group, ['Servers', 'Türk Telekom']);
    expect(found.first.ready, isTrue);
    expect(found.last.needsRequest, isTrue);
  });

  test('a card is asked for and its click carries it', () async {
    final (server, base, seen) = await _serve({
      'POST /api/v1/access/my/assist/cards': (
        200,
        {
          'cards': [_card]
        }
      ),
      'POST /api/v1/access/pam/entries/e1/connect': (
        200,
        {'launch_type': 'guacamole', 'connect_url': 'https://x/guac'}
      ),
    });
    addTearDown(server.close);
    final api = _api(base);
    final card = await api.card('pam:e1', CardKind.connect);
    expect(card, isNotNull);
    expect(seen.first.body, {'target': 'pam:e1', 'kind': 'connect'});
    final launch = await api.run(card!);
    expect(seen.last.path, '/api/v1/access/pam/entries/e1/connect');
    expect(seen.last.headers.value('X-Assist-Intent'), 'i-1');
    expect(launch.openUrl, 'https://x/guac');
  });

  test('no card (switched off, or not this person’s) is null, not an error',
      () async {
    final (server, base, _) = await _serve({});
    addTearDown(server.close);
    expect(await _api(base).card('pam:e9', CardKind.connect), isNull);
  });

  test('an access request carries the reason', () async {
    final (server, base, seen) = await _serve({
      'POST /api/v1/access/pam/entries/e1/request': (201, {'status': 'pending'}),
    });
    addTearDown(server.close);
    final card = AssistCard.fromJson({
      ..._card,
      'kind': 'request_access',
      'action': {
        'method': 'POST',
        'path': '/api/v1/access/pam/entries/e1/request'
      }
    });
    final launch = await _api(base).run(card, reason: 'month end');
    expect(seen.single.body, {'reason': 'month end'});
    expect(launch.requested, isTrue);
  });

  test('a web place is opened in the browser, never javascript:', () {
    final web = AssistCard.fromJson({
      ..._card,
      'action': {'method': 'GET', 'url': 'https://wiki.example.test/'}
    });
    expect(web.browserUrl, 'https://wiki.example.test/');
    final bad = AssistCard.fromJson({
      ..._card,
      'action': {'method': 'GET', 'url': 'javascript:alert(1)'}
    });
    expect(bad.browserUrl, isNull);
  });

  test('ask sends the connect chat and reads its cards', () async {
    final (server, base, seen) = await _serve({
      'POST /api/v1/access/my/assist/messages': (
        200,
        {
          'session_id': 's-1',
          'reply': 'PRTG is ready. Press Connect.',
          'assistant': true,
          'diagnosis': {},
          'cards': [_card]
        }
      ),
    });
    addTearDown(server.close);
    final reply = await _api(base).ask('beni PRTG ye bağla', lang: 'tr');
    expect(seen.single.body,
        {'message': 'beni PRTG ye bağla', 'mode': 'connect', 'lang': 'tr'});
    expect(reply.sessionId, 's-1');
    expect(reply.reply, 'PRTG is ready. Press Connect.');
    expect(reply.assistant, isTrue);
    expect(reply.cards.single.name, 'PRTG Server 1');

    await _api(base).ask('again', sessionId: 's-1');
    expect((seen.last.body as Map)['session_id'], 's-1');
  });

  test('an empty connect_url falls back to url', () async {
    final (server, base, _) = await _serve({
      'POST /api/v1/access/pam/entries/e1/connect': (
        200,
        {'launch_type': 'url', 'connect_url': '', 'url': 'https://app.example.test/'}
      ),
    });
    addTearDown(server.close);
    final launch = await _api(base).run(AssistCard.fromJson(_card));
    expect(launch.openUrl, 'https://app.example.test/');
  });

  test('a card path that could leave this service is not followed', () {
    for (final path in [
      '/api/v1/access/../admin/users',
      '/api/v1/access//evil',
      '/api/v1/access/pam/entries/e1/connect?x=1',
      '/api/v1/access/pam/entries/e1/connect#x',
      '/api/v1/admin/users',
    ]) {
      final card = AssistCard.fromJson({
        ..._card,
        'action': {'method': 'POST', 'path': path}
      });
      expect(card.path, isNull, reason: path);
    }
  });

  test('diagnoseTarget reads the ladder, the causes and the device’s name',
      () async {
    final (server, base, seen) = await _serve({
      'POST /api/v1/access/my/diagnose/target': (200, {
        'target': {'id': 'pam:e1', 'name': 'PRTG Server 1'},
        'first_failing_stage': 'device_trust',
        'agent_id': 'agent-1',
        'device_name': 'ADA-LAPTOP',
        'verdict': {
          'healthy': false,
          'causes': [
            {'code': 'POSTURE_FAIL'}
          ],
          'ladder': [
            {'stage': 'network', 'state': 'pass'},
            {
              'stage': 'device_trust',
              'state': 'fail',
              'causes': ['POSTURE_FAIL']
            },
          ],
        },
      }),
    });
    addTearDown(server.close);
    final d = await _api(base).diagnoseTarget('pam:e1');
    expect(seen.single.body, {'target': 'pam:e1'});
    expect(d.name, 'PRTG Server 1');
    expect(d.healthy, isFalse);
    expect(d.deviceName, 'ADA-LAPTOP');
    expect(d.causes, ['POSTURE_FAIL']);
    expect(d.ladder.map((r) => '${r.stage}=${r.state}').toList(),
        ['network=pass', 'device_trust=fail']);
    expect(d.ladder[1].causes, ['POSTURE_FAIL']);
  });

  test('diagnoseTarget: a place that is gone is an error, not an answer',
      () async {
    final (server, base, _) = await _serve({});
    addTearDown(server.close);
    expect(_api(base).diagnoseTarget('pam:gone'), throwsA(isA<ApiException>()));
  });
}
