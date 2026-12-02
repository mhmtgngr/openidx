import 'package:dio/dio.dart';

import 'api_client.dart';

/// The connect assistant, as the web console's "Where do you want to go?":
/// find a place on the person's own map, ask the server for the card that
/// opens it, and press it with the person's own session. The server makes
/// every card (name and action come from the map, never from a model); the
/// app only draws it and sends it back with the click, so every gate of a
/// plain click applies.
class AssistApi {
  AssistApi(this._api);
  final ApiClient _api;

  /// `GET /api/v1/access/my/destinations?q=` — places the person may open
  /// that the words mean. A place they cannot see is never among them.
  Future<List<Destination>> destinations(String query) async {
    final json = await _api.get<dynamic>('/api/v1/access/my/destinations',
        query: {'q': query});
    final matches = json is Map<String, dynamic> ? json['matches'] : null;
    if (matches is! List) return const [];
    return matches
        .whereType<Map<String, dynamic>>()
        .map(Destination.fromJson)
        .toList(growable: false);
  }

  /// `POST /api/v1/access/my/assist/cards` — the card for one place, or null
  /// when there is none to show (cards switched off here, or no card for
  /// this place, which the server does not tell apart).
  Future<AssistCard?> card(String target, CardKind kind) async {
    try {
      final json = await _api.post<dynamic>('/api/v1/access/my/assist/cards',
          data: {'target': target, 'kind': kind.wire});
      final cards = json is Map<String, dynamic> ? json['cards'] : null;
      if (cards is List && cards.isNotEmpty && cards.first is Map) {
        return AssistCard.fromJson(cards.first as Map<String, dynamic>);
      }
      return null;
    } on ApiException catch (e) {
      if (e.status == 404) return null;
      rethrow;
    }
  }

  /// Presses a card: the endpoint it names, with the card attached
  /// (X-Assist-Intent), so the server ties the click to the offer. A web
  /// place has no request to make: open [AssistCard.browserUrl] instead.
  Future<CardOutcome> run(AssistCard card, {String reason = ''}) async {
    final path = card.path;
    if (path == null) return const CardOutcome();
    final options = Options(headers: {'X-Assist-Intent': card.intentId});
    if (card.kind == CardKind.requestAccess) {
      await _api.post<dynamic>(path,
          data: {'reason': reason.isEmpty ? 'Requested from the app' : reason},
          options: options);
      return const CardOutcome(requested: true);
    }
    final json = await _api.post<dynamic>(path, data: <String, dynamic>{},
        options: options);
    if (json is Map<String, dynamic>) {
      final connectUrl = json['connect_url']?.toString() ?? '';
      final url = connectUrl.isNotEmpty ? connectUrl : json['url']?.toString() ?? '';
      return CardOutcome(openUrl: safeHttpUrl(url));
    }
    return const CardOutcome();
  }

  /// `POST /api/v1/access/my/diagnose/target` — why a place does or does
  /// not open, as the server judges it step by step. Every field is a code;
  /// the app words them itself (diagnose_words.dart).
  Future<TargetDiagnosis> diagnoseTarget(String target) async {
    final json = await _api.post<dynamic>('/api/v1/access/my/diagnose/target',
        data: {'target': target});
    return TargetDiagnosis.fromJson(
        json is Map<String, dynamic> ? json : const <String, dynamic>{});
  }

  /// `POST /api/v1/access/my/assist/messages` in connect mode: the person's
  /// words to the assistant, and its answer with any cards it asked for.
  Future<AssistAnswer> ask(String message,
      {String? sessionId, String? lang}) async {
    final body = <String, dynamic>{'message': message, 'mode': 'connect'};
    if (sessionId != null && sessionId.isNotEmpty) body['session_id'] = sessionId;
    if (lang != null && lang.isNotEmpty) body['lang'] = lang;
    final json =
        await _api.post<dynamic>('/api/v1/access/my/assist/messages', data: body);
    return AssistAnswer.fromJson(
        json is Map<String, dynamic> ? json : const <String, dynamic>{});
  }
}

/// A card's path, only when it is plainly one of the access service's own:
/// no dot segments, empty segments, query or fragment that could carry the
/// session somewhere else once normalized.
String? _accessPath(String? path) {
  if (path == null || !path.startsWith('/api/v1/access/')) return null;
  if (path.contains('?') || path.contains('#') || path.contains('//')) return null;
  final segments = path.split('/').skip(1);
  if (segments.any((s) => s.isEmpty || s == '.' || s == '..')) return null;
  return path;
}

/// An address the app may open: http or https with a host, or null.
String? safeHttpUrl(String raw) {
  final u = Uri.tryParse(raw);
  if (u == null || (u.scheme != 'http' && u.scheme != 'https') || u.host.isEmpty) {
    return null;
  }
  return u.toString();
}

List<String> _strings(Object? v) =>
    v is List ? v.map((e) => e.toString()).toList(growable: false) : const [];

/// One place on the person's map, as the server described it.
class Destination {
  const Destination({
    required this.id,
    required this.name,
    required this.kind,
    required this.group,
    required this.status,
  });

  final String id;
  final String name;
  final String kind;
  final List<String> group;
  final String status;

  bool get ready => status == 'ready';
  bool get needsRequest => status == 'request_access';

  factory Destination.fromJson(Map<String, dynamic> j) => Destination(
        id: j['id']?.toString() ?? '',
        name: j['name']?.toString() ?? '',
        kind: j['kind']?.toString() ?? '',
        group: _strings(j['group']),
        status: j['status']?.toString() ?? '',
      );
}

enum CardKind {
  connect('connect'),
  requestAccess('request_access'),
  other('');

  const CardKind(this.wire);
  final String wire;

  static CardKind parse(String s) => CardKind.values
      .firstWhere((k) => k.wire == s && k != CardKind.other, orElse: () => CardKind.other);
}

/// A card the server made: the place it is for and the one action it runs.
class AssistCard {
  const AssistCard({
    required this.intentId,
    required this.kind,
    required this.targetId,
    required this.name,
    required this.group,
    required this.method,
    this.path,
    this.url,
  });

  final String intentId;
  final CardKind kind;
  final String targetId;
  final String name;
  final List<String> group;
  final String method;
  final String? path;
  final String? url;

  /// The address a web place opens at, when it is safe to open.
  String? get browserUrl =>
      method == 'GET' && url != null ? safeHttpUrl(url!) : null;

  factory AssistCard.fromJson(Map<String, dynamic> j) {
    final action = j['action'] is Map<String, dynamic>
        ? j['action'] as Map<String, dynamic>
        : const <String, dynamic>{};
    final path = action['path']?.toString();
    return AssistCard(
      intentId: j['intent_id']?.toString() ?? '',
      kind: CardKind.parse(j['kind']?.toString() ?? ''),
      targetId: j['target_id']?.toString() ?? '',
      name: j['name']?.toString() ?? '',
      group: _strings(j['group']),
      method: action['method']?.toString() ?? '',
      path: _accessPath(path),
      url: action['url']?.toString(),
    );
  }
}

/// What pressing a card came to.
class CardOutcome {
  const CardOutcome({this.openUrl, this.requested = false});

  /// A session or address to open in the browser.
  final String? openUrl;

  /// An access request was sent.
  final bool requested;
}

/// The assistant's answer to one message.
class AssistAnswer {
  const AssistAnswer({
    required this.sessionId,
    required this.reply,
    required this.assistant,
    required this.cards,
  });

  final String sessionId;
  final String reply;

  /// Whether a model answered; when false the app shows the search instead.
  final bool assistant;
  final List<AssistCard> cards;

  factory AssistAnswer.fromJson(Map<String, dynamic> j) => AssistAnswer(
        sessionId: j['session_id']?.toString() ?? '',
        reply: j['reply']?.toString() ?? '',
        assistant: j['assistant'] == true,
        cards: (j['cards'] is List ? j['cards'] as List : const [])
            .whereType<Map<String, dynamic>>()
            .map(AssistCard.fromJson)
            .toList(growable: false),
      );
}

/// One step of the server's diagnosis ladder (network, agent, tunnel,
/// device_trust, person, entitlement, service) and how it came out: pass,
/// fail, skipped, unknown or advisory.
class Rung {
  const Rung({required this.stage, required this.state, required this.causes});

  final String stage;
  final String state;
  final List<String> causes;

  factory Rung.fromJson(Map<String, dynamic> j) => Rung(
        stage: j['stage']?.toString() ?? '',
        state: j['state']?.toString() ?? '',
        causes: _strings(j['causes']),
      );
}

/// The server's answer to "why does this place not open?".
class TargetDiagnosis {
  const TargetDiagnosis({
    required this.name,
    required this.healthy,
    required this.causes,
    required this.ladder,
    required this.deviceName,
  });

  /// The place's name from the person's own map.
  final String name;
  final bool healthy;

  /// Cause codes, the first one first.
  final List<String> causes;
  final List<Rung> ladder;

  /// The device it was judged for, as the person's devices list names it;
  /// empty when it has no name.
  final String deviceName;

  factory TargetDiagnosis.fromJson(Map<String, dynamic> j) {
    final target = j['target'] is Map<String, dynamic>
        ? j['target'] as Map<String, dynamic>
        : const <String, dynamic>{};
    final verdict = j['verdict'] is Map<String, dynamic>
        ? j['verdict'] as Map<String, dynamic>
        : const <String, dynamic>{};
    return TargetDiagnosis(
      name: target['name']?.toString() ?? '',
      healthy: verdict['healthy'] == true,
      causes: (verdict['causes'] is List ? verdict['causes'] as List : const [])
          .whereType<Map<String, dynamic>>()
          .map((c) => c['code']?.toString() ?? '')
          .where((c) => c.isNotEmpty)
          .toList(growable: false),
      ladder: (verdict['ladder'] is List ? verdict['ladder'] as List : const [])
          .whereType<Map<String, dynamic>>()
          .map(Rung.fromJson)
          .toList(growable: false),
      deviceName: j['device_name']?.toString() ?? '',
    );
  }
}
