import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:openidx_engine/openidx_engine.dart';

import '../../../l10n/strings.dart';

/// In-app viewer for the on-device engine/control log (`control.log`), so users
/// can inspect control-plane activity without adb. Mobile-only: the engine runs
/// in-process via the gomobile plugin, which persists a rolling tail to the app
/// sandbox and mirrors it to logcat.
class ControlLogsScreen extends StatefulWidget {
  const ControlLogsScreen({super.key});

  @override
  State<ControlLogsScreen> createState() => _ControlLogsScreenState();
}

class _ControlLogsScreenState extends State<ControlLogsScreen> {
  final OpenidxEngine _engine = OpenidxEngine();
  late Future<String> _future;

  @override
  void initState() {
    super.initState();
    _future = _load();
  }

  Future<String> _load() async {
    try {
      final s = await _engine.logs();
      return s.trim().isEmpty ? Strings.system().t(Msg.noControlLogs) : s;
    } on Object catch (e) {
      // Called from initState, so there is no context to ask for the language.
      return Strings.system().t(Msg.logsReadFailed, {'error': e});
    }
  }

  void _refresh() => setState(() => _future = _load());

  @override
  Widget build(BuildContext context) {
    final l10n = Strings.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.t(Msg.controlLogs)),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: l10n.t(Msg.refresh),
            onPressed: _refresh,
          ),
          IconButton(
            icon: const Icon(Icons.copy_all_outlined),
            tooltip: l10n.t(Msg.copy),
            onPressed: () async {
              // Resolve the messenger *before* the awaits: looking it up off
              // `context` afterwards is a use across an async gap, which the
              // `mounted` check on the State does not make safe.
              final messenger = ScaffoldMessenger.of(context);
              final s = await _future;
              await Clipboard.setData(ClipboardData(text: s));
              if (!mounted) return;
              messenger.showSnackBar(
                SnackBar(content: Text(l10n.t(Msg.logsCopied))),
              );
            },
          ),
        ],
      ),
      body: FutureBuilder<String>(
        future: _future,
        builder: (context, snap) {
          if (!snap.hasData) {
            return const Center(child: CircularProgressIndicator());
          }
          return Scrollbar(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(12),
              child: SelectableText(
                snap.data!,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ),
          );
        },
      ),
    );
  }
}
