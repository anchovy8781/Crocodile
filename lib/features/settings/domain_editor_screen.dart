import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/theme/app_colors.dart';
import 'widgets/settings_widgets.dart';

/// Edits a list of domains, one per line. The native side normalises and
/// validates; an invalid line comes back as an error message.
class DomainEditorScreen extends StatefulWidget {
  const DomainEditorScreen({
    super.key,
    required this.title,
    required this.help,
    required this.initial,
    required this.onSave,
  });

  final String title;
  final String help;
  final List<String> initial;

  /// Returns an error message, or null when saved.
  final Future<String?> Function(List<String> domains) onSave;

  @override
  State<DomainEditorScreen> createState() => _DomainEditorScreenState();
}

class _DomainEditorScreenState extends State<DomainEditorScreen> {
  late final TextEditingController _text;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _text = TextEditingController(text: widget.initial.join('\n'));
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final lines = _text.text
        .split('\n')
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toList();
    setState(() => _saving = true);
    final error = await widget.onSave(lines);
    if (!mounted) return;
    setState(() => _saving = false);
    if (error == null) {
      Navigator.of(context).pop();
    } else {
      showMessage(context, error);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(widget.title),
        scrolledUnderElevation: 0,
        actions: [
          TextButton(
            onPressed: _saving ? null : () => unawaited(_save()),
            child: const Text('저장'),
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.fromLTRB(20, 16, 20, 20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              widget.help,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: AppColors.textSecondary,
                  ),
            ),
            const SizedBox(height: 12),
            Expanded(
              child: TextField(
                controller: _text,
                enabled: !_saving,
                autocorrect: false,
                enableSuggestions: false,
                keyboardType: TextInputType.multiline,
                maxLines: null,
                expands: true,
                textAlignVertical: TextAlignVertical.top,
                decoration: const InputDecoration(
                  border: OutlineInputBorder(),
                  hintText: 'example.com',
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
