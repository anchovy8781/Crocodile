/// Placeholder shown where the engine has no measurement.
const String noValue = '—';

/// 1234567 -> "1,234,567"
String formatCount(int value) {
  final digits = value.abs().toString();
  final buffer = StringBuffer();
  for (var i = 0; i < digits.length; i++) {
    if (i > 0 && (digits.length - i) % 3 == 0) buffer.write(',');
    buffer.write(digits[i]);
  }
  return value < 0 ? '-$buffer' : buffer.toString();
}

/// null -> "—", 3.2 ms -> "3.2 ms", 42 ms -> "42 ms", 1.5 s -> "1.5 s"
String formatLatency(Duration? latency) {
  if (latency == null) return noValue;
  final ms = latency.inMicroseconds / 1000.0;
  if (ms < 10) return '${ms.toStringAsFixed(1)} ms';
  if (ms.round() >= 1000) return '${(ms / 1000).toStringAsFixed(1)} s';
  return '${ms.round()} ms';
}

/// 2026-12-18 22:07 (local time, no seconds)
String formatDateTime(DateTime time) {
  String two(int v) => v.toString().padLeft(2, '0');
  return '${time.year}-${two(time.month)}-${two(time.day)} '
      '${two(time.hour)}:${two(time.minute)}';
}
