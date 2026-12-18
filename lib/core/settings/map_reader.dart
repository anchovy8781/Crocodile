/// Small strict readers for the maps that arrive over the platform channel.
/// A wrong shape throws [FormatException]; callers surface a generic error.
library;

Map<Object?, Object?> asMap(Object? value, String what) {
  if (value is Map) return Map<Object?, Object?>.from(value);
  throw FormatException('$what is not a map');
}

List<Object?> asList(Object? value, String what) {
  if (value is List) return List<Object?>.from(value);
  throw FormatException('$what is not a list');
}

String asString(Object? value, String what) {
  if (value is String) return value;
  throw FormatException('$what is not a string');
}

bool asBool(Object? value, String what) {
  if (value is bool) return value;
  throw FormatException('$what is not a bool');
}

int asInt(Object? value, String what) {
  if (value is num) return value.toInt();
  throw FormatException('$what is not a number');
}

int? asIntOrNull(Object? value) => value is num ? value.toInt() : null;

double? asDoubleOrNull(Object? value) => value is num ? value.toDouble() : null;

String? asStringOrNull(Object? value) => value is String ? value : null;

Duration? millisToDuration(Object? value) =>
    value is num ? Duration(microseconds: (value * 1000).round()) : null;
