import 'dart:io';

import 'package:crocodile_https/core/app_info.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('appVersion matches the version in pubspec.yaml', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    final match = RegExp(
      r'^version:\s*(\d+\.\d+\.\d+)',
      multiLine: true,
    ).firstMatch(pubspec);

    expect(match, isNotNull, reason: 'pubspec.yaml has no version field');
    expect(appVersion, match!.group(1));
  });
}
