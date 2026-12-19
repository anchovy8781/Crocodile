import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';
import 'support/pump_app.dart';

/// Layout checks. A RenderFlex overflow is reported to the test framework as
/// an exception, so every screen below fails the test if anything on it does
/// not fit: on a small phone, with the largest text size, and with a system
/// navigation bar that covers the bottom of the window.

Future<void> _scrollTo(WidgetTester tester, Finder target) async {
  await tester.scrollUntilVisible(
    target,
    200,
    scrollable: find.byType(Scrollable).first,
  );
  await tester.pump();
}

Future<void> _openFromList(WidgetTester tester, String label) async {
  await _scrollTo(tester, find.text(label));
  await tester.tap(find.text(label));
  await settle(tester);
}

Future<void> _back(WidgetTester tester) async {
  // tester.pageBack() looks for the English tooltip "Back"; the app is Korean.
  await tester.tap(find.byType(BackButton).last);
  await settle(tester);
}

void _expectNoLayoutError(WidgetTester tester, String where) {
  final error = tester.takeException();
  expect(error, isNull, reason: where);
}

void main() {
  const sizes = <Size>[Size(320, 568), Size(360, 640), Size(412, 892)];
  const scales = <double>[1.0, 2.0];

  for (final size in sizes) {
    for (final scale in scales) {
      testWidgets(
        'every screen fits at ${size.width.toInt()}x${size.height.toInt()}, text x$scale',
        (tester) async {
          tester.platformDispatcher.textScaleFactorTestValue = scale;
          addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

          final fake = FakeSettingsGateway();
          await pumpApp(
            tester,
            const UnavailableVpnGateway(),
            settingsGateway: fake,
            size: size,
          );
          _expectNoLayoutError(tester, 'home');

          await openSettings(tester);
          _expectNoLayoutError(tester, 'settings');

          for (final label in const [
            'DNS 서버 선택',
            '앱별 설정',
            '차단 목록·응답 방식',
            '네트워크 로그',
            '연결 통계·서버 상태',
            '앱 정보',
            '개인정보 처리방침',
          ]) {
            await _openFromList(tester, label);
            _expectNoLayoutError(tester, label);
            await _back(tester);
          }

          // Per-app screen with a list showing.
          await _openFromList(tester, '앱별 설정');
          await _openFromList(tester, '선택한 앱만 보호');
          _expectNoLayoutError(tester, 'apps list');
          await _back(tester);

          // Block list screen: the import dialog and the domain editor.
          await _openFromList(tester, '차단 목록·응답 방식');
          await _scrollTo(tester, find.byTooltip('가져오기').first);
          await tester.tap(find.byTooltip('가져오기').first);
          await settle(tester);
          _expectNoLayoutError(tester, 'import dialog');
          await tapText(tester, '취소');
          await _openFromList(tester, '직접 차단할 도메인');
          _expectNoLayoutError(tester, 'domain editor');
          await _back(tester);
          await _back(tester);
        },
      );
    }
  }

  testWidgets('the last row is not hidden under the navigation bar',
      (tester) async {
    const bar = 48.0;
    tester.view.devicePixelRatio = 1.0;
    tester.view.padding = const FakeViewPadding(bottom: bar);
    tester.view.viewPadding = const FakeViewPadding(bottom: bar);
    addTearDown(tester.view.resetPadding);
    addTearDown(tester.view.resetViewPadding);
    addTearDown(tester.view.resetDevicePixelRatio);

    await pumpApp(
      tester,
      const UnavailableVpnGateway(),
      settingsGateway: FakeSettingsGateway(),
      size: const Size(412, 892),
    );
    await openSettings(tester);

    final last = find.text('개인정보 처리방침');
    await _scrollTo(tester, last);
    // Scroll to the very end.
    await tester.drag(find.byType(Scrollable).first, const Offset(0, -2000));
    await tester.pump();

    final bottom = tester.getBottomLeft(last).dy;
    expect(bottom, lessThanOrEqualTo(892 - bar));
  });
}
