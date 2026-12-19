import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';
import 'support/pump_app.dart';

/// Layout checks. A RenderFlex overflow is reported to the test framework as
/// an exception, so every screen below fails the test if anything on it does
/// not fit: on a small phone, with the largest text size, and with a system
/// navigation bar that covers the bottom of the window.

/// Brings [target] into view by asking its own scrollable to do it. No pointer is involved, so this cannot
/// miss because another route or a half-finished transition covers the list.
Future<void> _reveal(WidgetTester tester, Finder target) async {
  if (target.evaluate().isEmpty) {
    // Rows far down a lazily built list do not exist until they are scrolled near.
    await tester.scrollUntilVisible(
      target,
      200,
      scrollable: find
          .descendant(of: find.byType(Scaffold).last, matching: find.byType(Scrollable))
          .first,
    );
  }
  expect(target, findsWidgets, reason: 'the row is not on this screen at all');
  await tester.ensureVisible(target.first);
  await tester.pump();
}

Future<void> _open(WidgetTester tester, String label) async {
  await _reveal(tester, find.text(label));
  await tester.tap(find.text(label).first);
  await settle(tester);
}

void _expectNoLayoutError(WidgetTester tester, String where) {
  final error = tester.takeException();
  expect(error, isNull, reason: where);
}

/// Every check starts from a freshly started app and goes one way only (never back), so one screen that
/// misbehaves cannot hide or break the checks of the others.
Future<void> _start(
  WidgetTester tester,
  Size size,
  double scale, {
  FakeSettingsGateway? fake,
}) async {
  tester.platformDispatcher.textScaleFactorTestValue = scale;
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
  await pumpApp(
    tester,
    const UnavailableVpnGateway(),
    settingsGateway: fake ?? FakeSettingsGateway(),
    size: size,
  );
  _expectNoLayoutError(tester, 'home');
  await openSettings(tester);
  _expectNoLayoutError(tester, 'settings');
}

void main() {
  const sizes = <Size>[Size(320, 568), Size(360, 640), Size(412, 892)];
  const scales = <double>[1.0, 2.0];
  const screens = <String>[
    'DNS 서버 선택',
    '앱별 설정',
    '차단 목록·응답 방식',
    '네트워크 로그',
    '연결 통계·서버 상태',
    '앱 정보',
    '개인정보 처리방침',
    'HTTPS 검사 (베타)',
  ];

  for (final size in sizes) {
    for (final scale in scales) {
      final where = '${size.width.toInt()}x${size.height.toInt()}, text x$scale';

      testWidgets('home and settings fit at $where', (tester) async {
        await _start(tester, size, scale);
      });

      for (final label in screens) {
        testWidgets('"$label" fits at $where', (tester) async {
          await _start(tester, size, scale);
          await _open(tester, label);
          _expectNoLayoutError(tester, label);
        });
      }

      testWidgets('the app list fits at $where', (tester) async {
        await _start(tester, size, scale);
        await _open(tester, '앱별 설정');
        await _open(tester, '선택한 앱만 보호');
        _expectNoLayoutError(tester, 'apps list');
      });

      testWidgets('the import dialog fits at $where', (tester) async {
        await _start(tester, size, scale);
        await _open(tester, '차단 목록·응답 방식');
        await _reveal(tester, find.byTooltip('가져오기'));
        await tester.tap(find.byTooltip('가져오기').first);
        await settle(tester);
        _expectNoLayoutError(tester, 'import dialog');
      });

      FakeSettingsGateway inspectionFake() => FakeSettingsGateway()
        ..caExists = true
        ..caInstalled = true
        ..inspectionStateWire = 'active'
        ..captured = [
          {
            'id': 1,
            'atMillis': DateTime(2026, 12, 18, 22, 7).millisecondsSinceEpoch,
            'host': 'a-very-long-subdomain.example-hosting-service.com',
            'method': 'GET',
            'path': '/a/very/long/path/that/keeps/going/and/going?token=(숨김)&other=(숨김)',
            'status': 200,
            'reason': 'OK',
            'requestHeaders': [
              ['User-Agent', 'x' * 300],
            ],
            'responseHeaders': [
              ['Content-Type', 'text/plain'],
            ],
            'requestBody': null,
            'responseBody': 'hello ' * 100,
            'requestBytes': 0,
            'responseBytes': 600,
            'completed': true,
            'note': null,
          },
        ]
        ..skippedSites = [
          {'host': 'pinned.example.org', 'reason': 'appRejected', 'count': 3},
        ];

      testWidgets('the inspection list and an entry fit at $where', (tester) async {
        await _start(tester, size, scale, fake: inspectionFake());
        await _open(tester, 'HTTPS 검사 (베타)');
        _expectNoLayoutError(tester, 'inspection screen');
        await _reveal(tester, find.textContaining('읽은 요청 보기'));
        await tester.tap(find.textContaining('읽은 요청 보기').first);
        await settle(tester);
        _expectNoLayoutError(tester, 'capture list');
        await tester.tap(find.textContaining('a-very-long-subdomain').first);
        await settle(tester);
        _expectNoLayoutError(tester, 'capture detail');
      });

      testWidgets('the consent dialog fits at $where', (tester) async {
        await _start(tester, size, scale, fake: inspectionFake());
        await _open(tester, 'HTTPS 검사 (베타)');
        final tile = find.widgetWithText(SwitchListTile, 'HTTPS 검사 (베타)');
        await _reveal(tester, tile);
        await tester.tap(tile.first);
        await settle(tester);
        _expectNoLayoutError(tester, 'consent dialog');
        expect(find.text('동의하고 켜기'), findsOneWidget);
      });

      testWidgets('the domain editor fits at $where', (tester) async {
        await _start(tester, size, scale);
        await _open(tester, '차단 목록·응답 방식');
        await _open(tester, '직접 차단할 도메인');
        _expectNoLayoutError(tester, 'domain editor');
      });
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
    await _reveal(tester, last);
    // Scroll to the very end.
    await tester.drag(
      find.descendant(of: find.byType(Scaffold).last, matching: find.byType(Scrollable)).first,
      const Offset(0, -2000),
    );
    await tester.pump();

    final bottom = tester.getBottomLeft(last).dy;
    expect(bottom, lessThanOrEqualTo(892 - bar));
  });
}
