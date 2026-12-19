import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:crocodile_https/features/settings/inspection_screen.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';
import 'support/pump_app.dart';

const Size _tall = Size(412, 1800);

Map<String, Object?> _entry(int id, String path, {int status = 200}) => {
      'id': id,
      'atMillis': DateTime(2026, 12, 18, 22, 7).millisecondsSinceEpoch,
      'host': 'example.com',
      'method': 'GET',
      'path': path,
      'status': status,
      'reason': 'OK',
      'requestHeaders': [
        ['Host', 'example.com'],
        ['Cookie', '(숨김)'],
      ],
      'responseHeaders': [
        ['Content-Type', 'text/plain'],
      ],
      'requestBody': null,
      'responseBody': 'hello body',
      'requestBytes': 0,
      'responseBytes': 10,
      'completed': true,
      'note': null,
    };

Future<FakeSettingsGateway> _open(
  WidgetTester tester, {
  FakeSettingsGateway? fake,
}) async {
  final gateway = fake ?? FakeSettingsGateway();
  await pumpApp(
    tester,
    const UnavailableVpnGateway(),
    settingsGateway: gateway,
    size: _tall,
  );
  await openSettings(tester);
  await tester.tap(find.widgetWithText(ListTile, 'HTTPS 검사 (베타)'));
  await settle(tester);
  return gateway;
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pump();
  await tester.tap(finder);
  await settle(tester);
}

SwitchListTile _switch(WidgetTester tester) => tester.widget<SwitchListTile>(
      find.widgetWithText(SwitchListTile, 'HTTPS 검사 (베타)'),
    );

void main() {
  group('HTTPS inspection screen', () {
    testWidgets('says it is a beta, states the limits, and is off by default',
        (tester) async {
      await _open(tester);

      expect(find.text('HTTPS 검사 (베타)'), findsWidgets);
      expect(find.textContaining('베타 기능입니다'), findsOneWidget);
      expect(find.text(InspectionScreen.limits), findsOneWidget);
      expect(find.text('아직 만들지 않았습니다.'), findsOneWidget);
      expect(_switch(tester).value, isFalse);
    });

    testWidgets('the switch stays off until a certificate exists', (tester) async {
      await _open(tester);
      expect(_switch(tester).onChanged, isNull);
      expect(find.text('먼저 인증서를 만들어 설치해 주세요.'), findsOneWidget);
    });

    testWidgets('making the certificate asks the engine and shows the next step',
        (tester) async {
      final fake = await _open(tester);

      await _tap(tester, find.text('인증서 만들기'));

      expect(fake.createCaCalls, 1);
      expect(find.text('만들어졌지만 아직 설치되지 않았습니다 (2027-12-18 00:00까지)'),
          findsOneWidget);
      expect(find.textContaining('AB:CD:EF:01'), findsOneWidget);
      expect(_switch(tester).onChanged, isNotNull);
    });

    testWidgets('saving and the install screen go to the engine', (tester) async {
      final fake = FakeSettingsGateway()..caExists = true;
      await _open(tester, fake: fake);

      await _tap(tester, find.text('파일로 저장'));
      expect(fake.exportCaCalls, 1);
      expect(find.textContaining('인증서를 저장했습니다'), findsOneWidget);

      await _tap(tester, find.text('설치 화면 열기'));
      expect(fake.openCertificateSettingsCalls, 1);
    });

    testWidgets('turning it on needs a yes to the consent text', (tester) async {
      final fake = FakeSettingsGateway()
        ..caExists = true
        ..caInstalled = true;
      await _open(tester, fake: fake);

      await tester.tap(find.widgetWithText(SwitchListTile, 'HTTPS 검사 (베타)'));
      await settle(tester);
      expect(find.text(InspectionScreen.consentTitle), findsOneWidget);
      expect(find.textContaining('선택하지 않은 앱은 검사하지 않습니다'), findsOneWidget);

      await tapText(tester, '취소');
      expect(fake.saved, isEmpty);
      expect(_switch(tester).value, isFalse);

      await tester.tap(find.widgetWithText(SwitchListTile, 'HTTPS 검사 (베타)'));
      await settle(tester);
      await tapText(tester, '동의하고 켜기');
      expect(fake.saved, [
        {'httpsInspection': true},
      ]);
      expect(_switch(tester).value, isTrue);
    });

    testWidgets('turning it off needs no question', (tester) async {
      final fake = FakeSettingsGateway(
        bundle: sampleBundleMap(httpsInspection: true),
      )
        ..caExists = true
        ..caInstalled = true;
      await _open(tester, fake: fake);

      await tester.tap(find.widgetWithText(SwitchListTile, 'HTTPS 검사 (베타)'));
      await settle(tester);

      expect(find.text(InspectionScreen.consentTitle), findsNothing);
      expect(fake.saved, [
        {'httpsInspection': false},
      ]);
    });

    testWidgets('a missing prerequisite is explained and blocks the switch',
        (tester) async {
      final fake = FakeSettingsGateway(
        bundle: sampleBundleMap(
          inspectionProblem: "먼저 '접속 우회'를 켜 주세요. (검사는 우회 중계 위에서만 동작합니다)",
        ),
      )
        ..caExists = true
        ..caInstalled = true;
      await _open(tester, fake: fake);

      expect(find.textContaining("먼저 '접속 우회'를 켜 주세요"), findsWidgets);
      expect(_switch(tester).onChanged, isNull);
    });

    testWidgets('when it is on but not ready, the reason is shown', (tester) async {
      final fake = FakeSettingsGateway(
        bundle: sampleBundleMap(httpsInspection: true),
      )
        ..caExists = true
        ..inspectionStateWire = 'notReady'
        ..inspectionReason = '검사용 인증서가 설치되지 않았습니다. 설치한 뒤 다시 연결해 주세요.';
      await _open(tester, fake: fake);

      expect(find.text('검사용 인증서가 설치되지 않았습니다. 설치한 뒤 다시 연결해 주세요.'),
          findsOneWidget);
    });

    testWidgets('deleting the certificate asks first', (tester) async {
      final fake = FakeSettingsGateway()..caExists = true;
      await _open(tester, fake: fake);

      await _tap(tester, find.text('삭제'));
      expect(find.text('인증서를 삭제할까요?'), findsOneWidget);
      await tapText(tester, '취소');
      expect(fake.deleteCaCalls, 0);

      await _tap(tester, find.text('삭제'));
      await _tap(
        tester,
        find.descendant(of: find.byType(AlertDialog), matching: find.text('삭제')),
      );
      expect(fake.deleteCaCalls, 1);
      expect(find.text('아직 만들지 않았습니다.'), findsOneWidget);
    });
  });

  group('captured requests', () {
    Future<FakeSettingsGateway> openList(WidgetTester tester) async {
      final fake = FakeSettingsGateway()
        ..caExists = true
        ..caInstalled = true
        ..inspectionStateWire = 'active'
        ..captured = [_entry(2, '/b'), _entry(1, '/a', status: 404)]
        ..skippedSites = [
          {'host': 'pinned.example.org', 'reason': 'appRejected', 'count': 3},
        ];
      await _open(tester, fake: fake);
      await _tap(tester, find.textContaining('읽은 요청 보기'));
      return fake;
    }

    testWidgets('lists what was read and the sites that could not be', (tester) async {
      await openList(tester);

      expect(find.text('GET example.com/b'), findsOneWidget);
      expect(find.text('GET example.com/a'), findsOneWidget);
      expect(find.text('404'), findsOneWidget);
      expect(find.text('pinned.example.org'), findsOneWidget);
      expect(find.textContaining('이 기기의 인증서를 믿지 않아'), findsOneWidget);
    });

    testWidgets('a row opens its headers and body preview', (tester) async {
      await openList(tester);

      await tapText(tester, 'GET example.com/b');

      expect(find.text('요청 헤더'), findsOneWidget);
      expect(find.text('응답 본문 (10 B)'), findsOneWidget);
      final shown = tester.widgetList<SelectableText>(find.byType(SelectableText));
      expect(shown.any((w) => w.data == 'hello body'), isTrue);
      // The engine already hid the secret; the screen shows exactly that.
      expect(
        shown.any((w) => w.textSpan?.toPlainText().contains('(숨김)') ?? false),
        isTrue,
      );
    });

    testWidgets('clearing asks first and then empties the list', (tester) async {
      final fake = await openList(tester);

      await tester.tap(find.byTooltip('모두 지우기'));
      await settle(tester);
      expect(find.text('읽은 내용을 지울까요?'), findsOneWidget);
      await tapText(tester, '취소');
      expect(fake.clearInspectionCalls, 0);

      await tester.tap(find.byTooltip('모두 지우기'));
      await settle(tester);
      await tapText(tester, '지우기');
      expect(fake.clearInspectionCalls, 1);
      expect(find.text('GET example.com/b'), findsNothing);
    });
  });
}
