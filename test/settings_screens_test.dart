import 'package:crocodile_https/core/settings/list_presets.dart';
import 'package:crocodile_https/core/settings/settings_controller.dart';
import 'package:crocodile_https/core/settings/settings_gateway.dart';
import 'package:crocodile_https/core/settings/settings_models.dart';
import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';
import 'support/pump_app.dart';

const Size _tall = Size(412, 1600);

SwitchListTile _switch(WidgetTester tester, String title) =>
    tester.widget<SwitchListTile>(find.widgetWithText(SwitchListTile, title));

Future<FakeSettingsGateway> _openSettingsWithFake(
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
  return gateway;
}

void main() {
  group('settings list', () {
    testWidgets('without an engine it says so and disables every control',
        (tester) async {
      await pumpApp(tester, const UnavailableVpnGateway(), size: _tall);
      await openSettings(tester);

      expect(find.text(UnavailableSettingsGateway.reason), findsOneWidget);
      expect(find.text('다시 시도'), findsOneWidget);
      expect(_switch(tester, '광고 차단').onChanged, isNull);
      expect(_switch(tester, '추적 도메인 차단').onChanged, isNull);
      expect(_switch(tester, 'IPv6 누출 방지').onChanged, isNull);
      // The one feature that is not built yet is labelled, not faked.
      expect(find.text('VPN 자동 연결'), findsOneWidget);
      expect(find.text('준비 중'), findsOneWidget);
      // Information pages do not depend on the engine.
      expect(find.text('앱 정보'), findsOneWidget);
      expect(find.text('개인정보 처리방침'), findsOneWidget);
    });

    testWidgets('privacy policy page opens', (tester) async {
      await pumpApp(tester, const UnavailableVpnGateway(), size: _tall);
      await openSettings(tester);
      await tapText(tester, '개인정보 처리방침');

      expect(find.text('수집하지 않는 정보'), findsOneWidget);
      expect(find.text('최근 차단한 도메인'), findsOneWidget);
    });

    testWidgets('shows what the engine reports', (tester) async {
      final fake = await _openSettingsWithFake(tester);

      expect(fake.loadCalls, 1);
      expect(find.text('Cloudflare · DoH 우선'), findsOneWidget);
      expect(_switch(tester, '광고 차단').value, isTrue);
      expect(_switch(tester, 'IPv6 누출 방지').value, isFalse);
      expect(find.text(UnavailableSettingsGateway.reason), findsNothing);
    });

    testWidgets('a switch sends exactly that change to the engine',
        (tester) async {
      final fake = await _openSettingsWithFake(tester);

      await tester.tap(find.widgetWithText(SwitchListTile, '광고 차단'));
      await settle(tester);

      expect(fake.saved, [
        {'blockAds': false},
      ]);
      expect(_switch(tester, '광고 차단').value, isFalse);
    });

    testWidgets('a change that needs a reconnect says so until dismissed',
        (tester) async {
      final fake = FakeSettingsGateway()..restartRequired = true;
      await _openSettingsWithFake(tester, fake: fake);

      await tester.tap(find.widgetWithText(SwitchListTile, 'IPv6 누출 방지'));
      await settle(tester);

      expect(fake.saved, [
        {'blockIpv6': true},
      ]);
      expect(find.text(SettingsController.restartNotice), findsOneWidget);

      await tapText(tester, '확인');
      expect(find.text(SettingsController.restartNotice), findsNothing);
    });

    testWidgets('the connection bypass is off by default and needs a reconnect',
        (tester) async {
      final fake = FakeSettingsGateway()..restartRequired = true;
      await _openSettingsWithFake(tester, fake: fake);

      expect(_switch(tester, '접속 우회 (실험)').value, isFalse);
      expect(find.textContaining('복호화하지는 않지만'), findsOneWidget);

      await tester.tap(find.widgetWithText(SwitchListTile, '접속 우회 (실험)'));
      await settle(tester);

      expect(fake.saved, [
        {'connectionBypass': true},
      ]);
      expect(_switch(tester, '접속 우회 (실험)').value, isTrue);
      expect(find.text(SettingsController.restartNotice), findsOneWidget);
    });

    testWidgets('a rejected change shows the reason and keeps the old value',
        (tester) async {
      final fake = FakeSettingsGateway()
        ..saveError = const VpnGatewayException('설정 값이 올바르지 않습니다.');
      await _openSettingsWithFake(tester, fake: fake);

      await tester.tap(find.widgetWithText(SwitchListTile, '광고 차단'));
      await settle(tester);

      expect(find.text('설정 값이 올바르지 않습니다.'), findsOneWidget);
      expect(_switch(tester, '광고 차단').value, isTrue);
      expect(fake.saved, isEmpty);
    });
  });

  group('DNS server screen', () {
    Future<FakeSettingsGateway> openServers(
      WidgetTester tester, {
      FakeSettingsGateway? fake,
    }) async {
      final gateway = await _openSettingsWithFake(tester, fake: fake);
      await tapText(tester, 'DNS 서버 선택');
      return gateway;
    }

    testWidgets('choosing a provider clears any custom selection',
        (tester) async {
      final fake = await openServers(tester);

      expect(find.text('Cloudflare'), findsOneWidget);
      expect(find.text('Quad9'), findsOneWidget);
      expect(find.text('필터링'), findsOneWidget);

      await tapText(tester, 'Quad9');

      expect(fake.saved, [
        {'providerId': 'quad9', 'selectedCustomId': null},
      ]);
    });

    testWidgets('the protocol preference is sent as preferDot', (tester) async {
      final fake = await openServers(tester);

      await tapText(tester, 'DoT 우선');

      expect(fake.saved, [
        {'preferDot': true},
      ]);
    });

    testWidgets('adding a server forwards the form', (tester) async {
      final fake = await openServers(tester);

      await tapText(tester, '서버 추가');
      await tester.enterText(find.widgetWithText(TextField, '이름'), 'Mine');
      await tester.enterText(
        find.widgetWithText(TextField, '호스트 (예: dns.example.net)'),
        'dns.example.net',
      );
      await tester.enterText(
        find.widgetWithText(TextField, '부트스트랩 IP (쉼표로 구분)'),
        '192.0.2.53',
      );
      await tester.tap(find.widgetWithText(FilledButton, '추가'));
      await settle(tester);

      expect(fake.added, hasLength(1));
      expect(fake.added.single.toMap(), {
        'name': 'Mine',
        'protocol': 'doh',
        'host': 'dns.example.net',
        'bootstrapIps': '192.0.2.53',
      });
      expect(find.byType(AlertDialog), findsNothing);
    });

    testWidgets('a rejected server stays in the dialog with the reason',
        (tester) async {
      final fake = FakeSettingsGateway()
        ..addError = const VpnGatewayException('호스트 이름에는 부트스트랩 IP가 필요합니다.');
      await openServers(tester, fake: fake);

      await tapText(tester, '서버 추가');
      await tester.enterText(find.widgetWithText(TextField, '이름'), 'Mine');
      await tester.enterText(
        find.widgetWithText(TextField, '호스트 (예: dns.example.net)'),
        'dns.example.net',
      );
      await tester.tap(find.widgetWithText(FilledButton, '추가'));
      await settle(tester);

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('호스트 이름에는 부트스트랩 IP가 필요합니다.'), findsOneWidget);
    });

    testWidgets('a port that is not a number is caught before sending',
        (tester) async {
      final fake = await openServers(tester);

      await tapText(tester, '서버 추가');
      await tester.enterText(
        find.widgetWithText(TextField, '포트 (비우면 443)'),
        'abc',
      );
      await tester.tap(find.widgetWithText(FilledButton, '추가'));
      await settle(tester);

      expect(find.text('포트는 숫자여야 합니다.'), findsOneWidget);
      expect(fake.added, isEmpty);
    });
  });

  group('blocking screen', () {
    Future<FakeSettingsGateway> openBlocking(WidgetTester tester) async {
      final gateway = await _openSettingsWithFake(tester);
      await tapText(tester, '차단 목록·응답 방식');
      return gateway;
    }

    testWidgets('block response choice is sent by its wire name',
        (tester) async {
      final fake = await openBlocking(tester);

      await tapText(tester, 'NXDOMAIN(없는 도메인)으로 응답');

      expect(fake.saved, [
        {'blockMode': 'nxdomain'},
      ]);
    });

    testWidgets('the user block list is edited one domain per line',
        (tester) async {
      final fake = await openBlocking(tester);
      expect(find.text('1개'), findsOneWidget);

      await tapText(tester, '직접 차단할 도메인');
      expect(find.text('ads.example.com'), findsOneWidget);

      await tester.enterText(
        find.byType(TextField),
        'ads.example.com\n\n  b.example.com  \n',
      );
      await tapText(tester, '저장');

      expect(fake.saved, [
        {
          'userBlock': ['ads.example.com', 'b.example.com'],
        },
      ]);
      expect(find.text('2개'), findsOneWidget);
    });

    testWidgets('importing a list reports the result from the engine',
        (tester) async {
      final fake = await openBlocking(tester);
      expect(find.textContaining('내장 기본 목록'), findsNWidgets(2));

      await tester.tap(find.byTooltip('가져오기').first);
      await settle(tester);
      await tester.enterText(
        find.byType(TextField),
        'https://lists.example.test/ads.txt',
      );
      await tester.tap(find.widgetWithText(FilledButton, '가져오기'));
      await settle(tester);

      expect(fake.imports, hasLength(1));
      expect(fake.imports.single.url, 'https://lists.example.test/ads.txt');
      expect(find.textContaining('3개 도메인 · 2026-12-18 22:07'), findsOneWidget);
    });

    testWidgets('a failed import stays in the dialog with the reason',
        (tester) async {
      final fake = await openBlocking(tester);
      fake.importError =
          const VpnGatewayException('보호가 켜진 상태에서만 목록을 가져올 수 있습니다.');

      await tester.tap(find.byTooltip('가져오기').first);
      await settle(tester);
      await tester.enterText(find.byType(TextField), 'https://x.example.test/');
      await tester.tap(find.widgetWithText(FilledButton, '가져오기'));
      await settle(tester);

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('보호가 켜진 상태에서만 목록을 가져올 수 있습니다.'), findsOneWidget);
    });

    testWidgets(
        'the ad list dialog suggests lists; picking one only fills in the address',
        (tester) async {
      final fake = await openBlocking(tester);

      await tester.tap(find.byTooltip('가져오기').first);
      await settle(tester);
      for (final preset in adListPresets) {
        expect(find.text(preset.name), findsOneWidget);
      }

      await tester.tap(find.text(adListPresets.first.name));
      await settle(tester);

      final field = tester.widget<TextField>(find.byType(TextField));
      expect(field.controller!.text, adListPresets.first.url);
      // Nothing is downloaded by picking a suggestion.
      expect(fake.imports, isEmpty);

      await tester.tap(find.widgetWithText(FilledButton, '가져오기'));
      await settle(tester);
      expect(fake.imports.single.kind, ListKind.ads);
      expect(fake.imports.single.url, adListPresets.first.url);
    });

    testWidgets('the tracker list dialog has no suggestions', (tester) async {
      await openBlocking(tester);

      await tester.tap(find.byTooltip('가져오기').at(1));
      await settle(tester);

      expect(find.byType(AlertDialog), findsOneWidget);
      for (final preset in adListPresets) {
        expect(find.text(preset.name), findsNothing);
      }
    });

    testWidgets('a notice says the sample list blocks little until a list is imported',
        (tester) async {
      await openBlocking(tester);
      expect(find.textContaining('수십 개뿐인 샘플 목록'), findsOneWidget);

      await tester.tap(find.byTooltip('가져오기').first);
      await settle(tester);
      await tester.enterText(
        find.byType(TextField),
        'https://lists.example.test/ads.txt',
      );
      await tester.tap(find.widgetWithText(FilledButton, '가져오기'));
      await settle(tester);

      expect(find.textContaining('수십 개뿐인 샘플 목록'), findsNothing);
    });

    testWidgets('says what DNS blocking cannot do', (tester) async {
      await openBlocking(tester);
      expect(find.textContaining('유튜브 영상 광고'), findsOneWidget);
    });
  });

  group('statistics screen', () {
    Future<FakeSettingsGateway> openStats(WidgetTester tester) async {
      final gateway = await _openSettingsWithFake(tester);
      await tapText(tester, '연결 통계·서버 상태');
      return gateway;
    }

    testWidgets('shows the engine numbers and nothing else', (tester) async {
      await openStats(tester);

      expect(find.text('1,234'), findsOneWidget);
      expect(find.text('56'), findsOneWidget);
      expect(find.text('42 ms'), findsOneWidget);
      expect(find.text('Cloudflare · DoH'), findsOneWidget);
      expect(find.textContaining('성공 10'), findsOneWidget);
      // Recent-blocked list is opt-in and off in this fixture.
      expect(find.text('최근 차단한 도메인'), findsNothing);

      // Leave the screen so its refresh timer is cancelled.
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('a measurement is only run when asked and is shown as is',
        (tester) async {
      final fake = await openStats(tester);
      expect(fake.benchmarked, isEmpty);

      await tapText(tester, '측정');

      expect(fake.benchmarked, ['cloudflare-doh']);
      expect(
        find.textContaining('새 연결 80 ms · 이후 요청 20 ms · 성공 3/3'),
        findsOneWidget,
      );

      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('reset calls the engine', (tester) async {
      final fake = await openStats(tester);

      await tapText(tester, '초기화');

      expect(fake.resetCalls, 1);

      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('there is no bypass section while the relay is unused',
        (tester) async {
      await openStats(tester);

      expect(find.text('중계한 연결'), findsNothing);

      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('the bypass section shows the relay counters when it was used',
        (tester) async {
      final fake = FakeSettingsGateway()
        ..statsMapValue = sampleStatsMap(relay: true);
      await _openSettingsWithFake(tester, fake: fake);
      await tapText(tester, '연결 통계·서버 상태');

      expect(find.text('중계한 연결'), findsOneWidget);
      expect(find.text('321'), findsOneWidget);
      expect(find.text('첫 패킷을 나눠 보낸 연결'), findsOneWidget);

      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('when protection is off it says there are no request stats',
        (tester) async {
      final fake = FakeSettingsGateway()
        ..statsMapValue = sampleStatsMap(running: false);
      await _openSettingsWithFake(tester, fake: fake);
      await tapText(tester, '연결 통계·서버 상태');

      expect(find.textContaining('보호가 꺼져 있어'), findsOneWidget);
      final reset = tester.widget<TextButton>(
        find.widgetWithText(TextButton, '초기화'),
      );
      expect(reset.onPressed, isNull);

      await tester.pumpWidget(const SizedBox.shrink());
    });
  });
}
