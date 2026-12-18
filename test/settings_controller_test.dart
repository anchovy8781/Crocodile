import 'dart:async';

import 'package:crocodile_https/core/settings/settings_controller.dart';
import 'package:crocodile_https/core/settings/settings_models.dart';
import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_settings_gateway.dart';

class _ExplodingGateway extends FakeSettingsGateway {
  @override
  Future<SettingsBundle> load() => Future<SettingsBundle>.error(StateError('x'));
}

void main() {
  test('load stores what the engine returned', () async {
    final controller = SettingsController(FakeSettingsGateway());
    addTearDown(controller.dispose);

    await controller.load();

    expect(controller.loadError, isNull);
    expect(controller.bundle!.settings.providerId, 'cloudflare');
    expect(controller.bundle!.providers.map((p) => p.id), ['cloudflare', 'quad9']);
    expect(controller.loading, isFalse);
  });

  test('a native failure message is shown as is', () async {
    final controller = SettingsController(
      _FailingLoad(const VpnGatewayException('네이티브 오류')),
    );
    addTearDown(controller.dispose);

    await controller.load();

    expect(controller.bundle, isNull);
    expect(controller.loadError, '네이티브 오류');
  });

  test('an unexpected failure becomes a generic message', () async {
    final controller = SettingsController(_ExplodingGateway());
    addTearDown(controller.dispose);

    await controller.load();

    expect(controller.bundle, isNull);
    expect(controller.loadError, '설정을 불러오지 못했습니다.');
  });

  test('a malformed answer is an error, not silently accepted', () async {
    final gateway = FakeSettingsGateway(bundle: {'settings': 'nope'});
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);

    await controller.load();

    expect(controller.bundle, isNull);
    expect(controller.loadError, '설정을 불러오지 못했습니다.');
  });

  test('patch adopts the settings the engine confirmed', () async {
    final gateway = FakeSettingsGateway();
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();

    final error = await controller.patch({'blockTrackers': false});

    expect(error, isNull);
    expect(controller.bundle!.settings.blockTrackers, isFalse);
    expect(controller.restartPending, isFalse);
  });

  test('a rejected patch returns the reason and keeps the old settings',
      () async {
    final gateway = FakeSettingsGateway()
      ..saveError = const VpnGatewayException('올바르지 않은 도메인입니다: x');
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();

    final error = await controller.patch({'userBlock': ['x']});

    expect(error, '올바르지 않은 도메인입니다: x');
    expect(controller.bundle!.settings.userBlock, ['ads.example.com']);
    expect(controller.busy, isFalse);
  });

  test('restartRequired is remembered until dismissed', () async {
    final gateway = FakeSettingsGateway()..restartRequired = true;
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();

    await controller.patch({'blockIpv6': true});
    expect(controller.restartPending, isTrue);

    controller.dismissRestartNotice();
    expect(controller.restartPending, isFalse);
  });

  test('a second change while one is running is refused, not queued',
      () async {
    final gate = Completer<void>();
    final gateway = FakeSettingsGateway()..saveGate = gate.future;
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();

    final first = controller.patch({'blockAds': false});
    expect(controller.busy, isTrue);
    final second = await controller.patch({'blockTrackers': false});

    expect(second, isNotNull);
    gate.complete();
    expect(await first, isNull);
    expect(gateway.saved, [
      {'blockAds': false},
    ]);
  });

  test('finishing after dispose does not notify', () async {
    final gate = Completer<void>();
    final gateway = FakeSettingsGateway()..saveGate = gate.future;
    final controller = SettingsController(gateway);
    await controller.load();

    final pending = controller.patch({'blockAds': false});
    controller.dispose();
    gate.complete();

    expect(await pending, isNull);
  });

  test('importing and clearing a list update the list info', () async {
    final gateway = FakeSettingsGateway();
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();
    expect(controller.bundle!.adsList, isNull);

    expect(await controller.importList(ListKind.ads, 'https://x.test/a'), isNull);
    expect(controller.bundle!.adsList!.entries, 3);

    expect(await controller.clearList(ListKind.ads), isNull);
    expect(controller.bundle!.adsList, isNull);
  });

  test('a failed import returns the native message', () async {
    final gateway = FakeSettingsGateway()
      ..importError = const VpnGatewayException('목록 서버가 응답하지 않습니다.');
    final controller = SettingsController(gateway);
    addTearDown(controller.dispose);
    await controller.load();

    expect(
      await controller.importList(ListKind.trackers, 'https://x.test/t'),
      '목록 서버가 응답하지 않습니다.',
    );
  });
}

class _FailingLoad extends FakeSettingsGateway {
  _FailingLoad(this.error);

  final Object error;

  @override
  Future<SettingsBundle> load() => Future<SettingsBundle>.error(error);
}
