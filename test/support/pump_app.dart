import 'package:crocodile_https/app.dart';
import 'package:crocodile_https/core/settings/settings_gateway.dart';
import 'package:crocodile_https/core/vpn/vpn_gateway.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

/// Phone-sized surface; the default 800x600 hides layout problems.
Future<void> pumpApp(
  WidgetTester tester,
  VpnGateway gateway, {
  SettingsGateway settingsGateway = const UnavailableSettingsGateway(),
  Size size = const Size(412, 892),
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(
    CrocodileApp(gateway: gateway, settingsGateway: settingsGateway),
  );
  // Let controller.start() finish its first state pull.
  await tester.pump();
  await tester.pump();
}

/// Lets queued futures finish and route/dialog animations play out.
Future<void> settle(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
}

/// Opens the settings screen from the home screen.
Future<void> openSettings(WidgetTester tester) async {
  await tester.tap(find.byTooltip('설정'));
  await settle(tester);
}

/// Taps [label] (an exact text on screen) and waits for the result.
Future<void> tapText(WidgetTester tester, String label) async {
  await tester.tap(find.text(label));
  await settle(tester);
}
