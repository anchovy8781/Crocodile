import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'core/app_info.dart';
import 'core/settings/settings_controller.dart';
import 'core/settings/settings_gateway.dart';
import 'core/theme/app_colors.dart';
import 'core/theme/app_theme.dart';
import 'core/vpn/vpn_controller.dart';
import 'core/vpn/vpn_gateway.dart';
import 'features/home/home_screen.dart';

/// Root widget. Owns the [VpnController] and re-syncs it with the native
/// engine whenever the app returns to the foreground.
class CrocodileApp extends StatefulWidget {
  const CrocodileApp({
    super.key,
    required this.gateway,
    this.settingsGateway = const UnavailableSettingsGateway(),
  });

  /// The bridge to the VPN engine. Read once; swapping it at runtime is not
  /// supported.
  final VpnGateway gateway;

  /// Settings, statistics and measurements of the same engine.
  final SettingsGateway settingsGateway;

  @override
  State<CrocodileApp> createState() => _CrocodileAppState();
}

class _CrocodileAppState extends State<CrocodileApp>
    with WidgetsBindingObserver {
  late final VpnController _controller;
  late final SettingsController _settingsController;

  @override
  void initState() {
    super.initState();
    _controller = VpnController(widget.gateway);
    _settingsController = SettingsController(widget.settingsGateway);
    WidgetsBinding.instance.addObserver(this);
    unawaited(_controller.start());
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      unawaited(_controller.reconcile());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.dispose();
    _settingsController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = AppTheme.dark();

    return MaterialApp(
      title: appName,
      debugShowCheckedModeBanner: false,
      theme: theme,
      darkTheme: theme,
      themeMode: ThemeMode.dark,
      locale: const Locale('ko'),
      supportedLocales: const [Locale('ko'), Locale('en')],
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      // Android draws apps edge to edge: without this the last list rows end
      // up under the system navigation bar (and beside a camera cutout in
      // landscape). The top is left to the app bars, which handle it
      // themselves.
      builder: (context, child) => ColoredBox(
        color: AppColors.background,
        child: SafeArea(top: false, child: child ?? const SizedBox.shrink()),
      ),
      home: HomeScreen(
        controller: _controller,
        settingsController: _settingsController,
      ),
    );
  }
}
