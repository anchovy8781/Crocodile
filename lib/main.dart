import 'package:flutter/material.dart';

import 'app.dart';
import 'core/settings/method_channel_settings_gateway.dart';
import 'core/vpn/method_channel_vpn_gateway.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    CrocodileApp(
      gateway: MethodChannelVpnGateway(),
      settingsGateway: MethodChannelSettingsGateway(),
    ),
  );
}
