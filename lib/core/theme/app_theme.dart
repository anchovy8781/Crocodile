import 'package:flutter/material.dart';

import 'app_colors.dart';

/// Dark theme only. Deliberately avoids component-theme classes whose type
/// changed between Flutter releases (AppBarTheme, CardTheme, DialogTheme...):
/// the base surface equals the app background so default AppBars blend in, and
/// cards are styled where they are built.
abstract final class AppTheme {
  static ThemeData dark() {
    const scheme = ColorScheme.dark(
      primary: AppColors.primary,
      onPrimary: Color(0xFF03130A),
      secondary: AppColors.accent,
      onSecondary: Color(0xFF03130A),
      surface: AppColors.background,
      onSurface: AppColors.textPrimary,
      error: AppColors.error,
      onError: Color(0xFF1A0605),
      outline: AppColors.borderStrong,
      outlineVariant: AppColors.border,
      surfaceContainerHighest: AppColors.surfaceRaised,
    );

    final base = ThemeData(colorScheme: scheme);

    return base.copyWith(
      scaffoldBackgroundColor: AppColors.background,
      textTheme: base.textTheme.apply(
        bodyColor: AppColors.textPrimary,
        displayColor: AppColors.textPrimary,
      ),
      dividerTheme: const DividerThemeData(
        color: AppColors.border,
        space: 1,
        thickness: 1,
      ),
      listTileTheme: const ListTileThemeData(
        iconColor: AppColors.textSecondary,
      ),
    );
  }
}
