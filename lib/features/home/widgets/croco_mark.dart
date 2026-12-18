import 'package:flutter/material.dart';

import '../../../core/theme/app_colors.dart';

/// Crocodile HTTPS mark: a shield around a reptile eye with a slit pupil.
/// Drawn in code so the app needs no image assets.
class CrocoMark extends StatelessWidget {
  const CrocoMark({
    super.key,
    this.size = 28,
    this.color = AppColors.accent,
  });

  final double size;
  final Color color;

  @override
  Widget build(BuildContext context) {
    // Decorative: the app name is always rendered as text next to it.
    return ExcludeSemantics(
      child: CustomPaint(
        size: Size.square(size),
        painter: _CrocoMarkPainter(color),
      ),
    );
  }
}

class _CrocoMarkPainter extends CustomPainter {
  _CrocoMarkPainter(this.color);

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.width;

    final shield = Path()
      ..moveTo(0.50 * s, 0.04 * s)
      ..lineTo(0.90 * s, 0.18 * s)
      ..lineTo(0.90 * s, 0.50 * s)
      ..cubicTo(0.90 * s, 0.74 * s, 0.70 * s, 0.90 * s, 0.50 * s, 0.97 * s)
      ..cubicTo(0.30 * s, 0.90 * s, 0.10 * s, 0.74 * s, 0.10 * s, 0.50 * s)
      ..lineTo(0.10 * s, 0.18 * s)
      ..close();

    final shieldStroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.07
      ..strokeJoin = StrokeJoin.round
      ..color = color;
    canvas.drawPath(shield, shieldStroke);

    final eye = Path()
      ..moveTo(0.25 * s, 0.50 * s)
      ..quadraticBezierTo(0.50 * s, 0.27 * s, 0.75 * s, 0.50 * s)
      ..quadraticBezierTo(0.50 * s, 0.73 * s, 0.25 * s, 0.50 * s)
      ..close();

    canvas.drawPath(
      eye,
      Paint()
        ..style = PaintingStyle.fill
        ..color = color.withValues(alpha: 0.22),
    );
    canvas.drawPath(
      eye,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = s * 0.05
        ..strokeJoin = StrokeJoin.round
        ..color = color,
    );

    final pupil = RRect.fromRectAndRadius(
      Rect.fromCenter(
        center: Offset(0.50 * s, 0.50 * s),
        width: 0.075 * s,
        height: 0.22 * s,
      ),
      Radius.circular(0.04 * s),
    );
    canvas.drawRRect(pupil, Paint()..color = color);
  }

  @override
  bool shouldRepaint(_CrocoMarkPainter oldDelegate) =>
      oldDelegate.color != color;
}
