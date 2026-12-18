/// The five connection states of the app (spec section 4).
///
/// The native engine is the single source of truth. The UI only renders what
/// the engine reports and never promotes a state on its own.
enum VpnStatus {
  /// 연결 안 됨
  disconnected,

  /// 연결 준비 중 (permission / server checks)
  preparing,

  /// 연결 중 (tunnel + upstream handshake)
  connecting,

  /// 보호 활성화 - only after the engine's own verification passed
  active,

  /// 연결 오류
  error;

  String get label => switch (this) {
        VpnStatus.disconnected => '연결 안 됨',
        VpnStatus.preparing => '연결 준비 중',
        VpnStatus.connecting => '연결 중',
        VpnStatus.active => '보호 활성화',
        VpnStatus.error => '연결 오류',
      };

  bool get isTransitional =>
      this == VpnStatus.preparing || this == VpnStatus.connecting;

  bool get isActive => this == VpnStatus.active;

  /// Whether a tap on the main button tears the connection down (or cancels
  /// an attempt in progress) instead of starting a new one.
  bool get tapDisconnects => isTransitional || isActive;
}
