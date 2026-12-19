package app.crocodile.crocodile_https.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.settings.AutoConnectAction
import app.crocodile.crocodile_https.engine.settings.AutoConnectPolicy

/**
 * Starts the protection after a reboot or after the app was updated, if the user turned on "자동 연결".
 *
 * Android only lets an app start a VPN without a screen if the user already granted the VPN permission once.
 * When it was not granted (or was revoked) nothing is started and a notification says what to do; the app never
 * pretends to be protecting.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        try {
            ConnectionLog.attach(context)
            val settings = SettingsStore(context).load()
            val state = ProtectionHub.machine.current().state
            val running = state != EngineState.DISCONNECTED && state != EngineState.ERROR
            val permitted = VpnService.prepare(context) == null
            when (AutoConnectPolicy.decide(settings.autoConnect, running, permitted)) {
                AutoConnectAction.START -> {
                    ConnectionLog.record(LogLevel.INFO, "자동 연결", "부팅 또는 앱 업데이트 후 자동으로 연결합니다")
                    ProtectionHub.requestStart(context)
                }
                AutoConnectAction.NEED_PERMISSION -> {
                    ConnectionLog.record(LogLevel.WARN, "자동 연결", "VPN 권한이 없어 자동으로 연결하지 못했습니다")
                    Notifications.ensureChannels(context)
                    Notifications.alert(
                        context,
                        "자동 연결하려면 앱을 한 번 열어 연결하고 VPN 권한을 허용해 주세요.",
                        "자동 연결을 하지 못했습니다",
                    )
                }
                AutoConnectAction.NOTHING -> Unit
            }
        } catch (e: RuntimeException) {
            EngineLog.error("auto-connect failed", e)
            try {
                Notifications.ensureChannels(context)
                Notifications.alert(context, "백그라운드에서 보호를 시작하지 못했습니다. 앱을 열어 직접 연결해 주세요.", "자동 연결을 하지 못했습니다")
            } catch (_: RuntimeException) {
            }
        }
    }
}
