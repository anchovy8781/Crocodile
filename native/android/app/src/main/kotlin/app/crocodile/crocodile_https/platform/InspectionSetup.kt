package app.crocodile.crocodile_https.platform

import android.content.Context
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.inspect.InspectionConfig
import app.crocodile.crocodile_https.engine.settings.AppSettings

/**
 * Decides, when the protection starts, whether HTTPS inspection really runs. It runs only when the user switched it on,
 * the other settings allow it, and the certificate authority of this device exists, is valid and is INSTALLED by the user.
 * Otherwise nothing is inspected and the reason is kept for the screen: connections are then relayed untouched.
 */
internal object InspectionSetup {
    fun prepare(context: Context, settings: AppSettings, session: ProtectionSession): InspectionConfig? {
        session.inspectionStore.recording = false
        session.inspectionConfig = null
        if (!settings.inspectionActive) {
            session.inspectionState = "off"
            session.inspectionReason = null
            return null
        }
        val store = InspectionCaStore(context)
        val status = store.status()
        val reason = when {
            !status.exists -> "검사용 인증서가 아직 만들어지지 않았습니다."
            status.expired -> "검사용 인증서의 유효기간이 지났습니다. 새로 만들어 다시 설치해 주세요."
            !status.installed -> "검사용 인증서가 설치되지 않았습니다. 설치한 뒤 다시 연결해 주세요."
            else -> null
        }
        val authority = if (reason == null) store.load() else null
        if (reason != null || authority == null) {
            session.inspectionState = "notReady"
            session.inspectionReason = reason ?: "검사용 인증서를 열지 못했습니다. 새로 만들어 다시 설치해 주세요."
            ConnectionLog.record(LogLevel.WARN, "검사", "HTTPS 검사를 시작하지 않았습니다(인증서 준비 안 됨)")
            return null
        }
        val config = InspectionConfig(authority, InspectionConfig.platformUpstream(), session.inspectionStore)
        session.inspectionConfig = config
        session.inspectionState = "active"
        session.inspectionReason = null
        session.inspectionStore.recording = true
        ConnectionLog.record(LogLevel.INFO, "검사", "HTTPS 검사 시작(선택한 앱만, 기록은 메모리에만 보관)")
        return config
    }
}
