package app.crocodile.crocodile_https.platform

import android.content.Context
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.EngineStatus
import app.crocodile.crocodile_https.engine.core.EventLogStore
import app.crocodile.crocodile_https.engine.core.LogEntry
import app.crocodile.crocodile_https.engine.core.LogLevel
import java.io.File

/**
 * The opt-in connection log (see [EventLogStore] for what it may contain). It records nothing until the user
 * switches it on in the settings, and "delete" removes the file.
 */
internal object ConnectionLog {
    @Volatile private var store: EventLogStore? = null
    private var attached = false

    private val stateListener: (EngineStatus) -> Unit = { status ->
        when (status.state) {
            EngineState.PREPARING -> record(LogLevel.INFO, "상태", "연결 준비 중")
            EngineState.CONNECTING -> record(LogLevel.INFO, "상태", "연결 중")
            EngineState.ACTIVE -> record(LogLevel.INFO, "상태", "보호 활성화" + (status.serverName?.let { " · $it" } ?: ""))
            EngineState.DISCONNECTED -> record(LogLevel.INFO, "상태", "연결 해제")
            EngineState.ERROR -> record(LogLevel.ERROR, "상태", "오류: " + (status.message ?: "알 수 없음"))
        }
    }

    /** Idempotent. Reads the saved on/off choice and starts following the connection state. */
    @Synchronized
    fun attach(context: Context) {
        if (attached) return
        val s = EventLogStore(File(context.applicationContext.filesDir, "logs/events.log"))
        s.enabled = try {
            SettingsStore(context).load().connectionLogEnabled
        } catch (_: RuntimeException) {
            false
        }
        store = s
        ProtectionHub.machine.addListener(stateListener)
        attached = true
    }

    fun setEnabled(enabled: Boolean) {
        val s = store ?: return
        if (s.enabled == enabled) return
        s.enabled = enabled
        if (enabled) s.record(LogLevel.INFO, "로그", "기록을 켰습니다")
    }

    fun record(level: LogLevel, category: String, message: String) {
        store?.record(level, category, message)
    }

    fun isEnabled(): Boolean = store?.enabled ?: false

    fun entries(limit: Int): List<LogEntry> = store?.read(limit) ?: emptyList()

    fun exportText(header: List<String>): String = store?.exportText(header) ?: header.joinToString("\n") + "\n항목 수: 0\n"

    fun clear() {
        store?.clear()
    }

    fun sizeBytes(): Long = store?.sizeBytes() ?: 0L
}
