package app.crocodile.crocodile_https.platform

import android.content.Context
import android.util.Log
import app.crocodile.crocodile_https.engine.block.BlocklistParser
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.settings.SettingsCodec
import java.io.File
import java.io.IOException

/** Routes engine log lines to logcat. The engine never passes queried names, so nothing sensitive is written. */
internal object LogcatSink {
    private const val TAG = "CrocodileHTTPS"

    fun install() {
        EngineLog.sink = { isError, message, error ->
            if (isError) Log.e(TAG, message, error) else Log.w(TAG, message, error)
            // Only the message goes into the (opt-in) connection log, never the exception: its text can hold host names.
            ConnectionLog.record(if (isError) LogLevel.ERROR else LogLevel.WARN, "엔진", message)
        }
    }
}

internal enum class ListKind(val key: String) {
    ADS("ads"),
    TRACKERS("trackers");

    companion object {
        fun parse(text: String?): ListKind? = values().firstOrNull { it.key == text }
    }
}

/**
 * What is stored about an imported list. The address it was imported from is kept only so that the list can be
 * refreshed when the user turns on automatic updates; it is removed together with the list.
 */
internal data class ListInfo(val entries: Int, val importedAtMillis: Long, val hasSource: Boolean = false)

/**
 * Settings live in a private SharedPreferences file and imported block lists in the app's private files
 * directory. Nothing here contains DNS queries or any user identifier.
 */
internal class SettingsStore(context: Context) {
    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val dir = File(app.filesDir, "lists")

    fun load(): AppSettings {
        val values = HashMap<String, String?>()
        for ((key, value) in prefs.all) values[key] = value as? String
        return SettingsCodec.decode(values)
    }

    @Throws(IOException::class)
    fun save(settings: AppSettings) {
        val editor = prefs.edit()
        for ((key, value) in SettingsCodec.encode(settings)) editor.putString(key, value)
        if (!editor.commit()) throw IOException("설정을 저장하지 못했습니다.")
    }

    fun readList(kind: ListKind): String? {
        val f = file(kind)
        if (!f.isFile) return null
        return try {
            f.readText(Charsets.UTF_8)
        } catch (e: IOException) {
            Log.w(TAG, "reading imported list failed", e)
            null
        }
    }

    /** Writes through a temporary file so a crash never leaves a half-written list behind. */
    @Throws(IOException::class)
    fun writeList(kind: ListKind, text: String, entries: Int, sourceUrl: String? = null) {
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("목록 저장 폴더를 만들지 못했습니다.")
        val target = file(kind)
        val tmp = File(dir, kind.key + ".tmp")
        tmp.writeText(text, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IOException("목록을 저장하지 못했습니다.")
        }
        val editor = prefs.edit()
            .putInt(KEY_COUNT + kind.key, entries)
            .putLong(KEY_AT + kind.key, System.currentTimeMillis())
        if (sourceUrl != null) editor.putString(KEY_URL + kind.key, sourceUrl) else editor.remove(KEY_URL + kind.key)
        val ok = editor.commit()
        if (!ok) throw IOException("목록 정보를 저장하지 못했습니다.")
    }

    fun deleteList(kind: ListKind) {
        file(kind).delete()
        prefs.edit().remove(KEY_COUNT + kind.key).remove(KEY_AT + kind.key).remove(KEY_URL + kind.key).commit()
    }

    fun listInfo(kind: ListKind): ListInfo? {
        if (!file(kind).isFile) return null
        val count = prefs.getInt(KEY_COUNT + kind.key, -1)
        val at = prefs.getLong(KEY_AT + kind.key, 0L)
        return if (count < 0) null else ListInfo(count, at, hasSource = listSource(kind) != null)
    }

    fun listSource(kind: ListKind): String? = prefs.getString(KEY_URL + kind.key, null)?.takeIf { it.isNotBlank() }

    /** Validates [text] as a block list; throws a Korean message if it is unusable. */
    fun parseForImport(text: String): Pair<Int, Boolean> {
        val parsed = BlocklistParser.parse(text)
        if (parsed.accepted == 0) throw IOException("사용할 수 있는 도메인이 목록에 없습니다.")
        return Pair(parsed.accepted, parsed.truncated)
    }

    private fun file(kind: ListKind) = File(dir, kind.key + ".list")

    private companion object {
        const val PREFS = "crocodile_settings"
        const val KEY_COUNT = "list.count."
        const val KEY_AT = "list.at."
        const val KEY_URL = "list.url."
        const val TAG = "CrocodileHTTPS"
    }
}
