package app.crocodile.crocodile_https.platform

import android.content.Context
import app.crocodile.crocodile_https.engine.block.ListDownloader
import app.crocodile.crocodile_https.engine.block.RulesBuilder
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.settings.ListUpdatePolicy
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

/** Downloading, checking and storing a block list. Used by the "import" button and by the automatic update. */
internal object ListImport {
    class Imported(val entries: Int, val truncated: Boolean)

    /** Downloads [url] over https. Failures become short Korean messages that never contain the address. */
    @Throws(IOException::class)
    fun download(url: String): String = try {
        ListDownloader().download(url)
    } catch (e: UnknownHostException) {
        throw IOException("목록 서버의 주소를 찾을 수 없습니다.")
    } catch (e: SocketTimeoutException) {
        throw IOException("목록 서버가 응답하지 않습니다.")
    } catch (e: SSLException) {
        throw IOException("목록 서버의 보안 연결을 확인하지 못했습니다.")
    } catch (e: IOException) {
        EngineLog.warn("list download failed")
        throw IOException(koreanOr(e, "목록을 내려받지 못했습니다."))
    }

    /** Downloads, validates and stores the list, then applies it to the running protection. */
    @Throws(IOException::class)
    fun run(store: SettingsStore, kind: ListKind, url: String): Imported {
        val text = download(url)
        val (entries, truncated) = store.parseForImport(text)
        store.writeList(kind, text, entries, url.trim())
        applyLive(store)
        return Imported(entries, truncated)
    }

    fun applyLive(store: SettingsStore): Boolean {
        val session = ProtectionHub.session ?: return false
        val settings = store.load()
        val rules = RulesBuilder.build(settings, store.readList(ListKind.ADS), store.readList(ListKind.TRACKERS))
        return session.applyLive(settings, rules)
    }

    fun koreanOr(e: Throwable, fallback: String): String {
        val m = e.message
        return if (m != null && m.any { it in '가'..'힣' }) m else fallback
    }
}

/**
 * Re-downloads the imported lists about once a day while the protection is on, if the user turned that on.
 * It only ever contacts the addresses the user imported, through the same encrypted-DNS path as the import button.
 */
internal object ListAutoUpdater {
    private const val FIRST_CHECK_MS = 2 * 60_000L
    private const val CHECK_EVERY_MS = 15 * 60_000L

    private var thread: Thread? = null
    private val lastAttempt = HashMap<ListKind, Long>()

    @Synchronized
    fun start(context: Context) {
        if (thread?.isAlive == true) return
        val app = context.applicationContext
        thread = Thread({ loop(app) }, "crocodile-list-update").also {
            it.isDaemon = true
            it.start()
        }
    }

    @Synchronized
    fun stop() {
        thread?.interrupt()
        thread = null
    }

    private fun loop(context: Context) {
        try {
            Thread.sleep(FIRST_CHECK_MS)
            while (!Thread.currentThread().isInterrupted) {
                try {
                    checkOnce(context, System.currentTimeMillis())
                } catch (e: RuntimeException) {
                    EngineLog.error("list auto-update check crashed", e)
                }
                Thread.sleep(CHECK_EVERY_MS)
            }
        } catch (_: InterruptedException) {
            // the protection was switched off
        }
    }

    fun checkOnce(context: Context, now: Long) {
        val store = SettingsStore(context)
        val settings = store.load()
        val active = ProtectionHub.machine.current().state == EngineState.ACTIVE
        for (kind in ListKind.values()) {
            val info = store.listInfo(kind) ?: continue
            val url = store.listSource(kind)
            val last = synchronized(this) { lastAttempt[kind] ?: 0L }
            if (!ListUpdatePolicy.due(settings.listAutoUpdate, url != null, active, info.importedAtMillis, last, now)) continue
            synchronized(this) { lastAttempt[kind] = now }
            val label = if (kind == ListKind.ADS) "광고 목록" else "추적 목록"
            try {
                val r = ListImport.run(store, kind, url!!)
                ConnectionLog.record(LogLevel.INFO, "목록", "$label 자동 갱신: 도메인 ${r.entries}개")
            } catch (e: IOException) {
                ConnectionLog.record(LogLevel.WARN, "목록", "$label 자동 갱신 실패: " + ListImport.koreanOr(e, "내려받지 못했습니다."))
            }
        }
    }
}
