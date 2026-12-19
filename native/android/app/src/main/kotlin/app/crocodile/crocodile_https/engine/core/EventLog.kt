package app.crocodile.crocodile_https.engine.core

import java.io.File
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

enum class LogLevel(val code: Char, val label: String) {
    INFO('I', "정보"),
    WARN('W', "경고"),
    ERROR('E', "오류");

    companion object {
        fun ofCode(c: Char): LogLevel? = values().firstOrNull { it.code == c }
    }
}

data class LogEntry(val atMillis: Long, val level: LogLevel, val category: String, val message: String)

/**
 * A small local log of connection events that the user can read, export and delete.
 *
 * Privacy by construction: callers only pass messages the engine wrote itself (state changes, error reasons,
 * counters). Names of visited sites and addresses of other servers are never passed in, and exception objects are
 * not accepted at all because JDK messages can contain host names. Nothing is recorded while [enabled] is false,
 * the file lives in the app's private storage, and it is bounded: when it grows past [maxBytes] the previous half
 * is replaced, so at most about twice that size exists.
 */
class EventLogStore(
    private val file: File,
    private val maxBytes: Long = 256 * 1024,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    @Volatile var enabled: Boolean = false

    private val older = File(file.parentFile, file.name + ".1")
    private val lock = Any()

    fun record(level: LogLevel, category: String, message: String) {
        if (!enabled) return
        val line = "${clock()}\t${level.code}\t${clean(category, 24)}\t${clean(message, MAX_MESSAGE)}\n"
        synchronized(lock) {
            try {
                file.parentFile?.mkdirs()
                if (file.length() > maxBytes) {
                    older.delete()
                    if (!file.renameTo(older)) file.delete()
                }
                file.appendText(line, Charsets.UTF_8)
            } catch (_: IOException) {
                // Logging must never break the connection; the entry is simply lost.
            }
        }
    }

    /** The newest [limit] entries, oldest first. */
    fun read(limit: Int): List<LogEntry> {
        val lines = synchronized(lock) {
            try {
                (if (older.isFile) older.readLines(Charsets.UTF_8) else emptyList()) +
                    (if (file.isFile) file.readLines(Charsets.UTF_8) else emptyList())
            } catch (_: IOException) {
                emptyList()
            }
        }
        return lines.takeLast(limit.coerceAtLeast(0)).mapNotNull { parse(it) }
    }

    /** Plain text for saving to a file. [header] lines come first (the caller adds app and settings facts). */
    fun exportText(header: List<String>, zone: TimeZone = TimeZone.getDefault()): String {
        val format = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).apply { timeZone = zone }
        val entries = read(Int.MAX_VALUE)
        val sb = StringBuilder()
        for (h in header) sb.append(h).append('\n')
        sb.append("항목 수: ").append(entries.size).append("\n\n")
        for (e in entries) {
            sb.append(format.format(Date(e.atMillis))).append(" [").append(e.level.label).append("] ")
                .append(e.category).append(" | ").append(e.message).append('\n')
        }
        return sb.toString()
    }

    fun clear() {
        synchronized(lock) {
            file.delete()
            older.delete()
        }
    }

    fun sizeBytes(): Long = synchronized(lock) { file.length() + older.length() }

    private fun parse(line: String): LogEntry? {
        val f = line.split('\t', limit = 4)
        if (f.size != 4) return null
        val at = f[0].toLongOrNull() ?: return null
        val level = f[1].singleOrNull()?.let { LogLevel.ofCode(it) } ?: return null
        return LogEntry(at, level, f[2], f[3])
    }

    private fun clean(text: String, max: Int): String {
        val flat = text.map { if (it == '\n' || it == '\r' || it == '\t' || it.isISOControl()) ' ' else it }.joinToString("")
        return if (flat.length > max) flat.substring(0, max) else flat
    }

    private companion object {
        const val MAX_MESSAGE = 300
    }
}
