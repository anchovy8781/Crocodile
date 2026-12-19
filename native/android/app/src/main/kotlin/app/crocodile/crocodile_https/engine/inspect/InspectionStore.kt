package app.crocodile.crocodile_https.engine.inspect

/** One request and, once it came, its answer, as the user sees it in the list. Header values of secrets are already hidden. */
data class CapturedExchange(
    val id: Long,
    val startedAtMillis: Long,
    val host: String,
    var method: String = "",
    var path: String = "",
    var requestHeaders: List<Pair<String, String>> = emptyList(),
    var requestBodyPreview: String? = null,
    var requestBytes: Long = 0,
    var status: Int? = null,
    var reason: String = "",
    var responseHeaders: List<Pair<String, String>> = emptyList(),
    var responseBodyPreview: String? = null,
    var responseBytes: Long = 0,
    var completed: Boolean = false,
    /** Something the user should know about this entry, such as a body that is not shown. */
    var note: String? = null,
) {
    fun copyOf(): CapturedExchange = copy()
}

/** A site that could not be inspected, and why. Names only, with a count; nothing from inside the connection. */
data class SkippedHost(val host: String, val reason: InspectionEnd, val count: Int)

/**
 * Where the inspection results live: in memory only, never written to a file, never sent anywhere. It holds the last
 * [capacity] exchanges and is emptied when the protection stops, when the user clears it, or when the setting is switched off.
 */
class InspectionStore(
    private val capacity: Int = 200,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val items = ArrayDeque<CapturedExchange>()
    private val skipped = LinkedHashMap<String, SkippedHost>()
    private var nextId = 1L

    /** While false nothing new is kept (an entry that is still being read goes nowhere). */
    @Volatile var recording: Boolean = true
    private var inspectedTotal = 0L

    @Synchronized
    fun begin(host: String): CapturedExchange {
        val e = CapturedExchange(nextId++, clock(), host)
        if (!recording) return e // read and forgotten
        items.addLast(e)
        while (items.size > capacity) items.removeFirst()
        return e
    }

    /** All changes to a stored entry go through here so that a reader never sees one half written. */
    @Synchronized
    fun update(e: CapturedExchange, change: (CapturedExchange) -> Unit) = change(e)

    @Synchronized
    internal fun skip(host: String, reason: InspectionEnd) {
        val old = skipped.remove(host)
        skipped[host] = SkippedHost(host, reason, (old?.count ?: 0) + 1)
        while (skipped.size > MAX_SKIPPED) skipped.remove(skipped.keys.first())
    }

    @Synchronized
    internal fun noteInspected() {
        inspectedTotal++
    }

    /** How many connections were taken in for inspection since the protection started (a count only). */
    @Synchronized
    fun inspectedConnections(): Long = inspectedTotal

    @Synchronized
    fun snapshot(): List<CapturedExchange> = items.map { it.copyOf() }

    @Synchronized
    fun skippedHosts(): List<SkippedHost> = skipped.values.toList()

    @Synchronized
    fun clear() {
        items.clear()
        skipped.clear()
        inspectedTotal = 0
    }

    @Synchronized
    fun size(): Int = items.size

    private companion object {
        const val MAX_SKIPPED = 100
    }
}
