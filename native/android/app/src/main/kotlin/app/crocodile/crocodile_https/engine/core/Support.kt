package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.block.Verdict
import java.util.ArrayDeque
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Logging hook. The Android layer routes this to logcat. Messages passed here must never contain
 * queried names, addresses of clients or response contents; callers only pass fixed text, server ids
 * and failure kinds.
 */
object EngineLog {
    @Volatile
    var sink: (isError: Boolean, message: String, error: Throwable?) -> Unit = { _, _, _ -> }

    fun warn(message: String, error: Throwable? = null) = sink(false, message, error)

    fun error(message: String, error: Throwable? = null) = sink(true, message, error)
}

data class StatsSnapshot(
    val totalQueries: Long,
    val blockedQueries: Long,
    val forwardedQueries: Long,
    val failedQueries: Long,
    val malformedPackets: Long,
    val droppedPackets: Long,
    val truncatedResponses: Long,
    val overloaded: Long,
    val averageLatencyMs: Double?,
    /** Connections opened through the connection-bypass relay (0 while the bypass is off). */
    val relayConnections: Long = 0,
    /** Relay connections that could not be opened (refused, unreachable, too many). */
    val relayFailures: Long = 0,
    /** Connections whose first TLS record was sent in several segments. */
    val relaySplits: Long = 0,
    /** Connections whose first TLS record got no answer and was sent again another way. */
    val relayFallbacks: Long = 0,
    /** Connections and UDP flows open right now. */
    val relayActive: Long = 0,
    /** Queries answered from the in-memory cache. They are not counted as forwarded and have no latency. */
    val cacheHits: Long = 0,
)

/** One entry of the optional in-memory "recently blocked" list. */
data class RecentBlock(val domain: String, val verdict: Verdict, val atMillis: Long)

/**
 * Opt-in, memory-only list of the last blocked names. It is empty and records nothing unless the user
 * switches it on, is never written to disk or logs, and is cleared when switched off or on disconnect.
 */
class RecentBlocked(private val capacity: Int = 50, private val clock: () -> Long = System::currentTimeMillis) {
    private val enabled = AtomicBoolean(false)
    private val items = ArrayDeque<RecentBlock>()

    fun setEnabled(on: Boolean) {
        enabled.set(on)
        if (!on) clear()
    }

    fun isEnabled(): Boolean = enabled.get()

    fun add(domain: String, verdict: Verdict) {
        if (!enabled.get()) return
        synchronized(items) {
            if (items.size >= capacity) items.removeFirst()
            items.addLast(RecentBlock(domain, verdict, clock()))
        }
    }

    /** Newest first. */
    fun list(): List<RecentBlock> = synchronized(items) { items.toList().asReversed() }

    fun clear() = synchronized(items) { items.clear() }
}

/** Numeric counters only. No domain, address or timestamp of any query is stored here. */
class EngineStats {
    private val total = AtomicLong()
    private val blocked = AtomicLong()
    private val forwarded = AtomicLong()
    private val failed = AtomicLong()
    private val malformed = AtomicLong()
    private val dropped = AtomicLong()
    private val truncated = AtomicLong()
    private val overloaded = AtomicLong()
    private val latencySum = AtomicLong()
    private val latencyCount = AtomicLong()
    private val relayOpened = AtomicLong()
    private val relayFailed = AtomicLong()
    private val relaySplit = AtomicLong()
    private val relayFallback = AtomicLong()
    private val relayActive = AtomicLong()
    private val cacheHit = AtomicLong()
    val recent = RecentBlocked()

    fun onQuery() = total.incrementAndGet()

    fun onBlocked(name: String, verdict: Verdict) {
        blocked.incrementAndGet()
        recent.add(name, verdict)
    }

    fun onForwarded(latencyMs: Long) {
        forwarded.incrementAndGet()
        latencySum.addAndGet(latencyMs)
        latencyCount.incrementAndGet()
    }

    fun onCacheHit() = cacheHit.incrementAndGet()
    fun onFailed() = failed.incrementAndGet()
    fun onMalformed() = malformed.incrementAndGet()
    fun onDropped() = dropped.incrementAndGet()
    fun onTruncated() = truncated.incrementAndGet()
    fun onOverloaded() = overloaded.incrementAndGet()
    fun onRelayOpened() = relayOpened.incrementAndGet()
    fun onRelayFailed() = relayFailed.incrementAndGet()
    fun onRelaySplit() = relaySplit.incrementAndGet()
    fun onRelayFallback() = relayFallback.incrementAndGet()
    fun setRelayActive(n: Int) = relayActive.set(n.toLong())

    fun snapshot(): StatsSnapshot {
        val n = latencyCount.get()
        return StatsSnapshot(
            totalQueries = total.get(),
            blockedQueries = blocked.get(),
            forwardedQueries = forwarded.get(),
            failedQueries = failed.get(),
            malformedPackets = malformed.get(),
            droppedPackets = dropped.get(),
            truncatedResponses = truncated.get(),
            overloaded = overloaded.get(),
            averageLatencyMs = if (n > 0) latencySum.get().toDouble() / n else null,
            relayConnections = relayOpened.get(),
            relayFailures = relayFailed.get(),
            relaySplits = relaySplit.get(),
            relayFallbacks = relayFallback.get(),
            relayActive = relayActive.get(),
            cacheHits = cacheHit.get(),
        )
    }

    fun reset() {
        listOf(
            total, blocked, forwarded, failed, malformed, dropped, truncated, overloaded, latencySum, latencyCount,
            relayOpened, relayFailed, relaySplit, relayFallback, cacheHit,
        )
            .forEach { it.set(0) }
        recent.clear()
    }
}

/** A fixed pool with a bounded queue; submissions beyond the queue are rejected so the caller can shed load. */
object BoundedExecutor {
    fun create(threads: Int, queue: Int, namePrefix: String): ThreadPoolExecutor {
        val counter = AtomicInteger()
        val factory = ThreadFactory { r ->
            Thread(r, "$namePrefix-${counter.incrementAndGet()}").also {
                it.isDaemon = true
                // On Android an uncaught exception in any thread kills the whole process. A worker that fails is
                // logged with its stack (never swallowed silently) and replaced by the pool; the tunnel stays up.
                it.setUncaughtExceptionHandler { _, e -> EngineLog.error("worker thread crashed", e) }
            }
        }
        return ThreadPoolExecutor(
            threads, threads, 30, TimeUnit.SECONDS, ArrayBlockingQueue(queue), factory, ThreadPoolExecutor.AbortPolicy(),
        ).also { it.allowCoreThreadTimeOut(true) }
    }
}
