package app.crocodile.crocodile_https.engine.upstream

import java.util.concurrent.ConcurrentHashMap

/** Read-only health numbers for one server, used by the UI. Contains no query data. */
data class ServerHealthSnapshot(
    val server: UpstreamServer,
    val successes: Long,
    val failures: Long,
    /** Exponentially weighted moving average of successful exchange times, or null before the first success. */
    val averageLatencyMs: Double?,
    val consecutiveFailures: Int,
    val coolingDown: Boolean,
    val lastFailureKind: UpstreamFailure.Kind?,
) {
    /** Fraction of failed exchanges in [0, 1], or null before any exchange. */
    val failureRate: Double?
        get() = (successes + failures).takeIf { it > 0 }?.let { failures.toDouble() / it }
}

/**
 * Ordered list of candidate upstreams with failure tracking.
 *
 * The configured order is the preference order. A server that failed recently is moved behind the
 * healthy ones for an exponentially growing cool-down (2 s ... 60 s) but is never excluded: if every
 * candidate is cooling down they are all still tried, so a transient outage cannot lock the app out.
 *
 * The list only ever contains encrypted endpoints, so failover cannot downgrade to plaintext DNS.
 */
class ServerPool(
    servers: List<UpstreamServer> = emptyList(),
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private class Health {
        @Volatile var successes = 0L
        @Volatile var failures = 0L
        @Volatile var ewma: Double? = null
        @Volatile var consecutive = 0
        @Volatile var cooldownUntil = 0L
        @Volatile var lastKind: UpstreamFailure.Kind? = null
    }

    @Volatile private var servers: List<UpstreamServer> = servers.toList()
    private val health = ConcurrentHashMap<String, Health>()

    private fun healthOf(s: UpstreamServer) = health.computeIfAbsent(s.key) { Health() }

    fun update(newServers: List<UpstreamServer>) {
        servers = newServers.toList()
        val keys = newServers.map { it.key }.toSet()
        health.keys.removeAll { it !in keys }
    }

    fun configured(): List<UpstreamServer> = servers

    /** Servers in the order they should be tried now. */
    fun candidates(): List<UpstreamServer> {
        val t = now()
        val (ready, cooling) = servers.partition { healthOf(it).cooldownUntil <= t }
        return ready + cooling.sortedBy { healthOf(it).cooldownUntil }
    }

    fun recordSuccess(server: UpstreamServer, latencyMs: Long) {
        val h = healthOf(server)
        synchronized(h) {
            h.successes++
            h.consecutive = 0
            h.cooldownUntil = 0
            val prev = h.ewma
            h.ewma = if (prev == null) latencyMs.toDouble() else prev * 0.8 + latencyMs * 0.2
            decay(h)
        }
    }

    fun recordFailure(server: UpstreamServer, kind: UpstreamFailure.Kind) {
        val h = healthOf(server)
        synchronized(h) {
            h.failures++
            h.consecutive++
            h.lastKind = kind
            val backoff = minOf(60_000L, 2_000L shl minOf(h.consecutive - 1, 5))
            h.cooldownUntil = now() + backoff
            decay(h)
        }
    }

    /** Keeps counters bounded so the failure rate reflects recent behaviour. */
    private fun decay(h: Health) {
        if (h.successes + h.failures > 2000) {
            h.successes /= 2
            h.failures /= 2
        }
    }

    fun snapshot(): List<ServerHealthSnapshot> {
        val t = now()
        return servers.map {
            val h = healthOf(it)
            ServerHealthSnapshot(it, h.successes, h.failures, h.ewma, h.consecutive, h.cooldownUntil > t, h.lastKind)
        }
    }

    fun resetHealth() = health.clear()
}
