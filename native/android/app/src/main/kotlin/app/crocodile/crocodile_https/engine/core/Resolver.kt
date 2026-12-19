package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.block.Blocker
import app.crocodile.crocodile_https.engine.block.Verdict
import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.dns.DnsCache
import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsFormatException
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.dns.DnsQuery
import app.crocodile.crocodile_https.engine.dns.DnsResponses
import app.crocodile.crocodile_https.engine.upstream.DnsTransport
import app.crocodile.crocodile_https.engine.upstream.ServerPool
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import java.io.IOException
import java.security.SecureRandom

enum class ResolutionKind { BLOCKED, FORWARDED, CACHED, FAILED, UNSUPPORTED }

class Resolution(
    val response: ByteArray,
    val kind: ResolutionKind,
    val server: UpstreamServer? = null,
    val latencyMs: Long = 0,
)

class ProbeResult(val server: UpstreamServer, val latencyMs: Long)

/**
 * Answers one parsed query: blocklist first, otherwise forward over an encrypted transport.
 *
 * If no encrypted upstream can answer, the client gets SERVFAIL. There is no plaintext fallback.
 */
class DnsResolver(
    private val pool: ServerPool,
    private val transport: DnsTransport,
    private val blocker: Blocker,
    private val stats: EngineStats,
    private val queryTimeoutMs: Int = 5000,
    private val attemptTimeoutMs: Int = 3500,
    private val random: SecureRandom = SecureRandom(),
    /** Optional answer cache. Null means every query goes upstream. */
    private val cache: DnsCache? = null,
) {
    @Volatile
    var blockMode: BlockMode = BlockMode.NULL_IP

    /** The server that answered most recently (for display only). */
    @Volatile
    var lastServer: UpstreamServer? = null
        private set

    fun resolve(q: DnsQuery): Resolution {
        stats.onQuery()
        if (q.opcode != 0) return Resolution(DnsResponses.notImplemented(q), ResolutionKind.UNSUPPORTED)

        val verdict = blocker.check(q.name)
        if (verdict == Verdict.BLOCKED_ADS || verdict == Verdict.BLOCKED_TRACKERS || verdict == Verdict.BLOCKED_USER) {
            stats.onBlocked(q.name, verdict)
            return Resolution(DnsResponses.blocked(q, blockMode), ResolutionKind.BLOCKED)
        }

        cache?.get(q)?.let { cached ->
            stats.onCacheHit()
            return Resolution(cached, ResolutionKind.CACHED)
        }

        val forwarded = forward(q, queryTimeoutMs)
        if (forwarded != null) {
            stats.onForwarded(forwarded.latencyMs)
            cache?.put(q, forwarded.response)
            return forwarded
        }
        stats.onFailed()
        return Resolution(DnsResponses.servFail(q), ResolutionKind.FAILED)
    }

    /** Forgets every cached answer (the protection stopped or the servers changed). */
    fun clearCache() {
        cache?.clear()
    }

    /** Sends a real query for a neutral public name through the normal path. Does not touch the counters. */
    @Throws(IOException::class)
    fun probe(): ProbeResult {
        val q = DnsMessages.parseQuery(DnsMessages.buildQuery(PROBE_NAME, DnsConst.TYPE_A))
        val r = forward(q, queryTimeoutMs)
            ?: throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "no encrypted upstream answered")
        if (DnsMessages.rcode(r.response) != DnsConst.RCODE_NOERROR) {
            throw UpstreamFailure(UpstreamFailure.Kind.PROTOCOL, "probe answered with an error code")
        }
        return ProbeResult(r.server!!, r.latencyMs)
    }

    private fun forward(q: DnsQuery, budgetMs: Int): Resolution? {
        val deadline = System.nanoTime() + budgetMs * 1_000_000L
        for (server in pool.candidates()) {
            val remainingMs = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
            if (remainingMs <= 0) break
            // RFC 8484 recommends ID 0 over HTTP and RFC 9250 requires it over QUIC; DoT uses a random ID.
            val upstreamId = if (server.transport == Transport.DOT) random.nextInt(0x10000) else 0
            val upstreamQuery = DnsMessages.withId(q.raw, upstreamId)
            val started = System.nanoTime()
            try {
                val response = transport.exchange(server, upstreamQuery, minOf(remainingMs, attemptTimeoutMs))
                DnsMessages.validateResponse(q, response, upstreamId)
                val ms = (System.nanoTime() - started) / 1_000_000L
                pool.recordSuccess(server, ms)
                lastServer = server
                return Resolution(DnsMessages.withId(response, q.id), ResolutionKind.FORWARDED, server, ms)
            } catch (e: IOException) {
                val kind = UpstreamFailure.kindOf(e)
                pool.recordFailure(server, kind)
                EngineLog.warn("upstream failed: server=${server.id} kind=$kind")
            } catch (e: DnsFormatException) {
                pool.recordFailure(server, UpstreamFailure.Kind.PROTOCOL)
                EngineLog.warn("upstream sent an invalid response: server=${server.id}")
            }
        }
        return null
    }

    companion object {
        /** Reserved by IANA for documentation; always resolvable and carries no user information. */
        const val PROBE_NAME = "example.com"
    }
}
