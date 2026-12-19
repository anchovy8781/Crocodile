package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsFormatException
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.upstream.DatagramProvider
import app.crocodile.crocodile_https.engine.upstream.EncryptedDnsTransport
import app.crocodile.crocodile_https.engine.upstream.TlsConnector
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import java.io.IOException

/** Result of one explicit, user-triggered measurement of a server. */
data class BenchmarkResult(
    val server: UpstreamServer,
    /** First exchange on a fresh connection (TCP + TLS + query), or null if it failed. */
    val coldMs: Long?,
    /** Median of the follow-up exchanges on the kept-alive connection, or null if none succeeded. */
    val warmMs: Long?,
    val successes: Int,
    val attempts: Int,
    val failureKind: UpstreamFailure.Kind?,
) {
    val failureRate: Double get() = if (attempts == 0) 0.0 else (attempts - successes).toDouble() / attempts
}

/**
 * Measures real latency and failure rate against one server using its own connection pool, so earlier
 * traffic cannot make the first exchange look warm. The only name queried is the neutral probe name.
 */
class ServerBenchmark(
    private val connector: TlsConnector,
    private val datagrams: DatagramProvider? = null,
    private val rounds: Int = 4,
    private val timeoutMs: Int = 4000,
) {
    init {
        require(rounds >= 2) { "need at least a cold and a warm round" }
    }

    fun measure(server: UpstreamServer): BenchmarkResult {
        val transport = EncryptedDnsTransport(connector, datagrams)
        var cold: Long? = null
        val warm = mutableListOf<Long>()
        var ok = 0
        var kind: UpstreamFailure.Kind? = null
        try {
            for (i in 0 until rounds) {
                val raw = DnsMessages.buildQuery(DnsResolver.PROBE_NAME, DnsConst.TYPE_A)
                val q = DnsMessages.parseQuery(raw)
                val started = System.nanoTime()
                try {
                    val r = transport.exchange(server, raw, timeoutMs)
                    DnsMessages.validateResponse(q, r, q.id)
                    val ms = (System.nanoTime() - started) / 1_000_000L
                    ok++
                    if (i == 0) cold = ms else warm.add(ms)
                } catch (e: IOException) {
                    kind = UpstreamFailure.kindOf(e)
                } catch (_: DnsFormatException) {
                    kind = UpstreamFailure.Kind.PROTOCOL
                }
            }
        } finally {
            transport.close()
        }
        val median = warm.sorted().let { if (it.isEmpty()) null else it[it.size / 2] }
        return BenchmarkResult(server, cold, median, ok, rounds, if (ok == rounds) null else kind)
    }
}
