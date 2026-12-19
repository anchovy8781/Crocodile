package app.crocodile.crocodile_https.engine.upstream

import app.crocodile.crocodile_https.engine.upstream.quic.ChainValidator
import app.crocodile.crocodile_https.engine.upstream.quic.QuicConnection
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque

/**
 * Opens UDP sockets for upstream traffic. The socket must be connected to [address]:[port] and, on
 * Android, exempted from the VPN (`protect`) *before* any packet is sent, so upstream traffic never
 * re-enters the tunnel. Implementations throw instead of returning an unprotected socket.
 */
fun interface DatagramProvider {
    @Throws(IOException::class)
    fun open(address: InetAddress, port: Int): DatagramSocket
}

private class PooledQuic(val conn: QuicConnection) {
    var lastUsed = 0L
    var reused = false
}

/**
 * RFC 9250 DNS over QUIC. One QUIC connection per in-flight query (connections are borrowed
 * exclusively and returned to a small idle pool), one bidirectional stream per query, DNS message ID 0.
 *
 * The certificate is verified against the platform trust store and the server's host name; there is
 * no fallback to an unverified or unencrypted channel.
 */
class DoqClient(
    private val datagrams: DatagramProvider,
    validator: () -> ChainValidator = { ChainValidator.platform() },
    private val maxIdle: Int = 4,
    private val idleMs: Long = 10_000,
    private val perAddressBudgetMs: Int = 3000,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) : DnsTransport {
    private val chainValidator by lazy(validator)
    private val idle = ConcurrentHashMap<String, ConcurrentLinkedDeque<PooledQuic>>()
    private val lastGood = ConcurrentHashMap<String, Int>()

    override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray {
        require(server.transport == Transport.DOQ) { "not a DoQ server" }
        require(query.size in 12..65535) { "bad query size" }
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        var attempt = 0
        while (true) {
            val remaining = remainingMs(deadline)
            val pooled = take(server.key)
            val reused = pooled != null
            val c = pooled ?: PooledQuic(connect(server, remaining))
            try {
                val left = remainingMs(deadline)
                // A reused connection may have been dropped silently by the server: give it a short
                // first try and fall back to a fresh connection with the rest of the budget.
                val budget = if (reused && attempt == 0) minOf(left, REUSED_TRY_MS) else left
                val response = c.conn.query(query, budget)
                if (c.conn.usable) give(server.key, c) else c.conn.close()
                return response
            } catch (e: IOException) {
                c.conn.close()
                if (reused && attempt == 0 && (e is ConnectionClosedException || UpstreamFailure.kindOf(e) == UpstreamFailure.Kind.TIMEOUT || UpstreamFailure.kindOf(e) == UpstreamFailure.Kind.NETWORK)) {
                    attempt++
                    continue
                }
                throw e
            } catch (e: RuntimeException) {
                c.conn.close()
                throw e
            }
        }
    }

    private fun remainingMs(deadline: Long): Int {
        val ms = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
        if (ms <= 0) throw UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "query budget exhausted")
        return ms
    }

    private fun connect(server: UpstreamServer, budgetMs: Int): QuicConnection {
        val ips = server.addresses
        if (ips.isEmpty()) throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "server has no usable address")
        val start = lastGood[server.key] ?: 0
        val deadline = System.nanoTime() + budgetMs * 1_000_000L
        var last: IOException? = null
        for (i in ips.indices) {
            val left = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
            if (left <= 0) break
            val idx = (start + i) % ips.size
            val address = IpLiteral.parse(ips[idx]) ?: continue
            var socket: DatagramSocket? = null
            try {
                socket = datagrams.open(address, server.port)
                val conn = QuicConnection(socket, server.host, chainValidator)
                try {
                    conn.connect(minOf(perAddressBudgetMs, left))
                } catch (e: Throwable) {
                    conn.close()
                    throw e
                }
                lastGood[server.key] = idx
                return conn
            } catch (e: IOException) {
                try { socket?.close() } catch (_: RuntimeException) {}
                last = e
            }
        }
        throw last ?: UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "connect budget exhausted")
    }

    private fun take(key: String): PooledQuic? {
        val q = idle[key] ?: return null
        while (true) {
            val c = q.pollFirst() ?: return null
            if (c.conn.usable && now() - c.lastUsed <= idleMs) {
                c.reused = true
                return c
            }
            c.conn.close()
        }
    }

    private fun give(key: String, c: PooledQuic) {
        c.lastUsed = now()
        val q = idle.computeIfAbsent(key) { ConcurrentLinkedDeque() }
        if (q.size >= maxIdle) c.conn.close() else q.addFirst(c)
    }

    override fun close() {
        for (q in idle.values) {
            while (true) (q.pollFirst() ?: break).conn.close()
        }
        idle.clear()
    }

    private companion object {
        const val REUSED_TRY_MS = 1500
    }
}
