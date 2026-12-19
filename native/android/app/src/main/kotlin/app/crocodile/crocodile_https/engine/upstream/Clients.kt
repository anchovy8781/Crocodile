package app.crocodile.crocodile_https.engine.upstream

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.SocketException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket

/** Sends one DNS query to an encrypted upstream and returns the raw DNS response. */
interface DnsTransport : AutoCloseable {
    /**
     * [timeoutMs] is the total budget for connect + TLS + request + response.
     * Implementations throw [UpstreamFailure] (or another [IOException]) on any failure and never fall
     * back to an unencrypted channel.
     */
    @Throws(IOException::class)
    fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray

    /** Closes pooled connections. The transport stays usable afterwards (new connections are opened). */
    override fun close()
}

internal class ConnectionClosedException : IOException("connection closed by peer")

internal class PooledConn(val socket: SSLSocket) {
    val input: InputStream = BufferedInputStream(socket.getInputStream(), 8192)
    val output: OutputStream = socket.getOutputStream()
    var lastUsed: Long = 0
    var reused: Boolean = false

    fun close() {
        try { socket.close() } catch (_: IOException) {}
    }
}

internal class ConnPool(private val maxIdle: Int, private val idleMs: Long, private val now: () -> Long) {
    private val idle = ConcurrentHashMap<String, ConcurrentLinkedDeque<PooledConn>>()

    fun take(key: String): PooledConn? {
        val q = idle[key] ?: return null
        while (true) {
            val c = q.pollFirst() ?: return null
            if (!c.socket.isClosed && now() - c.lastUsed <= idleMs) {
                c.reused = true
                return c
            }
            c.close()
        }
    }

    fun give(key: String, c: PooledConn) {
        c.lastUsed = now()
        val q = idle.computeIfAbsent(key) { ConcurrentLinkedDeque() }
        if (q.size >= maxIdle) c.close() else q.addFirst(c)
    }

    fun closeAll() {
        for (q in idle.values) {
            while (true) (q.pollFirst() ?: break).close()
        }
        idle.clear()
    }
}

private fun protocolError(msg: String) = UpstreamFailure(UpstreamFailure.Kind.PROTOCOL, msg)

private fun isStale(e: IOException): Boolean =
    e is ConnectionClosedException || e is SocketException || (e is SSLException && e !is SSLHandshakeException)

private const val MAX_DNS_MESSAGE = 65535

/**
 * Shared "borrow, try, retry once if the reused connection was stale" loop.
 * [roundTrip] returns the response and whether the connection may be kept for reuse.
 */
private inline fun exchangeWithPool(
    pool: ConnPool,
    connector: TlsConnector,
    server: UpstreamServer,
    timeoutMs: Int,
    roundTrip: (PooledConn, Int) -> Pair<ByteArray, Boolean>,
): ByteArray {
    val deadline = System.nanoTime() + timeoutMs * 1_000_000L
    var attempt = 0
    while (true) {
        val remaining = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
        if (remaining <= 0) throw UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "query budget exhausted")
        val conn = pool.take(server.key) ?: PooledConn(connector.connect(server, remaining))
        val wasReused = conn.reused
        try {
            val left = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
            if (left <= 0) throw UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "query budget exhausted")
            val (response, keep) = roundTrip(conn, left)
            if (keep) pool.give(server.key, conn) else conn.close()
            return response
        } catch (e: IOException) {
            conn.close()
            if (wasReused && attempt == 0 && isStale(e)) {
                attempt++
                continue
            }
            throw e
        } catch (e: RuntimeException) {
            conn.close()
            throw e
        }
    }
}

/** RFC 8484 DNS-over-HTTPS, POST with `application/dns-message`, HTTP/1.1 with keep-alive. */
class DohClient(
    private val connector: TlsConnector,
    maxIdle: Int = 4,
    idleMs: Long = 30_000,
    now: () -> Long = { System.nanoTime() / 1_000_000 },
) : DnsTransport {
    private val pool = ConnPool(maxIdle, idleMs, now)

    override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray {
        require(server.transport == Transport.DOH) { "not a DoH server" }
        require(query.size in 12..MAX_DNS_MESSAGE) { "bad query size" }
        return exchangeWithPool(pool, connector, server, timeoutMs) { conn, left ->
            conn.socket.soTimeout = maxOf(1, left)
            conn.output.write(requestBytes(server, query))
            conn.output.flush()
            readResponse(conn.input)
        }
    }

    override fun close() = pool.closeAll()

    private fun hostHeader(server: UpstreamServer): String {
        val h = if (server.host.contains(':')) "[${server.host}]" else server.host
        return if (server.port == 443) h else "$h:${server.port}"
    }

    private fun requestBytes(server: UpstreamServer, query: ByteArray): ByteArray {
        val head = buildString {
            append("POST ").append(server.path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader(server)).append("\r\n")
            append("Accept: application/dns-message\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Content-Length: ").append(query.size).append("\r\n")
            append("User-Agent: CrocodileHTTPS\r\n")
            append("Connection: keep-alive\r\n\r\n")
        }.toByteArray(Charsets.ISO_8859_1)
        return head + query
    }

    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) {
                if (sb.isEmpty()) return null
                throw protocolError("truncated line")
            }
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
            if (sb.length > 8192) throw protocolError("line too long")
        }
    }

    private fun readFully(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(out, off, n - off)
            if (r < 0) throw protocolError("truncated body")
            off += r
        }
        return out
    }

    private fun readResponse(input: InputStream): Pair<ByteArray, Boolean> {
        val status = readLine(input) ?: throw ConnectionClosedException()
        val parts = status.split(' ', limit = 3)
        if (parts.size < 2 || !parts[0].startsWith("HTTP/1.")) throw protocolError("bad status line")
        val code = parts[1].toIntOrNull() ?: throw protocolError("bad status code")
        var close = parts[0] == "HTTP/1.0"
        var contentLength = -1L
        var chunked = false
        var contentType: String? = null
        var headerBytes = status.length
        while (true) {
            val line = readLine(input) ?: throw protocolError("truncated headers")
            if (line.isEmpty()) break
            headerBytes += line.length + 2
            if (headerBytes > 16384) throw protocolError("headers too large")
            val i = line.indexOf(':')
            if (i <= 0) throw protocolError("bad header")
            val name = line.substring(0, i).trim().lowercase(Locale.ROOT)
            val value = line.substring(i + 1).trim()
            when (name) {
                "content-length" -> {
                    if (value.isEmpty() || !value.all { it in '0'..'9' } || value.length > 9) {
                        throw protocolError("bad content-length")
                    }
                    val v = value.toLong()
                    if (contentLength >= 0 && contentLength != v) throw protocolError("conflicting content-length")
                    contentLength = v
                }
                "transfer-encoding" ->
                    if (value.lowercase(Locale.ROOT) == "chunked") chunked = true
                    else throw protocolError("unsupported transfer-encoding")
                "connection" -> if (value.lowercase(Locale.ROOT).contains("close")) close = true
                "content-type" -> contentType = value.lowercase(Locale.ROOT)
            }
        }
        if (code != 200) throw protocolError("HTTP $code")
        if (contentType == null || !contentType.startsWith("application/dns-message")) {
            throw protocolError("unexpected content type")
        }
        val body = when {
            chunked -> readChunked(input)
            contentLength >= 0 -> {
                if (contentLength == 0L || contentLength > MAX_DNS_MESSAGE) throw protocolError("bad body length")
                readFully(input, contentLength.toInt())
            }
            else -> throw protocolError("no message length")
        }
        return body to !close
    }

    private fun readChunked(input: InputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLine(input) ?: throw protocolError("truncated chunk")
            val hex = sizeLine.substringBefore(';').trim()
            if (hex.isEmpty() || hex.length > 6) throw protocolError("bad chunk size")
            val size = hex.toIntOrNull(16) ?: throw protocolError("bad chunk size")
            if (size < 0) throw protocolError("bad chunk size")
            if (size == 0) {
                while (true) {
                    val trailer = readLine(input) ?: throw protocolError("truncated trailer")
                    if (trailer.isEmpty()) break
                }
                break
            }
            if (out.size() + size > MAX_DNS_MESSAGE) throw protocolError("response too large")
            out.write(readFully(input, size))
            if (readLine(input) != "") throw protocolError("bad chunk terminator")
        }
        if (out.size() == 0) throw protocolError("empty body")
        return out.toByteArray()
    }
}

/** RFC 7858 DNS-over-TLS: 2-byte length framing over a TLS connection, one query at a time. */
class DotClient(
    private val connector: TlsConnector,
    maxIdle: Int = 4,
    idleMs: Long = 8_000,
    now: () -> Long = { System.nanoTime() / 1_000_000 },
) : DnsTransport {
    private val pool = ConnPool(maxIdle, idleMs, now)

    override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray {
        require(server.transport == Transport.DOT) { "not a DoT server" }
        require(query.size in 12..MAX_DNS_MESSAGE) { "bad query size" }
        return exchangeWithPool(pool, connector, server, timeoutMs) { conn, left ->
            conn.socket.soTimeout = maxOf(1, left)
            val framed = ByteArray(2 + query.size)
            framed[0] = (query.size shr 8).toByte()
            framed[1] = query.size.toByte()
            System.arraycopy(query, 0, framed, 2, query.size)
            conn.output.write(framed)
            conn.output.flush()

            val b0 = conn.input.read()
            if (b0 < 0) throw ConnectionClosedException()
            val b1 = conn.input.read()
            if (b1 < 0) throw protocolError("truncated length prefix")
            val len = (b0 shl 8) or b1
            if (len < 12) throw protocolError("bad response length")
            val body = ByteArray(len)
            var off = 0
            while (off < len) {
                val r = conn.input.read(body, off, len - off)
                if (r < 0) throw protocolError("truncated response")
                off += r
            }
            body to true
        }
    }

    override fun close() = pool.closeAll()
}

/** Routes each exchange to the client that matches the server's protocol. */
class EncryptedDnsTransport(connector: TlsConnector, datagrams: DatagramProvider? = null) : DnsTransport {
    private val doh = DohClient(connector)
    private val dot = DotClient(connector)
    private val doq: DnsTransport? = datagrams?.let { DoqClient(it) }

    override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray =
        when (server.transport) {
            Transport.DOH -> doh.exchange(server, query, timeoutMs)
            Transport.DOT -> dot.exchange(server, query, timeoutMs)
            Transport.DOQ -> (doq ?: throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "DoQ is not available on this transport"))
                .exchange(server, query, timeoutMs)
        }

    override fun close() {
        doh.close()
        dot.close()
        doq?.close()
    }
}
