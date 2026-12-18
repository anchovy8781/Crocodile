package app.crocodile.crocodile_https.engine.upstream

import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket

/** An upstream exchange failed. Messages never contain the queried name. */
class UpstreamFailure(val kind: Kind, message: String, cause: Throwable? = null) : IOException(message, cause) {
    enum class Kind { NETWORK, TLS, TIMEOUT, PROTOCOL }

    companion object {
        fun kindOf(t: Throwable): Kind = when {
            t is UpstreamFailure -> t.kind
            t is SocketTimeoutException -> Kind.TIMEOUT
            t is SSLException -> Kind.TLS
            else -> Kind.NETWORK
        }
    }
}

/**
 * Opens plain TCP connections. On Android the implementation must call `VpnService.protect(socket)`
 * before connecting, so upstream traffic never re-enters the tunnel.
 */
fun interface SocketProvider {
    @Throws(IOException::class)
    fun connect(address: InetAddress, port: Int, timeoutMs: Int): Socket
}

/** Wraps a connected socket in TLS and performs the handshake. */
fun interface TlsFactory {
    @Throws(IOException::class)
    fun wrap(plain: Socket, host: String, port: Int, timeoutMs: Int): SSLSocket
}

/**
 * Standard TLS with the platform trust store. Certificate chains are validated and the certificate
 * must match [host] (endpoint identification "HTTPS"). Only TLS 1.2 and 1.3 are allowed.
 *
 * A custom [SSLContext] can be supplied (tests use one that trusts only a throwaway certificate); there
 * is no code path that disables verification.
 */
class DefaultTlsFactory(private val context: SSLContext = platformContext()) : TlsFactory {
    override fun wrap(plain: Socket, host: String, port: Int, timeoutMs: Int): SSLSocket {
        val socket = context.socketFactory.createSocket(plain, host, port, true) as SSLSocket
        try {
            val params = socket.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            if (IpLiteral.parse(host) == null) params.serverNames = listOf(SNIHostName(host))
            val supported = socket.supportedProtocols.toSet()
            val protocols = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
            if (protocols.isEmpty()) throw UpstreamFailure(UpstreamFailure.Kind.TLS, "no acceptable TLS version")
            params.protocols = protocols.toTypedArray()
            socket.sslParameters = params
            socket.soTimeout = timeoutMs
            socket.startHandshake()
            val negotiated = socket.session.protocol
            if (negotiated != "TLSv1.3" && negotiated != "TLSv1.2") {
                throw UpstreamFailure(UpstreamFailure.Kind.TLS, "unexpected TLS version")
            }
            return socket
        } catch (e: Throwable) {
            try { socket.close() } catch (_: IOException) {}
            throw e
        }
    }

    companion object {
        fun platformContext(): SSLContext = SSLContext.getInstance("TLS").also { it.init(null, null, null) }
    }
}

/** Connects to an upstream server by dialling its bootstrap addresses, then TLS. */
class TlsConnector(
    private val sockets: SocketProvider,
    private val tls: TlsFactory,
    private val connectTimeoutMs: Int = 4000,
) {
    private val lastGood = ConcurrentHashMap<String, Int>()

    /**
     * Tries each address (starting with the one that worked last) until [budgetMs] is used up.
     * A certificate or hostname failure is an error for that address and is never bypassed.
     */
    @Throws(IOException::class)
    fun connect(server: UpstreamServer, budgetMs: Int): SSLSocket {
        val ips = server.addresses
        if (ips.isEmpty()) throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "server has no usable address")
        val start = lastGood[server.key] ?: 0
        val deadline = System.nanoTime() + budgetMs * 1_000_000L
        var last: IOException? = null
        for (i in ips.indices) {
            val remainingMs = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
            if (remainingMs <= 0) break
            val idx = (start + i) % ips.size
            val address = IpLiteral.parse(ips[idx]) ?: continue
            var plain: Socket? = null
            try {
                plain = sockets.connect(address, server.port, minOf(connectTimeoutMs, remainingMs))
                plain.tcpNoDelay = true
                val ssl = tls.wrap(plain, server.host, server.port, maxOf(1, minOf(connectTimeoutMs, remainingMs)))
                lastGood[server.key] = idx
                return ssl
            } catch (e: IOException) {
                try { plain?.close() } catch (_: IOException) {}
                last = e
            }
        }
        throw last ?: UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "connect budget exhausted")
    }
}
