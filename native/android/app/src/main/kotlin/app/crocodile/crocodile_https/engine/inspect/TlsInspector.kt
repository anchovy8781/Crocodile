package app.crocodile.crocodile_https.engine.inspect

import app.crocodile.crocodile_https.engine.relay.ByteQueue
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.net.Socket
import java.util.ArrayDeque
import javax.net.ssl.KeyManager
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException
import javax.net.ssl.X509ExtendedKeyManager

/** Sees the decrypted bytes of an inspected connection. It must never change them. */
internal interface InspectionTap {
    fun onRequestBytes(data: ByteArray, off: Int, len: Int)
    fun onResponseBytes(data: ByteArray, off: Int, len: Int)
    fun onEnd(reason: InspectionEnd)
}

enum class InspectionEnd {
    /** Both sides finished normally. */
    CLOSED,

    /** The app did not accept the certificate of this device (not installed, or the app does not trust user certificates). */
    APP_REJECTED_CERTIFICATE,

    /** The real server's certificate or host name did not verify. The app is told the connection failed. */
    SERVER_CERTIFICATE_REJECTED,

    /** Anything else: a protocol error, or a side that vanished. */
    ERROR,
}

internal class KeyChain(val chain: List<X509Certificate>, val key: PrivateKey)

/** Hands out one certificate chain, for the side that talks to the app. */
private class SingleKeyManager(private val keys: KeyChain) : X509ExtendedKeyManager() {
    private val alias = "leaf"
    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? = null
    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> = arrayOf(alias)
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String = alias
    override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String = alias
    override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
        if (alias == this.alias) keys.chain.toTypedArray() else null

    override fun getPrivateKey(alias: String?): PrivateKey? = if (alias == this.alias) keys.key else null
}

internal object InspectionTls {
    fun serverContext(keys: KeyChain): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(arrayOf<KeyManager>(SingleKeyManager(keys)), null, SecureRandom())
        return ctx
    }

    /** TLS 1.2 and 1.3 only, whichever of them the platform has. */
    fun protocols(engine: SSLEngine): Array<String> {
        val ok = engine.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }
        return ok.toTypedArray()
    }

    /** Whether [host] is covered by a dNSName of the certificate (RFC 6125: one wildcard, only as the whole left-most label). */
    fun hostMatches(host: String, cert: X509Certificate): Boolean {
        val want = host.lowercase().trimEnd('.')
        val names = try {
            cert.subjectAlternativeNames
        } catch (e: java.security.cert.CertificateParsingException) {
            null
        } ?: return false
        for (entry in names) {
            if ((entry[0] as? Int) != 2) continue
            val have = (entry[1] as? String)?.lowercase()?.trimEnd('.') ?: continue
            if (have == want) return true
            if (have.startsWith("*.") && have.indexOf('.', 2) > 0) {
                val suffix = have.substring(1) // ".example.com"
                if (want.endsWith(suffix) && want.length > suffix.length && !want.substring(0, want.length - suffix.length).contains('.')) {
                    return true
                }
            }
        }
        return false
    }
}

/**
 * Sits between the app and the real server for one connection and carries the TLS in two halves: it plays the
 * server towards the app (with a certificate made for this device, see [CertificateAuthority]) and the client
 * towards the real server. The bytes in between are plain, are shown to [tap] and are passed on unchanged.
 *
 * The real server is verified like any client would: the platform's trust store, the certificate path, the validity
 * dates and the host name, both by the TLS stack and once more here. Nothing is ever accepted "just to look". If the
 * server does not verify, the app gets a TLS alert and the connection ends.
 *
 * Only TLS 1.2/1.3 and no ALPN: nothing is offered but HTTP/1.1, so the plain bytes are something the recorder can
 * read. This class owns no sockets and no threads; [fromApp]/[fromServer] feed it, [drainToApp]/[drainToServer] empty it.
 */
internal class TlsInspector(
    val host: String,
    serverContext: SSLContext,
    clientContext: SSLContext,
    private val tap: InspectionTap,
    port: Int = 443,
) {
    private val appSide = Half(serverContext.createSSLEngine().apply {
        useClientMode = false
        needClientAuth = false
        enabledProtocols = InspectionTls.protocols(this)
    })
    private val serverSide = Half(clientContext.createSSLEngine(host, port).apply {
        useClientMode = true
        enabledProtocols = InspectionTls.protocols(this)
        val p = sslParameters
        p.endpointIdentificationAlgorithm = "HTTPS"
        p.serverNames = listOf(SNIHostName(host))
        sslParameters = p
    })

    var end: InspectionEnd? = null
        private set
    private var hostChecked = false
    private var requestStarted = false

    /** The first thing the real server sees is our hello, so the handshake towards it starts at once. */
    init {
        serverSide.engine.beginHandshake()
        pump()
    }

    val finished: Boolean get() = end != null && appSide.netOut.isEmpty() && serverSide.netOut.isEmpty()

    /** Our TLS side towards the app has said goodbye (close_notify or an alert) and nothing more will be written to it. */
    val appClosed: Boolean get() = appSide.engine.isOutboundDone

    /** Same for the side towards the real server. */
    val upstreamClosed: Boolean get() = serverSide.engine.isOutboundDone

    fun pendingToApp(): Int = appSide.netOutBytes
    fun pendingToServer(): Int = serverSide.netOutBytes

    fun fromApp(data: ByteArray, off: Int, len: Int) {
        appSide.feed(data, off, len)
    }

    fun fromServer(data: ByteArray, off: Int, len: Int) {
        serverSide.feed(data, off, len)
    }

    /** The app closed its side of the TCP connection. */
    fun appEof() {
        appSide.inboundEof()
        if (end == null && !appSide.handshakeDone()) {
            // Gone before the handshake ended without even an alert: that is how some apps refuse a certificate.
            end = InspectionEnd.APP_REJECTED_CERTIFICATE
            tap.onEnd(InspectionEnd.APP_REJECTED_CERTIFICATE)
        }
        pump() // the goodbye is passed on by pump() once everything that came before it has been delivered
    }

    /** The real server closed its side of the TCP connection. */
    fun serverEof() {
        serverSide.inboundEof()
        if (end == null && !serverSide.handshakeDone()) {
            end = InspectionEnd.ERROR
            tap.onEnd(InspectionEnd.ERROR)
        }
        pump()
    }

    /** Moves bytes through both halves until nothing more can move. */
    fun pump() {
        var rounds = 0
        while (rounds++ < 64) {
            var progress = false
            try {
                progress = appSide.step() or progress
            } catch (e: SSLException) {
                fail(appSide, e)
                return
            }
            try {
                progress = serverSide.step() or progress
            } catch (e: SSLException) {
                fail(serverSide, e)
                return
            }
            if (!hostChecked && serverSide.handshakeDone()) {
                hostChecked = true
                if (!verifyHost()) {
                    fail(serverSide, SSLException("the server certificate does not name $host"))
                    return
                }
            }
            // Plain bytes cross over. They are shown to the tap first and are never altered.
            if (appSide.plainIn.size() > 0) {
                val b = appSide.takePlain()
                tap.onRequestBytes(b, 0, b.size)
                requestStarted = true
                serverSide.plainOut(b)
                progress = true
            }
            if (serverSide.plainIn.size() > 0) {
                val b = serverSide.takePlain()
                tap.onResponseBytes(b, 0, b.size)
                appSide.plainOut(b)
                progress = true
            }
            // The end of one side is passed on to the other, but only after everything that came before it was delivered:
            // closing the outbound half of an engine drops whatever it has not wrapped yet.
            if (appSide.engine.isInboundDone && appSide.plainIn.size() == 0 && serverSide.plainOutEmpty && !serverSide.engine.isOutboundDone) {
                serverSide.engine.closeOutbound()
                progress = true
            }
            if (serverSide.engine.isInboundDone && serverSide.plainIn.size() == 0 && appSide.plainOutEmpty && !appSide.engine.isOutboundDone) {
                appSide.engine.closeOutbound()
                progress = true
            }
            if (!progress) break
        }
        if (end == null && appSide.engine.isOutboundDone && serverSide.engine.isOutboundDone) {
            end = InspectionEnd.CLOSED
            tap.onEnd(InspectionEnd.CLOSED)
        }
    }

    private fun verifyHost(): Boolean = try {
        val peer = serverSide.engine.session.peerCertificates
        (peer.firstOrNull() as? X509Certificate)?.let { InspectionTls.hostMatches(host, it) } ?: false
    } catch (e: SSLException) {
        false
    }

    /** One side broke. The side that failed decides who is told what, and the other side gets a TLS alert. */
    private fun fail(side: Half, e: SSLException) {
        val reason = when {
            side === appSide && !appSide.handshakeDone() -> InspectionEnd.APP_REJECTED_CERTIFICATE
            side === serverSide && !serverSide.handshakeDone() -> InspectionEnd.SERVER_CERTIFICATE_REJECTED
            else -> InspectionEnd.ERROR
        }
        if (end == null) {
            end = reason
            tap.onEnd(reason)
        }
        // Let both engines write their alert, if they can; the relay then closes both TCP connections.
        for (h in listOf(appSide, serverSide)) {
            try {
                h.engine.closeOutbound()
                h.flushAlert()
            } catch (_: SSLException) {
            }
        }
    }

    fun drainToApp(into: ByteQueue): Int = appSide.drain(into)
    fun drainToServer(into: ByteQueue): Int = serverSide.drain(into)

    /** One TLS engine with its buffers. */
    private class Half(val engine: SSLEngine) {
        private var netIn = ByteBuffer.allocate(engine.session.packetBufferSize * 2)
        private var plainOutBuf = ByteBuffer.allocate(engine.session.applicationBufferSize)
        private var scratchApp = ByteBuffer.allocate(engine.session.applicationBufferSize)
        private var scratchNet = ByteBuffer.allocate(engine.session.packetBufferSize)
        val plainIn = ByteArrayOutputStream()
        val netOut = ArrayDeque<ByteArray>()
        var netOutBytes = 0
            private set
        private var done = false
        private var eof = false

        fun handshakeDone() = done

        fun feed(data: ByteArray, off: Int, len: Int) {
            if (netIn.remaining() < len) {
                val grown = ByteBuffer.allocate(maxOf(netIn.capacity() * 2, netIn.position() + len))
                netIn.flip()
                grown.put(netIn)
                netIn = grown
            }
            netIn.put(data, off, len)
        }

        /** The TCP connection ended. The inbound side is closed in [step] once every byte received before it was read. */
        fun inboundEof() {
            eof = true
        }

        val plainOutEmpty: Boolean get() = plainOutBuf.position() == 0

        private fun finishEof(): Boolean {
            if (!eof || engine.isInboundDone) return false
            try {
                engine.closeInbound()
            } catch (_: SSLException) {
                // The peer closed without a close_notify. The other side hears that as an ordinary close.
            }
            return true
        }

        fun plainOut(b: ByteArray) {
            if (plainOutBuf.remaining() < b.size) {
                val grown = ByteBuffer.allocate(maxOf(plainOutBuf.capacity() * 2, plainOutBuf.position() + b.size))
                plainOutBuf.flip()
                grown.put(plainOutBuf)
                plainOutBuf = grown
            }
            plainOutBuf.put(b)
        }

        fun takePlain(): ByteArray {
            val b = plainIn.toByteArray()
            plainIn.reset()
            return b
        }

        fun flushAlert() {
            var guard = 0
            while (engine.handshakeStatus == SSLEngineResult.HandshakeStatus.NEED_WRAP && guard++ < 8) wrapOnce()
            if (engine.isOutboundDone.not()) wrapOnce()
        }

        /** Does whatever can be done now; true if anything moved. */
        fun step(): Boolean {
            var progress = false
            var guard = 0
            while (guard++ < 256) {
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var task = engine.delegatedTask
                        while (task != null) {
                            task.run()
                            task = engine.delegatedTask
                        }
                        progress = true
                    }
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        wrapOnce()
                        progress = true
                    }
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        if (!unwrapOnce()) return finishEof() || progress
                        progress = true
                    }
                    else -> {
                        var moved = false
                        if (plainOutBuf.position() > 0 && !engine.isOutboundDone) {
                            wrapOnce()
                            moved = true
                        }
                        if (netIn.position() > 0 && !engine.isInboundDone) {
                            if (unwrapOnce()) moved = true
                        }
                        if (!moved) return finishEof() || progress
                        progress = true
                    }
                }
                if (engine.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) done = true
            }
            return progress
        }

        private fun wrapOnce() {
            plainOutBuf.flip()
            val r = try {
                engine.wrap(plainOutBuf, scratchNet)
            } finally {
                plainOutBuf.compact()
            }
            when (r.status) {
                SSLEngineResult.Status.BUFFER_OVERFLOW -> scratchNet = ByteBuffer.allocate(scratchNet.capacity() * 2)
                else -> Unit
            }
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) done = true
            if (scratchNet.position() > 0) {
                scratchNet.flip()
                val out = ByteArray(scratchNet.remaining())
                scratchNet.get(out)
                scratchNet.clear()
                netOut.add(out)
                netOutBytes += out.size
            }
        }

        /** False when there is not enough input for another record. */
        private fun unwrapOnce(): Boolean {
            if (engine.isInboundDone) return false
            if (netIn.position() == 0 && !eof) return false
            netIn.flip()
            val r = try {
                engine.unwrap(netIn, scratchApp)
            } finally {
                netIn.compact()
            }
            if (r.handshakeStatus == SSLEngineResult.HandshakeStatus.FINISHED) done = true
            when (r.status) {
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                    if (netIn.position() == netIn.capacity()) {
                        val grown = ByteBuffer.allocate(netIn.capacity() * 2)
                        netIn.flip()
                        grown.put(netIn)
                        netIn = grown
                        return true
                    }
                    return false
                }
                SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                    scratchApp = ByteBuffer.allocate(scratchApp.capacity() * 2)
                    return true
                }
                SSLEngineResult.Status.CLOSED -> Unit
                else -> Unit
            }
            if (scratchApp.position() > 0) {
                scratchApp.flip()
                val b = ByteArray(scratchApp.remaining())
                scratchApp.get(b)
                scratchApp.clear()
                plainIn.write(b, 0, b.size)
            }
            return r.bytesConsumed() > 0 || r.bytesProduced() > 0 || r.status == SSLEngineResult.Status.CLOSED
        }

        /** Moves as much of the pending cipher text as fits into [into]. */
        fun drain(into: ByteQueue): Int {
            var total = 0
            while (true) {
                val first = netOut.peekFirst() ?: break
                val room = into.free
                if (room <= 0) break
                if (first.size <= room) {
                    into.put(first, 0, first.size)
                    netOut.removeFirst()
                    netOutBytes -= first.size
                    total += first.size
                } else {
                    into.put(first, 0, room)
                    val rest = first.copyOfRange(room, first.size)
                    netOut.removeFirst()
                    netOut.addFirst(rest)
                    netOutBytes -= room
                    total += room
                    break
                }
            }
            return total
        }
    }
}
