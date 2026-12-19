package app.crocodile.crocodile_https.engine.inspect

import app.crocodile.crocodile_https.engine.relay.ByteQueue
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException
import javax.net.ssl.TrustManagerFactory

/** A plain TLS endpoint written independently of [TlsInspector], to test it from both sides. */
internal class Peer(val engine: SSLEngine) {
    private var netIn = ByteBuffer.allocate(1 shl 17)
    private val appBuf = ByteBuffer.allocate(1 shl 17)
    private val netBuf = ByteBuffer.allocate(1 shl 17)
    private var toSend = ByteBuffer.allocate(1 shl 22)
    val received = ByteArrayOutputStream()
    val net = ByteArrayOutputStream()
    var failure: SSLException? = null
    var closedByPeer = false

    fun send(b: ByteArray) {
        toSend.put(b)
    }

    fun feed(b: ByteArray) {
        if (netIn.remaining() < b.size) {
            val g = ByteBuffer.allocate(netIn.capacity() * 2 + b.size)
            netIn.flip()
            g.put(netIn)
            netIn = g
        }
        netIn.put(b)
    }

    fun takeNet(): ByteArray {
        val b = net.toByteArray()
        net.reset()
        return b
    }

    /** True if anything moved. */
    fun step(): Boolean {
        var any = false
        try {
            for (i in 0 until 500) {
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var t = engine.delegatedTask
                        while (t != null) {
                            t.run()
                            t = engine.delegatedTask
                        }
                        any = true
                    }
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        wrap()
                        any = true
                    }
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        if (!unwrap()) return any
                        any = true
                    }
                    else -> {
                        var moved = false
                        if (toSend.position() > 0 && !engine.isOutboundDone) {
                            wrap()
                            moved = true
                        }
                        if (netIn.position() > 0 && !engine.isInboundDone) moved = unwrap() || moved
                        if (!moved) return any
                        any = true
                    }
                }
            }
        } catch (e: SSLException) {
            failure = e
            try {
                engine.closeOutbound()
                for (k in 0 until 4) wrap()
            } catch (_: SSLException) {
            }
            return true
        }
        return any
    }

    private fun wrap() {
        toSend.flip()
        try {
            engine.wrap(toSend, netBuf)
        } finally {
            toSend.compact()
        }
        netBuf.flip()
        val b = ByteArray(netBuf.remaining())
        netBuf.get(b)
        netBuf.clear()
        net.write(b)
    }

    private fun unwrap(): Boolean {
        if (engine.isInboundDone) return false
        netIn.flip()
        val r = try {
            engine.unwrap(netIn, appBuf)
        } finally {
            netIn.compact()
        }
        if (appBuf.position() > 0) {
            appBuf.flip()
            val b = ByteArray(appBuf.remaining())
            appBuf.get(b)
            appBuf.clear()
            received.write(b)
        }
        if (r.status == SSLEngineResult.Status.CLOSED) closedByPeer = true
        return r.status != SSLEngineResult.Status.BUFFER_UNDERFLOW && (r.bytesConsumed() > 0 || r.bytesProduced() > 0 || r.status == SSLEngineResult.Status.CLOSED)
    }

    fun close() {
        engine.closeOutbound()
    }
}

internal class RecordingTap : InspectionTap {
    val request = ByteArrayOutputStream()
    val response = ByteArrayOutputStream()
    var end: InspectionEnd? = null
    override fun onRequestBytes(data: ByteArray, off: Int, len: Int) = request.write(data, off, len)
    override fun onResponseBytes(data: ByteArray, off: Int, len: Int) = response.write(data, off, len)
    override fun onEnd(reason: InspectionEnd) {
        end = reason
    }
}

internal object TestTls {
    private fun keystore(): KeyStore {
        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(System.getProperty("crocodile.test.keystore")).use { ks.load(it, "crocodile-test".toCharArray()) }
        return ks
    }

    /** The throwaway "real" server (certificate for doh.test / localhost). */
    fun realServer(): SSLContext {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keystore(), "crocodile-test".toCharArray())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, SecureRandom())
        return ctx
    }

    /** What the inspector uses towards the real server: a trust store holding only the throwaway certificate. */
    fun trusting(vararg certs: X509Certificate): SSLContext {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        certs.forEachIndexed { i, c -> ks.setCertificateEntry("c$i", c) }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(ks)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, tmf.trustManagers, SecureRandom())
        return ctx
    }

    fun throwawayCertificate(): X509Certificate = keystore().getCertificate(keystore().aliases().nextElement()) as X509Certificate
}

/** Wires an app peer, an inspector and a real-server peer together in memory. */
internal class Rig(
    host: String = "doh.test",
    val ca: CertificateAuthority = CertificateAuthority.create(),
    appTrusts: List<X509Certificate>? = null,
    upstreamTrusts: List<X509Certificate>? = null,
    appProtocols: Array<String>? = null,
    serverProtocols: Array<String>? = null,
    certHost: String = host,
) {
    val tap = RecordingTap()
    val app: Peer
    val server: Peer
    val inspector: TlsInspector

    init {
        val appCtx = TestTls.trusting(*(appTrusts ?: listOf(ca.certificate)).toTypedArray())
        val upstream = TestTls.trusting(*(upstreamTrusts ?: listOf(TestTls.throwawayCertificate())).toTypedArray())
        app = Peer(appCtx.createSSLEngine(host, 443).apply {
            useClientMode = true
            val p = sslParameters
            p.endpointIdentificationAlgorithm = "HTTPS"
            p.serverNames = listOf(javax.net.ssl.SNIHostName(host))
            sslParameters = p
            if (appProtocols != null) enabledProtocols = appProtocols
        })
        server = Peer(TestTls.realServer().createSSLEngine().apply {
            useClientMode = false
            if (serverProtocols != null) enabledProtocols = serverProtocols
        })
        val issued = ca.issue(certHost)
        inspector = TlsInspector(host, InspectionTls.serverContext(KeyChain(issued.chain, issued.key)), upstream, tap)
    }

    /** Shuttles bytes until nothing moves any more. */
    fun run(maxRounds: Int = 4000): Int {
        val q = ByteQueue(1 shl 22)
        val tmp = ByteArray(1 shl 16)
        var idle = 0
        var rounds = 0
        while (idle < 3 && rounds++ < maxRounds) {
            var moved = false
            moved = app.step() or moved
            val a = app.takeNet()
            if (a.isNotEmpty()) {
                inspector.fromApp(a, 0, a.size)
                moved = true
            }
            // Feed the server side from the app side, but only while the inspector has room, like the relay does.
            inspector.pump()
            for (side in 0..1) {
                val before = q.size
                if (side == 0) inspector.drainToApp(q) else inspector.drainToServer(q)
                val n = q.size - before
                if (n > 0) {
                    val b = ByteArray(q.size)
                    q.peek(0, b, 0, q.size)
                    q.drop(q.size)
                    if (side == 0) app.feed(b) else server.feed(b)
                    moved = true
                }
            }
            moved = server.step() or moved
            val s = server.takeNet()
            if (s.isNotEmpty()) {
                inspector.fromServer(s, 0, s.size)
                moved = true
            }
            if (moved) idle = 0 else idle++
        }
        return rounds
    }
}
