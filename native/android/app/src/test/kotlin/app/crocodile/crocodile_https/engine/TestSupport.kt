package app.crocodile.crocodile_https.engine

import app.crocodile.crocodile_https.engine.dns.DnsMessages
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.FileInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory

/** Test-only TLS material. The keystore is generated per test run by tool/test_core.sh. */
object TestTls {
    private val path: String = System.getProperty("crocodile.test.keystore")
        ?: error("crocodile.test.keystore is not set; run tool/test_core.sh")
    private val password = (System.getProperty("crocodile.test.keystore.password") ?: error("no password")).toCharArray()

    private fun keyStore(): KeyStore = KeyStore.getInstance("PKCS12").also { ks ->
        FileInputStream(path).use { ks.load(it, password) }
    }

    fun serverContext(): SSLContext {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore(), password)
        return SSLContext.getInstance("TLS").also { it.init(kmf.keyManagers, null, null) }
    }

    /** A client context that trusts exactly the throwaway certificate (normal chain validation still runs). */
    fun trustingClientContext(): SSLContext {
        val cert = keyStore().getCertificate("doh")
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).also {
            it.load(null, null)
            it.setCertificateEntry("test", cert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(trust)
        return SSLContext.getInstance("TLS").also { it.init(null, tmf.trustManagers, null) }
    }
}

object TestDns {
    /** Builds a NOERROR answer with one A record for the (single) question in [query]. */
    fun answerA(query: ByteArray, ip: ByteArray = byteArrayOf(192.toByte(), 0, 2, 7), idOverride: Int? = null): ByteArray {
        val q = DnsMessages.parseQuery(query)
        val out = ByteArrayOutputStream()
        val id = idOverride ?: q.id
        out.write(id shr 8); out.write(id)
        out.write(0x81); out.write(0x80)
        out.write(0); out.write(1)
        out.write(0); out.write(1)
        out.write(0); out.write(0); out.write(0); out.write(0)
        out.write(query, 12, q.questionEnd - 12)
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4))
        out.write(ip)
        return out.toByteArray()
    }
}

object TestDnsLarge {
    /** Like [TestDns.answerA] plus an additional-section TXT record carrying [padding] bytes of data. */
    fun answerWithPadding(query: ByteArray, padding: Int): ByteArray {
        val base = TestDns.answerA(query)
        val txt = ByteArrayOutputStream()
        txt.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 16, 0, 1, 0, 0, 0, 30))
        val strings = ByteArrayOutputStream()
        var left = padding
        while (left > 0) {
            val n = minOf(255, left)
            strings.write(n)
            strings.write(ByteArray(n) { 'x'.code.toByte() })
            left -= n
        }
        txt.write(strings.size() shr 8); txt.write(strings.size())
        txt.write(strings.toByteArray())
        val out = base + txt.toByteArray()
        out[11] = 1 // ARCOUNT = 1
        return out
    }
}

/** DoH test server (HTTP/1.1 over TLS) on 127.0.0.1 with an ephemeral port. */
class TestDohServer(private val handler: (HttpExchange) -> Unit) : AutoCloseable {
    private val server: HttpsServer = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    val requests = AtomicInteger()
    val clientPorts = CopyOnWriteArrayList<Int>()

    init {
        server.httpsConfigurator = HttpsConfigurator(TestTls.serverContext())
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/") { ex ->
            requests.incrementAndGet()
            clientPorts.add(ex.remoteAddress.port)
            try { handler(ex) } finally { ex.close() }
        }
        server.start()
    }

    val port: Int get() = server.address.port

    override fun close() {
        server.stop(0)
        (server.executor as java.util.concurrent.ExecutorService).shutdownNow()
    }

    companion object {
        fun readBody(ex: HttpExchange): ByteArray = ex.requestBody.readBytes()

        fun respond(ex: HttpExchange, body: ByteArray, contentType: String = "application/dns-message", chunked: Boolean = false) {
            ex.responseHeaders.add("Content-Type", contentType)
            ex.sendResponseHeaders(200, if (chunked) 0 else body.size.toLong())
            ex.responseBody.write(body)
        }
    }
}

/** DoT test server: accepts TLS connections and answers framed queries via [handler] (null closes the connection). */
class TestDotServer(private val handler: (ByteArray) -> ByteArray?) : AutoCloseable {
    private val serverSocket: ServerSocket =
        (TestTls.serverContext().serverSocketFactory.createServerSocket(0, 16, InetAddress.getByName("127.0.0.1")) as SSLServerSocket)
    val connections = AtomicInteger()
    val queries = AtomicInteger()
    private val pool = Executors.newCachedThreadPool()
    private val sockets = CopyOnWriteArrayList<Socket>()

    val port: Int get() = serverSocket.localPort

    init {
        pool.execute {
            while (!serverSocket.isClosed) {
                val s = try { serverSocket.accept() } catch (_: Exception) { break }
                connections.incrementAndGet()
                sockets.add(s)
                pool.execute { serve(s) }
            }
        }
    }

    private fun serve(s: Socket) {
        try {
            val input = DataInputStream(s.getInputStream())
            val output = s.getOutputStream()
            while (true) {
                val len = try { input.readUnsignedShort() } catch (_: EOFException) { return }
                val msg = ByteArray(len)
                input.readFully(msg)
                queries.incrementAndGet()
                val response = handler(msg) ?: return
                output.write(byteArrayOf((response.size shr 8).toByte(), response.size.toByte()))
                output.write(response)
                output.flush()
            }
        } catch (_: Exception) {
            // client went away or handshake failed: expected in negative tests
        } finally {
            try { s.close() } catch (_: Exception) {}
        }
    }

    /** Closes every open client connection (simulates an idle timeout on the server side). */
    fun dropConnections() {
        sockets.forEach { try { it.close() } catch (_: Exception) {} }
        sockets.clear()
    }

    override fun close() {
        try { serverSocket.close() } catch (_: Exception) {}
        dropConnections()
        pool.shutdownNow()
    }
}
