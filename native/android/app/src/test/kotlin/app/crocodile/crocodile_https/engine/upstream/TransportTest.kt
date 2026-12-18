package app.crocodile.crocodile_https.engine.upstream

import app.crocodile.crocodile_https.engine.TestDns
import app.crocodile.crocodile_https.engine.TestDohServer
import app.crocodile.crocodile_https.engine.TestDotServer
import app.crocodile.crocodile_https.engine.TestTls
import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import javax.net.ssl.SSLContext

class TransportTest {
    private val closers = mutableListOf<AutoCloseable>()
    private fun <T : AutoCloseable> T.track(): T = also { closers.add(it) }

    @After
    fun cleanup() = closers.forEach { try { it.close() } catch (_: Exception) {} }

    private fun connector(ctx: SSLContext? = TestTls.trustingClientContext()) = TlsConnector(
        { ip, port, timeout -> Socket().also { it.connect(InetSocketAddress(ip, port), timeout) } },
        if (ctx != null) DefaultTlsFactory(ctx) else DefaultTlsFactory(),
        connectTimeoutMs = 2000,
    )

    private fun dohServer(port: Int, host: String = "doh.test", ips: List<String> = listOf("127.0.0.1")) =
        UpstreamServer("t-doh", "t", "Test DoH", Transport.DOH, host, port, "/dns-query", ips)

    private fun dotServer(port: Int, host: String = "doh.test", ips: List<String> = listOf("127.0.0.1")) =
        UpstreamServer("t-dot", "t", "Test DoT", Transport.DOT, host, port, "", ips)

    private fun q(name: String = "example.com") = DnsMessages.buildQuery(name, DnsConst.TYPE_A)

    private fun failureKind(block: () -> Unit): UpstreamFailure.Kind {
        try {
            block()
        } catch (e: IOException) {
            return UpstreamFailure.kindOf(e)
        }
        fail("expected a failure")
        error("unreachable")
    }

    // ---------------------------------------------------------------- DoH

    @Test
    fun dohReturnsServerAnswerAndSendsCorrectRequest() {
        var method = ""; var ctype = ""; var accept = ""; var host = ""
        val srv = TestDohServer { ex ->
            method = ex.requestMethod
            ctype = ex.requestHeaders.getFirst("Content-Type")
            accept = ex.requestHeaders.getFirst("Accept")
            host = ex.requestHeaders.getFirst("Host")
            TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex)))
        }.track()
        val client = DohClient(connector()).track()
        val query = q()
        val r = client.exchange(dohServer(srv.port), query, 3000)
        DnsMessages.validateResponse(DnsMessages.parseQuery(query), r, DnsMessages.u16(query, 0))
        assertEquals("POST", method)
        assertEquals("application/dns-message", ctype)
        assertEquals("application/dns-message", accept)
        assertEquals("doh.test:${srv.port}", host)
    }

    @Test
    fun dohReusesTheConnection() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val client = DohClient(connector()).track()
        repeat(4) { client.exchange(dohServer(srv.port), q(), 3000) }
        assertEquals(4, srv.requests.get())
        assertEquals("all requests should share one TCP connection", 1, srv.clientPorts.toSet().size)
    }

    @Test
    fun dohAcceptsChunkedResponses() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex)), chunked = true) }.track()
        val client = DohClient(connector()).track()
        val query = q()
        val r = client.exchange(dohServer(srv.port), query, 3000)
        DnsMessages.validateResponse(DnsMessages.parseQuery(query), r, DnsMessages.u16(query, 0))
    }

    @Test
    fun dohSurvivesConnectionCloseResponses() {
        val srv = TestDohServer { ex ->
            ex.responseHeaders.add("Connection", "close")
            TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex)))
        }.track()
        val client = DohClient(connector()).track()
        repeat(3) { client.exchange(dohServer(srv.port), q(), 3000) }
        assertEquals(3, srv.requests.get())
    }

    @Test
    fun dohRejectsNon200() {
        val srv = TestDohServer { ex -> ex.sendResponseHeaders(502, -1) }.track()
        val client = DohClient(connector()).track()
        assertEquals(UpstreamFailure.Kind.PROTOCOL, failureKind { client.exchange(dohServer(srv.port), q(), 3000) })
    }

    @Test
    fun dohRejectsWrongContentType() {
        val srv = TestDohServer { ex ->
            TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex)), contentType = "text/html")
        }.track()
        val client = DohClient(connector()).track()
        assertEquals(UpstreamFailure.Kind.PROTOCOL, failureKind { client.exchange(dohServer(srv.port), q(), 3000) })
    }

    @Test
    fun dohRejectsOversizedBodies() {
        val srv = TestDohServer { ex ->
            ex.responseHeaders.add("Content-Type", "application/dns-message")
            ex.sendResponseHeaders(200, 70_000)
            ex.responseBody.write(ByteArray(70_000))
        }.track()
        val client = DohClient(connector()).track()
        assertEquals(UpstreamFailure.Kind.PROTOCOL, failureKind { client.exchange(dohServer(srv.port), q(), 3000) })
    }

    @Test
    fun dohRejectsCertificateForAnotherHostname() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val client = DohClient(connector()).track()
        // The certificate is valid for doh.test / localhost / 127.0.0.1 only.
        val kind = failureKind { client.exchange(dohServer(srv.port, host = "wrong.example"), q(), 3000) }
        assertEquals(UpstreamFailure.Kind.TLS, kind)
        assertEquals("a failed handshake must not reach the request handler", 0, srv.requests.get())
    }

    @Test
    fun dohRejectsCertificatesNotInThePlatformTrustStore() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val client = DohClient(connector(ctx = null)).track() // default platform trust only
        assertEquals(UpstreamFailure.Kind.TLS, failureKind { client.exchange(dohServer(srv.port), q(), 3000) })
        assertEquals(0, srv.requests.get())
    }

    @Test
    fun dohFailsOverToTheNextBootstrapAddress() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val client = DohClient(connector()).track()
        // Nothing listens on 127.0.0.2:port, so the first address fails fast.
        val r = client.exchange(dohServer(srv.port, ips = listOf("127.0.0.2", "127.0.0.1")), q(), 3000)
        assertTrue(r.size > 12)
    }

    @Test
    fun dohWithoutAnyAddressFailsInsteadOfResolvingTheName() {
        val client = DohClient(connector()).track()
        val s = dohServer(443, host = "doh.test", ips = emptyList())
        assertTrue(s.addresses.isEmpty())
        assertEquals(UpstreamFailure.Kind.NETWORK, failureKind { client.exchange(s, q(), 1000) })
    }

    @Test
    fun dohTimesOutOnSlowServers() {
        val srv = TestDohServer { ex ->
            Thread.sleep(1500)
            TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex)))
        }.track()
        val client = DohClient(connector()).track()
        val started = System.nanoTime()
        val kind = failureKind { client.exchange(dohServer(srv.port), q(), 400) }
        val tookMs = (System.nanoTime() - started) / 1_000_000
        assertEquals(UpstreamFailure.Kind.TIMEOUT, kind)
        assertTrue("took ${tookMs}ms", tookMs < 1400)
    }

    @Test
    fun dohHandlesConcurrentQueries() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val client = DohClient(connector()).track()
        val server = dohServer(srv.port)
        val pool = Executors.newFixedThreadPool(8)
        try {
            val tasks = (0 until 40).map { i ->
                Callable {
                    val query = q("host$i.example.com")
                    val r = client.exchange(server, query, 5000)
                    DnsMessages.validateResponse(DnsMessages.parseQuery(query), r, DnsMessages.u16(query, 0))
                    true
                }
            }
            assertTrue(pool.invokeAll(tasks).all { it.get() })
        } finally {
            pool.shutdownNow()
        }
        assertEquals(40, srv.requests.get())
    }

    // ---------------------------------------------------------------- DoT

    @Test
    fun dotReturnsServerAnswerAndReusesTheConnection() {
        val srv = TestDotServer { TestDns.answerA(it) }.track()
        val client = DotClient(connector()).track()
        repeat(3) {
            val query = q()
            val r = client.exchange(dotServer(srv.port), query, 3000)
            DnsMessages.validateResponse(DnsMessages.parseQuery(query), r, DnsMessages.u16(query, 0))
        }
        assertEquals(3, srv.queries.get())
        assertEquals(1, srv.connections.get())
    }

    @Test
    fun dotRetriesOnceWhenAReusedConnectionWasClosedByTheServer() {
        val srv = TestDotServer { TestDns.answerA(it) }.track()
        val client = DotClient(connector()).track()
        val s = dotServer(srv.port)
        client.exchange(s, q(), 3000)
        srv.dropConnections()
        Thread.sleep(50)
        val r = client.exchange(s, q(), 3000)
        assertTrue(r.size > 12)
        assertEquals(2, srv.connections.get())
    }

    @Test
    fun dotRejectsCertificateForAnotherHostname() {
        val srv = TestDotServer { TestDns.answerA(it) }.track()
        val client = DotClient(connector()).track()
        assertEquals(
            UpstreamFailure.Kind.TLS,
            failureKind { client.exchange(dotServer(srv.port, host = "wrong.example"), q(), 3000) },
        )
        assertEquals(0, srv.queries.get())
    }

    @Test
    fun dotRejectsCertificatesNotInThePlatformTrustStore() {
        val srv = TestDotServer { TestDns.answerA(it) }.track()
        val client = DotClient(connector(ctx = null)).track()
        assertEquals(UpstreamFailure.Kind.TLS, failureKind { client.exchange(dotServer(srv.port), q(), 3000) })
        assertEquals(0, srv.queries.get())
    }

    @Test
    fun dotFailsWhenTheServerHangsUpWithoutAnswering() {
        val srv = TestDotServer { null }.track()
        val client = DotClient(connector()).track()
        try {
            client.exchange(dotServer(srv.port), q(), 3000)
            fail("expected failure")
        } catch (_: IOException) {
        }
    }

    @Test
    fun dotRejectsImplausiblyShortResponses() {
        val srv = TestDotServer { ByteArray(5) }.track()
        val client = DotClient(connector()).track()
        assertEquals(UpstreamFailure.Kind.PROTOCOL, failureKind { client.exchange(dotServer(srv.port), q(), 3000) })
    }

    @Test
    fun encryptedTransportRoutesByProtocol() {
        val doh = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }.track()
        val dot = TestDotServer { TestDns.answerA(it) }.track()
        val t = EncryptedDnsTransport(connector()).track()
        val query = q()
        assertTrue(t.exchange(dohServer(doh.port), query, 3000).isNotEmpty())
        assertTrue(t.exchange(dotServer(dot.port), query, 3000).isNotEmpty())
        assertEquals(1, doh.requests.get())
        assertEquals(1, dot.queries.get())
        val first = t.exchange(dohServer(doh.port), query, 3000)
        assertArrayEquals(TestDns.answerA(query), first)
    }
}
