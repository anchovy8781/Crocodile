package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.inspect.CertificateAuthority
import app.crocodile.crocodile_https.engine.inspect.InspectionConfig
import app.crocodile.crocodile_https.engine.inspect.InspectionEnd
import app.crocodile.crocodile_https.engine.inspect.InspectionStore
import app.crocodile.crocodile_https.engine.inspect.TestTls
import app.crocodile.crocodile_https.engine.net.PacketSink
import java.io.File
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * HTTPS inspection through the real Linux TCP/IP stack: a Python TLS client in a network namespace is shown the
 * certificate made by the device's own CA (and verifies it, with the name), the relay talks TLS to a "real" server
 * that has a throwaway certificate, and the readable exchange ends up in the in-memory store.
 */
class RelayInspectionKernelTest {
    @Before
    fun requireKernel() {
        KernelEnv.need("needs a TUN device inside a network namespace (root or sudo -n)", KernelEnv.available)
    }

    private val host = "doh.test"
    private val body = "a".repeat(300_000)

    private fun tlsServer(): TestServer {
        val ctx = TestTls.realServer()
        return TestServer { raw ->
            val ssl = ctx.socketFactory.createSocket(raw, null, raw.port, false) as SSLSocket
            ssl.useClientMode = false
            ssl.startHandshake()
            val input = ssl.inputStream
            val seen = StringBuilder()
            while (!seen.endsWith("\r\n\r\n")) {
                val c = input.read()
                if (c < 0) return@TestServer
                seen.append(c.toChar())
            }
            val out = ssl.outputStream
            out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray())
            out.flush()
            ssl.close()
        }
    }

    private class Outcome(val exit: Int, val output: String, val store: InspectionStore, val stats: EngineStats)

    private fun run(vararg client: String, ca: CertificateAuthority, setup: (LoopbackConnector) -> Unit): Outcome {
        val connector = LoopbackConnector()
        setup(connector)
        val stats = EngineStats()
        val store = InspectionStore()
        val config = InspectionConfig(ca, TestTls.trusting(TestTls.throwawayCertificate()), store)
        val sinkRef = AtomicReference<PacketSink>()
        val fatal = AtomicReference<Throwable>()
        val engine = RelayEngine(
            connector,
            PacketSink { packet ->
                var guard = 0
                while (sinkRef.get() == null && guard++ < 2000) Thread.sleep(1)
                sinkRef.get()?.write(packet)
            },
            stats,
            RelayConfig(blockIpv6 = false, splitHello = true, mtu = 1500, inspection = config),
            onFatal = { fatal.set(it) },
        )
        engine.start()
        val session = KernelSession(KernelEnv.python(*client), { engine.submit(it) }, dropFromApp = 0.0, dropToApp = 0.0, seed = 7, mtu = 1500, noWindowScaling = false)
        sinkRef.set(session.sink)
        val exit = session.await(90)
        val flows = engine.describeFlows()
        engine.stop()
        assertEquals("relay thread failed: ${fatal.get()}", null, fatal.get())
        return Outcome(exit, session.clientOutput.toString() + "(flows: $flows)" + (if (exit != 0) "\n" + session.tail() else ""), store, stats)
    }

    private fun pem(file: String, cert: java.security.cert.X509Certificate): String {
        val f = File.createTempFile(file, ".pem")
        f.deleteOnExit()
        val b64 = java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded)
        f.writeText("-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n")
        return f.absolutePath
    }

    @Test
    fun theAppSeesTheDeviceCertificate_theServerIsVerified_andTheExchangeIsRecordedWithSecretsHidden() {
        val ca = CertificateAuthority.create()
        val caFile = File.createTempFile("device-ca", ".pem").also { it.deleteOnExit(); it.writeText(ca.pem()) }.absolutePath
        tlsServer().use { server ->
            val o = run("https_get", "198.51.100.10", "443", caFile, host, "${body.length}", ca = ca) { it.tcpRoutes["198.51.100.10:443"] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            assertTrue(o.output, o.output.contains("OK https_get ${body.length}"))
            val list = o.store.snapshot()
            assertEquals(list.toString(), 1, list.size)
            val e = list[0]
            assertEquals(host, e.host)
            assertEquals("GET", e.method)
            assertTrue(e.path, e.path.startsWith("/hello?token="))
            assertEquals(200, e.status)
            assertEquals(body.length.toLong(), e.responseBytes)
            assertEquals(1024, e.responseBodyPreview!!.length)
            assertTrue(e.completed)
            assertFalse("a secret was kept: $e", e.toString().contains("SECRET"))
            assertEquals(1L, o.store.inspectedConnections())
        }
    }

    @Test
    fun anAppThatDoesNotTrustTheCertificateFailsOnce_thenTheNameIsPassedThroughUntouched() {
        val ca = CertificateAuthority.create()
        val other = CertificateAuthority.create()
        val wrong = File.createTempFile("wrong-ca", ".pem").also { it.deleteOnExit(); it.writeText(other.pem()) }.absolutePath
        val realCert = pem("real", TestTls.throwawayCertificate())
        tlsServer().use { server ->
            val o = run("https_refuse_then_pass", "198.51.100.10", "443", wrong, realCert, host, ca = ca) { it.tcpRoutes["198.51.100.10:443"] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            assertTrue(o.output, o.output.contains("OK https_refuse_then_pass"))
            val skipped = o.store.skippedHosts()
            assertEquals(skipped.toString(), 1, skipped.size)
            assertEquals(host, skipped[0].host)
            assertEquals(InspectionEnd.APP_REJECTED_CERTIFICATE, skipped[0].reason)
            assertEquals(1L, o.store.inspectedConnections()) // only the first connection was taken in
            assertNotNull(o.stats.snapshot())
        }
    }
}
