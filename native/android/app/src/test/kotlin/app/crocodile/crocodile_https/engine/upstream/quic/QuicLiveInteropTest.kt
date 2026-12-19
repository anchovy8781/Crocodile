package app.crocodile.crocodile_https.engine.upstream.quic

import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.upstream.DatagramProvider
import app.crocodile.crocodile_https.engine.upstream.DoqClient
import app.crocodile.crocodile_https.engine.upstream.ServerCatalog
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.DatagramSocket

/**
 * Talks to the real AdGuard DoQ server (UDP 853) with the platform trust store. It only runs when
 * CROCODILE_LIVE_DOQ=1 (the `doq-interop` CI job); everywhere else it is skipped, because the build sandbox
 * has no UDP route to the internet. This is the test that shows the QUIC/TLS code interoperates with an
 * independent implementation.
 */
class QuicLiveInteropTest {
    @Test
    fun adguardAnswersOverDoq() {
        assumeTrue("set CROCODILE_LIVE_DOQ=1 to run", System.getenv("CROCODILE_LIVE_DOQ") == "1")
        val server = ServerCatalog.find("adguard-doq")!!
        val provider = DatagramProvider { addr, port -> DatagramSocket().also { it.connect(addr, port) } }
        val client = DoqClient(provider)
        try {
            for (name in listOf("example.com", "wikipedia.org", "kernel.org")) {
                val raw = DnsMessages.withId(DnsMessages.buildQuery(name, DnsConst.TYPE_A), 0)
                val started = System.nanoTime()
                val response = client.exchange(server, raw, 8000)
                val ms = (System.nanoTime() - started) / 1_000_000
                println("LIVE DoQ $name -> ${response.size} bytes in $ms ms")
                DnsMessages.validateResponse(DnsMessages.parseQuery(raw), response, 0)
                assertEquals("RCODE NOERROR", 0, response[3].toInt() and 0x0F)
                assertTrue("has an answer", ((response[6].toInt() and 0xFF) shl 8 or (response[7].toInt() and 0xFF)) > 0)
            }
        } finally {
            client.close()
        }
    }
}
