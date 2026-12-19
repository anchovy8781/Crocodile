package app.crocodile.crocodile_https.engine.inspect

import java.security.SecureRandom
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TlsInspectorTest {
    private val request = "GET /hello?x=1 HTTP/1.1\r\nHost: doh.test\r\nUser-Agent: test\r\n\r\n".toByteArray()
    private val response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nworld".toByteArray()

    private fun exchange(rig: Rig) {
        rig.run() // handshakes
        rig.app.send(request)
        rig.run()
        rig.server.send(response)
        rig.run()
    }

    @Test
    fun theAppAndTheServerTalkAndTheTapSeesBothDirectionsUnchanged() {
        val rig = Rig()
        exchange(rig)
        assertNull(rig.app.failure)
        assertNull(rig.server.failure)
        assertArrayEquals(request, rig.server.received.toByteArray())
        assertArrayEquals(response, rig.app.received.toByteArray())
        assertArrayEquals(request, rig.tap.request.toByteArray())
        assertArrayEquals(response, rig.tap.response.toByteArray())
    }

    @Test
    fun theAppSeesTheCertificateOfThisDevicesCa_andTheRealServerSeesItsOwn() {
        val rig = Rig()
        exchange(rig)
        val appSeen = rig.app.engine.session.peerCertificates[0] as java.security.cert.X509Certificate
        assertEquals(rig.ca.certificate.subjectX500Principal, appSeen.issuerX500Principal)
        assertTrue(InspectionTls.hostMatches("doh.test", appSeen))
        // The real server was reached with the right name in the hello.
        val names = (rig.server.engine.session as ExtendedSSLSession).requestedServerNames
        assertEquals(listOf("doh.test"), names.map { (it as SNIHostName).asciiName })
    }

    @Test
    fun anAppThatDoesNotTrustTheCaIsRefusedAndTheTapIsToldWhy() {
        val rig = Rig(appTrusts = listOf(TestTls.throwawayCertificate()))
        rig.run()
        rig.app.send(request)
        rig.run()
        assertEquals(InspectionEnd.APP_REJECTED_CERTIFICATE, rig.tap.end)
        assertEquals("nothing may reach the real server", 0, rig.server.received.size())
        assertEquals(0, rig.tap.request.size())
    }

    @Test
    fun aServerCertificateThatDoesNotVerifyEndsTheConnectionAndTheAppGetsNoData() {
        val rig = Rig(upstreamTrusts = listOf(rigCa().certificate)) // the real server's certificate is not trusted
        rig.run()
        rig.app.send(request)
        rig.run()
        assertEquals(InspectionEnd.SERVER_CERTIFICATE_REJECTED, rig.tap.end)
        assertEquals(0, rig.server.received.size())
        assertEquals(0, rig.app.received.size())
        assertEquals(0, rig.tap.request.size())
    }

    @Test
    fun aServerCertificateForAnotherNameIsRefused_evenIfItsChainIsTrusted() {
        // The throwaway certificate names doh.test and localhost, not other.test.
        val ca = CertificateAuthority.create()
        val rig = Rig(host = "other.test", ca = ca)
        rig.run()
        rig.app.send(request)
        rig.run()
        assertEquals(InspectionEnd.SERVER_CERTIFICATE_REJECTED, rig.tap.end)
        assertEquals(0, rig.app.received.size())
        assertEquals(0, rig.server.received.size())
    }

    @Test
    fun threeMegabytesEachWayArriveIntact() {
        val rig = Rig()
        rig.run()
        val up = ByteArray(3 shl 20).also { SecureRandom(byteArrayOf(1)).nextBytes(it) }
        val down = ByteArray(3 shl 20).also { SecureRandom(byteArrayOf(2)).nextBytes(it) }
        rig.app.send(up)
        rig.server.send(down)
        rig.run(20000)
        assertArrayEquals(up, rig.server.received.toByteArray())
        assertArrayEquals(down, rig.app.received.toByteArray())
        assertArrayEquals(up, rig.tap.request.toByteArray())
        assertArrayEquals(down, rig.tap.response.toByteArray())
    }

    @Test
    fun aServerThatSendsAndClosesAtOnceLosesNothingOnTheWayToTheApp() {
        val rig = Rig()
        rig.app.engine.beginHandshake()
        rig.run()
        val down = ByteArray(1 shl 20).also { SecureRandom(byteArrayOf(3)).nextBytes(it) }
        rig.server.send(down)
        rig.server.step() // everything is on the wire ...
        rig.server.close() // ... and the close_notify follows right behind the last record
        rig.run(20000)
        assertArrayEquals(down, rig.app.received.toByteArray())
        assertArrayEquals(down, rig.tap.response.toByteArray())
        assertTrue("the app was told the stream ended", rig.app.closedByPeer)
    }

    @Test
    fun aTcpEndWithoutCloseNotifyStillDeliversEverythingThatCameBeforeIt() {
        val rig = Rig()
        rig.app.engine.beginHandshake()
        rig.run()
        val down = ByteArray(200_000).also { SecureRandom(byteArrayOf(4)).nextBytes(it) }
        rig.server.send(down)
        rig.server.step()
        val wire = rig.server.takeNet()
        rig.inspector.fromServer(wire, 0, wire.size)
        rig.inspector.serverEof() // the connection ended before the inspector even looked at those bytes
        rig.run(20000)
        assertArrayEquals(down, rig.app.received.toByteArray())
    }

    @Test
    fun tls12WorksToo() {
        val rig = Rig(appProtocols = arrayOf("TLSv1.2"), serverProtocols = arrayOf("TLSv1.2"))
        exchange(rig)
        assertEquals("TLSv1.2", rig.app.engine.session.protocol)
        assertArrayEquals(response, rig.app.received.toByteArray())
    }

    @Test
    fun theAppClosingIsPassedOnAsACloseNotify() {
        val rig = Rig()
        exchange(rig)
        rig.app.close()
        rig.run()
        assertTrue("the server saw the close", rig.server.closedByPeer)
        rig.server.close() // the server answers with its own close_notify
        rig.run()
        assertTrue("the app saw the answer", rig.app.closedByPeer)
        assertEquals(InspectionEnd.CLOSED, rig.tap.end)
    }

    @Test
    fun theServerClosingIsPassedOnToo() {
        val rig = Rig()
        exchange(rig)
        rig.server.close()
        rig.run()
        assertTrue("the app saw the close", rig.app.closedByPeer)
    }

    @Test
    fun theAppDroppingTheTcpConnectionDuringTheHandshakeCountsAsRefusingTheCertificate() {
        val rig = Rig()
        rig.app.step()
        val hello = rig.app.takeNet()
        rig.inspector.fromApp(hello, 0, hello.size)
        rig.inspector.pump()
        rig.inspector.appEof()
        assertEquals(InspectionEnd.APP_REJECTED_CERTIFICATE, rig.tap.end)
    }

    @Test
    fun garbageFromTheAppFailsCleanly() {
        val rig = Rig()
        val junk = ByteArray(300) { (it * 7).toByte() }
        rig.inspector.fromApp(junk, 0, junk.size)
        rig.inspector.pump()
        assertNotNull(rig.tap.end)
        assertFalse(rig.tap.end == InspectionEnd.CLOSED)
    }

    @Test
    fun hostNamesAreMatchedLikeATlsClientWould() {
        val ca = CertificateAuthority.create()
        val leaf = ca.issue("a.example.com").chain[0]
        assertTrue(InspectionTls.hostMatches("a.example.com", leaf))
        assertTrue(InspectionTls.hostMatches("A.Example.com.", leaf))
        assertFalse(InspectionTls.hostMatches("b.example.com", leaf))
        assertFalse(InspectionTls.hostMatches("example.com", leaf))
        assertFalse(InspectionTls.hostMatches("x.a.example.com", leaf))
    }

    private fun rigCa() = CertificateAuthority.create()
}
