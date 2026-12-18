package app.crocodile.crocodile_https.engine.relay

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClientHelloTest {
    @Test
    fun findsTheHostNameInsideARecord() {
        val hello = TlsHello.build("www.example.com")
        val sni = ClientHello.findSni(hello, hello.size)
        assertNotNull(sni)
        assertEquals("www.example.com", String(hello, sni!!.hostOffset, sni.hostLength, Charsets.US_ASCII))
    }

    @Test
    fun findsTheNameWhenOtherExtensionsPrecedeAndFollowIt() {
        val hello = TlsHello.build("deep.sub.example.net", padTo = 900)
        val sni = ClientHello.findSni(hello, hello.size)!!
        assertEquals("deep.sub.example.net", String(hello, sni.hostOffset, sni.hostLength, Charsets.US_ASCII))
    }

    @Test
    fun aHelloWithoutAServerNameHasNoLocation() {
        val hello = TlsHello.build("x", withSni = false)
        assertNull(ClientHello.findSni(hello, hello.size))
        assertEquals(0, ClientHelloSplitter.cuts(hello, hello.size).size)
    }

    @Test
    fun recordLengthTellsNeedMoreNotTlsAndComplete() {
        val hello = TlsHello.build("example.com")
        assertEquals(-1, ClientHello.recordLength(hello, 4))
        assertEquals(hello.size, ClientHello.recordLength(hello, hello.size))
        assertEquals(hello.size, ClientHello.recordLength(hello, 5))
        assertEquals(0, ClientHello.recordLength("GET / HTTP/1.1\r\n".toByteArray(), 16))
        assertEquals(0, ClientHello.recordLength(byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x00), 5)) // empty body
        assertEquals(0, ClientHello.recordLength(byteArrayOf(0x16, 0x03, 0x09, 0x00, 0x10), 5)) // impossible version
    }

    @Test
    fun anIncompleteRecordIsNotParsed() {
        val hello = TlsHello.build("example.com")
        assertNull(ClientHello.findSni(hello, hello.size - 1))
    }

    @Test
    fun malformedInputNeverThrows() {
        val hello = TlsHello.build("example.com")
        val rnd = java.util.Random(5)
        repeat(3000) {
            val copy = hello.copyOf()
            repeat(1 + rnd.nextInt(6)) { copy[rnd.nextInt(copy.size)] = rnd.nextInt(256).toByte() }
            val len = if (rnd.nextBoolean()) copy.size else rnd.nextInt(copy.size + 1)
            ClientHello.findSni(copy, len) // must return or return null, never throw
            ClientHello.recordLength(copy, len)
            ClientHelloSplitter.cuts(copy, len)
        }
    }

    @Test
    fun cutsAreInsideTheRecordAndTheSecondOneIsInsideTheName() {
        val hello = TlsHello.build("blocked-site.example.com")
        val cuts = ClientHelloSplitter.cuts(hello, hello.size)
        val sni = ClientHello.findSni(hello, hello.size)!!
        assertEquals(2, cuts.size)
        assertEquals(2, cuts[0])
        assertTrue(cuts[1] > sni.hostOffset && cuts[1] < sni.hostOffset + sni.hostLength)
        assertTrue(cuts[0] < cuts[1] && cuts[1] < hello.size)
    }

    @Test
    fun cuttingNeverChangesTheBytes() {
        val hello = TlsHello.build("blocked-site.example.com")
        val cuts = ClientHelloSplitter.cuts(hello, hello.size)
        val parts = ArrayList<ByteArray>()
        var from = 0
        for (c in cuts + hello.size) {
            parts.add(hello.copyOfRange(from, c))
            from = c
        }
        assertArrayEquals(hello, parts.fold(ByteArray(0)) { a, b -> a + b })
    }
}
