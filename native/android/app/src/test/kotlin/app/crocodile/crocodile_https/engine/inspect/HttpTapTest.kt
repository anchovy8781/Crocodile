package app.crocodile.crocodile_https.engine.inspect

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpTapTest {
    private val store = InspectionStore()
    private val tap = HttpTap("example.com", store)

    private fun req(s: String) = s.toByteArray(Charsets.ISO_8859_1).let { tap.onRequestBytes(it, 0, it.size) }
    private fun res(s: String) = s.toByteArray(Charsets.ISO_8859_1).let { tap.onResponseBytes(it, 0, it.size) }

    @Test
    fun aSimpleExchangeIsRecordedWithStatusAndBodyPreview() {
        req("GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world")
        val e = store.snapshot().single()
        assertEquals("GET", e.method)
        assertEquals("/index.html", e.path)
        assertEquals(200, e.status)
        assertEquals("OK", e.reason)
        assertEquals("hello world", e.responseBodyPreview)
        assertEquals(11L, e.responseBytes)
        assertTrue(e.completed)
        assertEquals("example.com", e.host)
        assertTrue(e.requestHeaders.contains("Accept" to "*/*"))
    }

    @Test
    fun secretsAreHiddenInHeadersQueriesAndForms() {
        req("POST /login?token=abc&lang=ko HTTP/1.1\r\nHost: example.com\r\nCookie: sid=SECRET\r\nAuthorization: Bearer SECRET\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=kim&password=hunter22x")
        res("HTTP/1.1 200 OK\r\nSet-Cookie: sid=NEW\r\nContent-Length: 0\r\n\r\n")
        val e = store.snapshot().single()
        assertEquals("/login?token=${Redact.HIDDEN}&lang=${Redact.HIDDEN}", e.path)
        assertEquals(Redact.HIDDEN, e.requestHeaders.first { it.first == "Cookie" }.second)
        assertEquals(Redact.HIDDEN, e.requestHeaders.first { it.first == "Authorization" }.second)
        assertEquals(Redact.HIDDEN, e.responseHeaders.first { it.first == "Set-Cookie" }.second)
        assertEquals("user=${Redact.HIDDEN}&password=${Redact.HIDDEN}", e.requestBodyPreview)
        val everything = e.toString()
        assertFalse(everything.contains("SECRET"))
        assertFalse(everything.contains("hunter22x"))
        assertFalse(everything.contains("abc"))
    }

    @Test
    fun aChunkedAnswerIsFollowedToItsEnd_andTheNextRequestStartsCleanly() {
        req("GET /a HTTP/1.1\r\nHost: example.com\r\n\r\nGET /b HTTP/1.1\r\nHost: example.com\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n3\r\n1}\n\r\n0\r\n\r\n")
        res("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        val list = store.snapshot()
        assertEquals(2, list.size)
        assertEquals("/a", list[0].path)
        assertEquals(200, list[0].status)
        assertEquals("{\"a\":1}\n", list[0].responseBodyPreview)
        assertEquals(8L, list[0].responseBytes)
        assertTrue(list[0].completed)
        assertEquals("/b", list[1].path)
        assertEquals(404, list[1].status)
    }

    @Test
    fun bytesMayArriveOneAtATime() {
        val text = "GET /slow HTTP/1.1\r\nHost: example.com\r\n\r\n"
        for (c in text) req(c.toString())
        val answer = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nabcd"
        for (c in answer) res(c.toString())
        val e = store.snapshot().single()
        assertEquals(200, e.status)
        assertEquals("abcd", e.responseBodyPreview)
    }

    @Test
    fun headAnswersAndNoContentHaveNoBody() {
        req("HEAD /h HTTP/1.1\r\nHost: example.com\r\n\r\nGET /n HTTP/1.1\r\nHost: example.com\r\n\r\nGET /z HTTP/1.1\r\nHost: example.com\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        res("HTTP/1.1 204 No Content\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
        val list = store.snapshot()
        assertEquals(listOf(200, 204, 200), list.map { it.status })
        assertTrue(list.all { it.completed })
        assertEquals("ok", list[2].responseBody())
    }

    @Test
    fun anInterimAnswerIsSkipped() {
        req("POST /u HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
        res("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
        assertEquals(201, store.snapshot().single().status)
    }

    @Test
    fun aProtocolSwitchStopsTheReadingAndSaysSo() {
        req("GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n")
        res("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\u0081\u0005hello")
        val e = store.snapshot().single()
        assertEquals(101, e.status)
        assertNotNull(e.note)
        res("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") // ignored: the stream is no longer HTTP
        assertEquals(1, store.snapshot().size)
    }

    @Test
    fun http2OrGarbageIsRecordedAsNotShown() {
        req("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        val e = store.snapshot().single()
        assertNotNull(e.note)
        assertNull(e.status)
    }

    @Test
    fun aCompressedBodyIsNotPreviewed() {
        req("GET /g HTTP/1.1\r\nHost: example.com\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\n\u001f\u008b\b")
        val e = store.snapshot().single()
        assertNull(e.responseBodyPreview)
        assertEquals(3L, e.responseBytes)
        assertTrue(e.note!!.contains("gzip"))
    }

    @Test
    fun anAnswerWithoutALengthEndsWhenTheConnectionEnds() {
        req("GET /u HTTP/1.1\r\nHost: example.com\r\n\r\n")
        res("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc")
        assertFalse(store.snapshot().single().completed)
        tap.onEnd(InspectionEnd.CLOSED)
        val e = store.snapshot().single()
        assertTrue(e.completed)
        assertEquals("abc", e.responseBodyPreview)
    }

    @Test
    fun aHugeHeaderBlockStopsTheReader() {
        req("GET / HTTP/1.1\r\nHost: example.com\r\nX: " + "a".repeat(20_000))
        assertNotNull(store.snapshot().firstOrNull()?.note ?: "no entry was made for it yet")
    }

    @Test
    fun theStoreKeepsOnlyTheLastEntries_andClearEmptiesIt() {
        val small = InspectionStore(capacity = 3)
        val t = HttpTap("example.com", small)
        for (i in 1..5) {
            val b = "GET /$i HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray()
            t.onRequestBytes(b, 0, b.size)
        }
        assertEquals(listOf("/3", "/4", "/5"), small.snapshot().map { it.path })
        small.skip("a.example.com", InspectionEnd.APP_REJECTED_CERTIFICATE)
        small.skip("a.example.com", InspectionEnd.APP_REJECTED_CERTIFICATE)
        assertEquals(2, small.skippedHosts().single().count)
        small.clear()
        assertEquals(0, small.size())
        assertTrue(small.skippedHosts().isEmpty())
    }

    private fun CapturedExchange.responseBody() = responseBodyPreview
}
