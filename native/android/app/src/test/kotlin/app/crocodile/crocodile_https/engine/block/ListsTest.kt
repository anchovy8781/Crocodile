package app.crocodile.crocodile_https.engine.block

import app.crocodile.crocodile_https.engine.TestTls
import app.crocodile.crocodile_https.engine.settings.AppSettings
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress

class ListsTest {
    private var server: HttpsServer? = null

    @After
    fun stop() { server?.stop(0) }

    private fun start(setup: (HttpsServer) -> Unit): Int {
        val s = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        s.httpsConfigurator = HttpsConfigurator(TestTls.serverContext())
        setup(s)
        s.start()
        server = s
        return s.address.port
    }

    private fun downloader(max: Int = 1024 * 1024) = ListDownloader(TestTls.trustingClientContext(), maxBytes = max, timeoutMs = 3000)

    private fun HttpsServer.text(path: String, body: String, code: Int = 200) {
        createContext(path) { ex ->
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(code, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
    }

    @Test
    fun downloadsAListOverHttps() {
        val port = start { it.text("/list.txt", "ads.example.com\n||t.example.net^\n") }
        val text = downloader().download("https://localhost:$port/list.txt")
        assertTrue(BlocklistParser.parse(text).block.matches("x.t.example.net"))
    }

    @Test
    fun followsHttpsRedirects() {
        var port = 0
        port = start {
            it.text("/final", "redirected.example.com")
            it.createContext("/start") { ex ->
                ex.responseHeaders.add("Location", "https://localhost:${it.address.port}/final")
                ex.sendResponseHeaders(302, -1)
                ex.close()
            }
        }
        assertEquals("redirected.example.com", downloader().download("https://localhost:$port/start"))
    }

    @Test
    fun refusesRedirectsToPlainHttp() {
        val port = start {
            it.createContext("/start") { ex ->
                ex.responseHeaders.add("Location", "http://localhost/insecure")
                ex.sendResponseHeaders(302, -1)
                ex.close()
            }
        }
        try { downloader().download("https://localhost:$port/start"); fail() } catch (_: IOException) {}
    }

    @Test
    fun refusesRedirectLoops() {
        val port = start {
            it.createContext("/a") { ex ->
                ex.responseHeaders.add("Location", "https://localhost:${it.address.port}/a")
                ex.sendResponseHeaders(302, -1)
                ex.close()
            }
        }
        try { downloader().download("https://localhost:$port/a"); fail() } catch (_: IOException) {}
    }

    @Test
    fun refusesNonHttpsAndSuspiciousUrls() {
        val d = downloader()
        for (u in listOf("http://example.com/list.txt", "ftp://example.com/x", "file:///etc/passwd", "https://user:pw@example.com/x", "https:///nohost", "not a url", "https://" + "a".repeat(3000))) {
            try { d.download(u); fail("accepted $u") } catch (_: IOException) {}
        }
    }

    @Test
    fun refusesErrorsAndOversizedLists() {
        val port = start {
            it.text("/missing", "nope", code = 404)
            it.text("/big", "a.example.com\n".repeat(200))
        }
        try { downloader().download("https://localhost:$port/missing"); fail() } catch (_: IOException) {}
        try { downloader(max = 500).download("https://localhost:$port/big"); fail() } catch (_: IOException) {}
    }

    @Test
    fun defaultLimitAcceptsListsLargerThanEightMegabytes() {
        val line = "ads12345.example.com\n"
        val nine = line.repeat(9 * 1024 * 1024 / line.length + 1)
        assertTrue(nine.length > 8 * 1024 * 1024)
        val port = start { it.text("/nine", nine) }
        val withDefaultLimit = ListDownloader(TestTls.trustingClientContext(), timeoutMs = 10_000)
        assertEquals(nine.length, withDefaultLimit.download("https://localhost:$port/nine").length)
    }

    @Test
    fun rejectsServersWithUntrustedCertificates() {
        val port = start { it.text("/list.txt", "x.example.com") }
        try { ListDownloader(timeoutMs = 3000).download("https://localhost:$port/list.txt"); fail() } catch (_: IOException) {}
    }

    @Test
    fun rulesBuilderCombinesBuiltInImportedAndUserEntries() {
        val s = AppSettings(userBlock = listOf("mine.example.com"), userAllow = listOf("allowed.example.com"))
        val rules = RulesBuilder.build(s, importedAds = "imported-ad.example.org\n@@||doubleclick.net^", importedTrackers = null)
        val b = Blocker(rules, s.blockSettings)
        assertEquals(Verdict.BLOCKED_ADS, b.check("imported-ad.example.org"))
        assertEquals(Verdict.BLOCKED_ADS, b.check("googlesyndication.com"))          // built-in still present
        assertEquals(Verdict.ALLOWED, b.check("ads.doubleclick.net"))                // exception rule from the imported list
        assertEquals(Verdict.BLOCKED_USER, b.check("sub.mine.example.com"))
        assertEquals(Verdict.ALLOWED, b.check("allowed.example.com"))
        assertEquals(Verdict.BLOCKED_TRACKERS, b.check("google-analytics.com"))
        assertFalse(b.check("example.org") != Verdict.PASS)
    }

    @Test
    fun userAllowBeatsEveryList() {
        val s = AppSettings(userAllow = listOf("doubleclick.net"))
        val b = Blocker(RulesBuilder.build(s, null, null), s.blockSettings)
        assertEquals(Verdict.ALLOWED, b.check("ad.doubleclick.net"))
    }
}
