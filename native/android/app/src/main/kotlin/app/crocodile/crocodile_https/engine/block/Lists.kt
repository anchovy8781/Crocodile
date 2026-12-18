package app.crocodile.crocodile_https.engine.block

import app.crocodile.crocodile_https.engine.settings.AppSettings
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext

/** Combines the built-in starter lists, the user's imported lists and the user's own entries. */
object RulesBuilder {
    fun build(s: AppSettings, importedAds: String?, importedTrackers: String?): BlockRules {
        val ads = BuiltinLists.rules().ads
        val trackers = BuiltinLists.rules().trackers
        val importedAdsParsed = importedAds?.let { BlocklistParser.parse(it) }
        val importedTrackersParsed = importedTrackers?.let { BlocklistParser.parse(it) }
        val userAllow = DomainSet(emptySet(), s.userAllow.toSet())
        return BlockRules(
            ads = importedAdsParsed?.let { ads + it.block } ?: ads,
            trackers = importedTrackersParsed?.let { trackers + it.block } ?: trackers,
            user = DomainSet(emptySet(), s.userBlock.toSet()),
            allow = listOfNotNull(importedAdsParsed?.allow, importedTrackersParsed?.allow)
                .fold(userAllow) { acc, d -> acc + d },
        )
    }
}

/**
 * Downloads a list from an https URL the user typed. Only https, at most 3 redirects (each also https),
 * a size cap, and nothing is sent except the request itself. It is only ever called from an explicit
 * "import" action.
 */
class ListDownloader(
    private val sslContext: SSLContext? = null,
    private val maxBytes: Int = 16 * 1024 * 1024,
    private val timeoutMs: Int = 15_000,
) {
    @Throws(IOException::class)
    fun download(url: String): String {
        var current = checkUrl(url)
        for (hop in 0..MAX_REDIRECTS) {
            val conn = current.openConnection() as? HttpsURLConnection
                ?: throw IOException("https 주소만 사용할 수 있습니다.")
            try {
                if (sslContext != null) conn.sslSocketFactory = sslContext.socketFactory
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.instanceFollowRedirects = false
                conn.requestMethod = "GET"
                conn.setRequestProperty("User-Agent", "CrocodileHTTPS")
                conn.setRequestProperty("Accept", "text/plain, */*")
                val code = conn.responseCode
                if (code in 301..308 && code != 304 && code != 306) {
                    val location = conn.getHeaderField("Location") ?: throw IOException("리디렉션 대상이 없습니다.")
                    val next = try {
                        current.toURI().resolve(location).toString()
                    } catch (_: URISyntaxException) {
                        throw IOException("리디렉션 주소 형식이 올바르지 않습니다.")
                    } catch (_: IllegalArgumentException) {
                        throw IOException("리디렉션 주소 형식이 올바르지 않습니다.")
                    }
                    current = checkUrl(next)
                    continue
                }
                if (code != 200) throw IOException("서버가 오류를 반환했습니다 (HTTP $code).")
                val declared = conn.contentLengthLong
                if (declared > maxBytes) throw IOException("목록이 너무 큽니다.")
                val out = ByteArrayOutputStream()
                conn.inputStream.use { input ->
                    val buf = ByteArray(16 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (out.size() + n > maxBytes) throw IOException("목록이 너무 큽니다.")
                        out.write(buf, 0, n)
                    }
                }
                return out.toString(Charsets.UTF_8.name())
            } finally {
                conn.disconnect()
            }
        }
        throw IOException("리디렉션이 너무 많습니다.")
    }

    private fun checkUrl(text: String): URL {
        if (text.length > 2048) throw IOException("주소가 너무 깁니다.")
        val uri = try {
            URI(text.trim())
        } catch (_: URISyntaxException) {
            throw IOException("주소 형식이 올바르지 않습니다.")
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) throw IOException("https 주소만 사용할 수 있습니다.")
        if (uri.host.isNullOrEmpty()) throw IOException("주소에 호스트가 없습니다.")
        if (uri.userInfo != null) throw IOException("주소에 계정 정보를 넣을 수 없습니다.")
        return uri.toURL()
    }

    private companion object {
        const val MAX_REDIRECTS = 3
    }
}
