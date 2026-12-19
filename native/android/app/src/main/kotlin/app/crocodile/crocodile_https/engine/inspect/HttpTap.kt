package app.crocodile.crocodile_https.engine.inspect

import java.io.ByteArrayOutputStream

/**
 * Reads the plain bytes of an inspected connection as HTTP/1.1 and fills the [InspectionStore]. It only watches: the bytes
 * are passed on by [TlsInspector] whatever this class makes of them, and when anything does not parse (HTTP/2, a protocol
 * switch, garbage) it stops reading that connection and says so in the entry's note.
 *
 * What is kept is limited on purpose: headers (the values of secrets such as cookies and tokens are replaced), query values
 * hidden, and a short preview of text bodies that are not compressed. Nothing is written to disk.
 */
internal class HttpTap(
    private val host: String,
    private val store: InspectionStore,
    private val onEnd: (InspectionEnd) -> Unit = {},
) : InspectionTap {
    private val awaiting = ArrayDeque<CapturedExchange>()
    private val requests = Reader(isRequest = true)
    private val responses = Reader(isRequest = false)
    private var current: CapturedExchange? = null

    override fun onRequestBytes(data: ByteArray, off: Int, len: Int) = requests.feed(data, off, len)
    override fun onResponseBytes(data: ByteArray, off: Int, len: Int) = responses.feed(data, off, len)

    override fun onEnd(reason: InspectionEnd) {
        responses.finishUntilClose()
        onEnd.invoke(reason)
    }

    private enum class State { HEAD, FIXED, CHUNK_SIZE, CHUNK_DATA, CHUNK_END, TRAILER, UNTIL_CLOSE, DEAD }

    private inner class Reader(val isRequest: Boolean) {
        private var state = State.HEAD
        private val head = ByteArrayOutputStream()
        private var remaining = 0L
        private var line = StringBuilder()
        private var exchange: CapturedExchange? = null
        private var preview: ByteArrayOutputStream? = null
        private var previewable = false
        private var bodyBytes = 0L
        private var headMethod = false

        fun feed(data: ByteArray, off: Int, len: Int) {
            var p = off
            val end = off + len
            while (p < end && state != State.DEAD) {
                when (state) {
                    State.HEAD -> p = readHead(data, p, end)
                    State.FIXED -> {
                        val n = minOf(remaining, (end - p).toLong()).toInt()
                        body(data, p, n)
                        remaining -= n
                        p += n
                        if (remaining == 0L) messageDone()
                    }
                    State.UNTIL_CLOSE -> {
                        body(data, p, end - p)
                        p = end
                    }
                    State.CHUNK_SIZE, State.CHUNK_END, State.TRAILER -> p = readChunkLine(data, p, end)
                    State.CHUNK_DATA -> {
                        val n = minOf(remaining, (end - p).toLong()).toInt()
                        body(data, p, n)
                        remaining -= n
                        p += n
                        if (remaining == 0L) state = State.CHUNK_END
                    }
                    State.DEAD -> Unit
                }
            }
        }

        fun finishUntilClose() {
            if (state == State.UNTIL_CLOSE) messageDone()
        }

        private fun give(note: String) {
            val e = exchange ?: current
            if (e != null) store.update(e) { if (it.note == null) it.note = note }
            state = State.DEAD
        }

        private fun readHead(data: ByteArray, from: Int, end: Int): Int {
            var p = from
            while (p < end) {
                head.write(data[p].toInt())
                p++
                val n = head.size()
                if (n > MAX_HEAD) {
                    give("헤더가 너무 커서 이 연결은 더 이상 읽지 않습니다")
                    return end
                }
                if (n >= 4) {
                    val b = head.toByteArray()
                    if (b[n - 4] == '\r'.code.toByte() && b[n - 3] == '\n'.code.toByte() && b[n - 2] == '\r'.code.toByte() && b[n - 1] == '\n'.code.toByte()) {
                        head.reset()
                        parseHead(String(b, 0, n - 4, Charsets.ISO_8859_1))
                        return p
                    }
                }
            }
            return p
        }

        private fun parseHead(text: String) {
            val lines = text.split("\r\n")
            val first = lines[0]
            val headers = lines.drop(1).mapNotNull { l ->
                val i = l.indexOf(':')
                if (i <= 0) null else l.substring(0, i).trim() to l.substring(i + 1).trim()
            }
            fun h(name: String) = headers.firstOrNull { it.first.equals(name, true) }?.second
            val shown = headers.take(MAX_HEADERS).map { it.first to Redact.header(it.first, it.second) }

            if (isRequest) {
                val parts = first.split(' ')
                if (parts.size < 3 || !parts[2].startsWith("HTTP/1.")) {
                    // Not HTTP/1.x: most likely HTTP/2 (its connection preface starts with "PRI * HTTP/2.0"), or another protocol.
                    val e = store.begin(host)
                    store.update(e) {
                        it.method = parts.getOrElse(0) { "?" }.take(16)
                        it.note = "HTTP/1.1이 아니라 내용을 표시하지 않습니다"
                    }
                    current = e
                    state = State.DEAD
                    return
                }
                val e = store.begin(host)
                store.update(e) {
                    it.method = parts[0].take(16)
                    it.path = Redact.path(parts[1])
                    it.requestHeaders = shown
                }
                awaiting.addLast(e)
                exchange = e
                current = e
                headMethod = parts[0].equals("HEAD", true)
                if (parts[0].equals("CONNECT", true)) {
                    give("CONNECT 요청: 이후 내용은 표시하지 않습니다")
                    return
                }
                startBody(h("content-length"), h("transfer-encoding"), h("content-type"), h("content-encoding"), noBodyByDefault = true)
            } else {
                val parts = first.split(' ', limit = 3)
                val code = parts.getOrNull(1)?.toIntOrNull()
                if (parts.size < 2 || !parts[0].startsWith("HTTP/1.") || code == null) {
                    give("HTTP/1.1 응답이 아니라 내용을 표시하지 않습니다")
                    return
                }
                if (code in 100..199 && code != 101) return // an interim answer: the real one follows
                val e = awaiting.firstOrNull()
                exchange = e
                if (e != null) {
                    store.update(e) {
                        it.status = code
                        it.reason = parts.getOrElse(2) { "" }.take(64)
                        it.responseHeaders = shown
                    }
                }
                if (code == 101) {
                    give("프로토콜 전환(예: WebSocket): 이후 내용은 표시하지 않습니다")
                    return
                }
                val noBody = code == 204 || code == 304 || (e != null && e.method.equals("HEAD", true))
                startBody(h("content-length"), h("transfer-encoding"), h("content-type"), h("content-encoding"), noBodyByDefault = noBody, forceNone = noBody)
            }
        }

        private fun startBody(length: String?, encoding: String?, type: String?, contentEncoding: String?, noBodyByDefault: Boolean, forceNone: Boolean = false) {
            bodyBytes = 0
            previewable = isTextual(type) && (contentEncoding == null || contentEncoding.equals("identity", true))
            preview = if (previewable) ByteArrayOutputStream() else null
            if (!previewable && type != null && (length != "0")) {
                val e = exchange
                if (e != null && contentEncoding != null && !contentEncoding.equals("identity", true)) {
                    store.update(e) { if (it.note == null) it.note = "본문이 압축($contentEncoding)되어 있어 미리보기를 표시하지 않습니다" }
                }
            }
            when {
                forceNone -> messageDone()
                encoding != null && encoding.lowercase().contains("chunked") -> state = State.CHUNK_SIZE
                length != null -> {
                    val n = length.trim().toLongOrNull()
                    if (n == null || n < 0) {
                        give("Content-Length를 읽을 수 없어 이 연결은 더 이상 읽지 않습니다")
                    } else if (n == 0L) {
                        messageDone()
                    } else {
                        remaining = n
                        state = State.FIXED
                    }
                }
                noBodyByDefault -> messageDone()
                else -> state = State.UNTIL_CLOSE
            }
        }

        private fun body(data: ByteArray, off: Int, n: Int) {
            if (n <= 0) return
            bodyBytes += n
            val e = exchange
            if (e != null) {
                store.update(e) { if (isRequest) it.requestBytes = bodyBytes else it.responseBytes = bodyBytes }
            }
            val pv = preview
            if (pv != null && pv.size() < PREVIEW) pv.write(data, off, minOf(n, PREVIEW - pv.size()))
        }

        private fun messageDone() {
            val e = exchange
            if (e != null) {
                val text = preview?.toByteArray()?.let { String(it, Charsets.UTF_8) }
                store.update(e) {
                    if (isRequest) {
                        it.requestBodyPreview = text?.takeIf { t -> t.isNotEmpty() }?.let { t -> Redact.body(t, it.requestHeaders) }
                        it.requestBytes = bodyBytes
                    } else {
                        it.responseBodyPreview = text?.takeIf { t -> t.isNotEmpty() }
                        it.responseBytes = bodyBytes
                        it.completed = true
                    }
                }
                if (!isRequest) awaiting.removeFirstOrNull()
            }
            exchange = if (isRequest) exchange else null
            state = State.HEAD
            preview = null
        }

        private fun readChunkLine(data: ByteArray, from: Int, end: Int): Int {
            var p = from
            while (p < end) {
                val c = data[p++].toInt().toChar()
                if (c == '\n') {
                    val text = line.toString().trimEnd('\r')
                    line = StringBuilder()
                    when (state) {
                        State.CHUNK_SIZE -> {
                            val size = text.substringBefore(';').trim().toLongOrNull(16)
                            if (size == null || size < 0) {
                                give("청크 크기를 읽을 수 없어 이 연결은 더 이상 읽지 않습니다")
                                return end
                            }
                            if (size == 0L) state = State.TRAILER else {
                                remaining = size
                                state = State.CHUNK_DATA
                                return p
                            }
                        }
                        State.CHUNK_END -> state = State.CHUNK_SIZE
                        State.TRAILER -> if (text.isEmpty()) {
                            messageDone()
                            return p
                        }
                        else -> Unit
                    }
                } else if (line.length < MAX_HEAD) {
                    line.append(c)
                } else {
                    give("줄이 너무 길어 이 연결은 더 이상 읽지 않습니다")
                    return end
                }
            }
            return p
        }
    }

    private fun isTextual(type: String?): Boolean {
        val t = type?.lowercase()?.substringBefore(';')?.trim() ?: return false
        return t.startsWith("text/") || t == "application/json" || t.endsWith("+json") || t == "application/xml" ||
            t.endsWith("+xml") || t == "application/x-www-form-urlencoded" || t == "application/javascript"
    }

    private companion object {
        const val MAX_HEAD = 16 * 1024
        const val MAX_HEADERS = 60
        const val PREVIEW = 1024
    }
}

/** What is hidden before anything is kept. Values only: names stay, so one can still see that a cookie was sent. */
internal object Redact {
    private val secretHeaders = setOf(
        "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token",
        "x-xsrf-token", "x-access-token", "x-amz-security-token",
    )

    const val HIDDEN = "(숨김)"

    fun header(name: String, value: String): String = if (name.lowercase() in secretHeaders) HIDDEN else value.take(512)

    /** Keeps the path and the query keys; the values (often tokens or ids) are replaced. */
    fun path(target: String): String {
        val t = target.take(512)
        val q = t.indexOf('?')
        if (q < 0) return t
        val query = t.substring(q + 1).split('&').joinToString("&") { kv ->
            val i = kv.indexOf('=')
            if (i < 0) kv else kv.substring(0, i + 1) + HIDDEN
        }
        return t.substring(0, q + 1) + query
    }

    /** Form bodies often carry passwords: their values are hidden like a query's. Other bodies are shown as they are. */
    fun body(text: String, headers: List<Pair<String, String>>): String {
        val type = headers.firstOrNull { it.first.equals("content-type", true) }?.second?.lowercase().orEmpty()
        return if (type.startsWith("application/x-www-form-urlencoded")) {
            text.split('&').joinToString("&") { kv ->
                val i = kv.indexOf('=')
                if (i < 0) kv else kv.substring(0, i + 1) + HIDDEN
            }
        } else {
            text
        }
    }
}
