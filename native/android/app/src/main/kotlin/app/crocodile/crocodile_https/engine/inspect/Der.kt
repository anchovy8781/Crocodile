package app.crocodile.crocodile_https.engine.inspect

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** The few DER encodings an X.509 certificate needs. Encoding only: nothing here parses untrusted input. */
internal object Der {
    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(content.size + 6)
        out.write(tag)
        val n = content.size
        when {
            n < 0x80 -> out.write(n)
            n <= 0xFF -> {
                out.write(0x81)
                out.write(n)
            }
            n <= 0xFFFF -> {
                out.write(0x82)
                out.write(n shr 8)
                out.write(n and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write(n shr 16)
                out.write((n shr 8) and 0xFF)
                out.write(n and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun join(items: Array<out ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        for (i in items) out.write(i)
        return out.toByteArray()
    }

    fun sequence(vararg items: ByteArray) = tlv(0x30, join(items))
    fun set(vararg items: ByteArray) = tlv(0x31, join(items))
    fun octets(bytes: ByteArray) = tlv(0x04, bytes)
    fun bool(value: Boolean) = tlv(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0))
    fun integer(value: BigInteger) = tlv(0x02, value.toByteArray())
    fun integer(value: Long) = integer(BigInteger.valueOf(value))
    fun utf8(text: String) = tlv(0x0C, text.toByteArray(Charsets.UTF_8))

    /** [number] EXPLICIT (constructed, context-specific). */
    fun explicit(number: Int, content: ByteArray) = tlv(0xA0 or number, content)

    /** A bit string whose last byte has [unused] unused low bits. */
    fun bits(bytes: ByteArray, unused: Int): ByteArray = tlv(0x03, byteArrayOf(unused.toByte()) + bytes)

    fun oid(dotted: String): ByteArray {
        val parts = dotted.split('.').map { it.toLong() }
        require(parts.size >= 2) { "bad object identifier" }
        val out = ByteArrayOutputStream()
        out.write((parts[0] * 40 + parts[1]).toInt())
        for (p in parts.drop(2)) {
            val stack = ArrayList<Int>()
            var v = p
            stack.add((v and 0x7F).toInt())
            v = v shr 7
            while (v > 0) {
                stack.add(((v and 0x7F) or 0x80).toInt())
                v = v shr 7
            }
            for (i in stack.indices.reversed()) out.write(stack[i])
        }
        return tlv(0x06, out.toByteArray())
    }

    /** UTCTime until 2049, GeneralizedTime after (RFC 5280 section 4.1.2.5). */
    fun time(millis: Long): ByteArray {
        val utc = TimeZone.getTimeZone("UTC")
        val year = java.util.Calendar.getInstance(utc).apply { timeInMillis = millis }.get(java.util.Calendar.YEAR)
        return if (year < 2050) {
            tlv(0x17, format("yyMMddHHmmss'Z'", millis).toByteArray(Charsets.US_ASCII))
        } else {
            tlv(0x18, format("yyyyMMddHHmmss'Z'", millis).toByteArray(Charsets.US_ASCII))
        }
    }

    private fun format(pattern: String, millis: Long): String {
        val f = SimpleDateFormat(pattern, Locale.US)
        f.timeZone = TimeZone.getTimeZone("UTC")
        return f.format(Date(millis))
    }
}
