package app.crocodile.crocodile_https.engine.relay

/** Where the server name sits inside a TLS record (offsets are relative to the record's first byte). */
internal class SniLocation(val hostOffset: Int, val hostLength: Int)

/** Reads just enough of a TLS ClientHello to find the server name. Never throws on malformed input. */
internal object ClientHello {
    const val RECORD_HEADER = 5

    private fun u8(b: ByteArray, o: Int, limit: Int): Int = if (o in 0 until limit) b[o].toInt() and 0xFF else -1

    private fun u16(b: ByteArray, o: Int, limit: Int): Int {
        if (o < 0 || o + 2 > limit) return -1
        return ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    }

    /**
     * Total length (header + body) of the TLS handshake record that starts [buf], 0 when the bytes are
     * clearly not a TLS handshake record, or -1 when fewer than [RECORD_HEADER] bytes are available.
     */
    fun recordLength(buf: ByteArray, available: Int): Int {
        if (available < RECORD_HEADER) return -1
        if ((buf[0].toInt() and 0xFF) != 0x16 || (buf[1].toInt() and 0xFF) != 0x03) return 0
        val minor = buf[2].toInt() and 0xFF
        if (minor > 0x04) return 0
        val bodyLength = u16(buf, 3, available)
        return if (bodyLength <= 0) 0 else RECORD_HEADER + bodyLength
    }

    /** Finds the host name of the server_name extension in a complete ClientHello record. */
    fun findSni(rec: ByteArray, length: Int): SniLocation? {
        val total = recordLength(rec, length)
        if (total <= 0 || total > length) return null
        val end = total
        if (u8(rec, 5, end) != 0x01) return null // handshake type: ClientHello
        var p = 5 + 4 // handshake header: type + 3-byte length
        p += 2 + 32 // client version + random
        val sessionIdLength = u8(rec, p, end)
        if (sessionIdLength < 0) return null
        p += 1 + sessionIdLength
        val cipherSuitesLength = u16(rec, p, end)
        if (cipherSuitesLength < 0) return null
        p += 2 + cipherSuitesLength
        val compressionLength = u8(rec, p, end)
        if (compressionLength < 0) return null
        p += 1 + compressionLength
        val extensionsLength = u16(rec, p, end)
        if (extensionsLength < 0) return null
        p += 2
        val extensionsEnd = minOf(p + extensionsLength, end)
        while (p + 4 <= extensionsEnd) {
            val type = u16(rec, p, extensionsEnd)
            val len = u16(rec, p + 2, extensionsEnd)
            if (type < 0 || len < 0) return null
            p += 4
            if (type == 0x0000) {
                // server_name: list length(2), then entries of type(1) + length(2) + name
                var q = p + 2
                if (u8(rec, q, extensionsEnd) != 0x00) return null // host_name
                val nameLength = u16(rec, q + 1, extensionsEnd)
                q += 3
                if (nameLength <= 0 || q + nameLength > extensionsEnd) return null
                return SniLocation(q, nameLength)
            }
            p += len
        }
        return null
    }
}

/**
 * Decides where to cut the first bytes a client sends so that a ClientHello reaches the server as several
 * TCP segments, with the server name split across two of them. Nothing is changed or decrypted: exactly
 * the same bytes are sent, only in separate writes.
 *
 * The first cut is made very early (inside the record header), the second in the middle of the host name.
 * A filter that looks at the first packet of a connection then sees no readable TLS record, and one that
 * looks for the name in a single packet never sees it whole.
 */
internal object ClientHelloSplitter {
    /** Where the first segment ends. Two bytes are not a complete record header (which needs five). */
    const val FIRST_CUT = 2

    /** Strictly increasing offsets inside the record at which a new segment must start; empty when it should not be split. */
    fun cuts(rec: ByteArray, length: Int): IntArray {
        val sni = ClientHello.findSni(rec, length) ?: return IntArray(0)
        if (sni.hostLength < 2) return IntArray(0)
        val middle = sni.hostOffset + sni.hostLength / 2
        return if (middle > FIRST_CUT) intArrayOf(FIRST_CUT, middle) else IntArray(0)
    }
}
