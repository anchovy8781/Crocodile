package app.crocodile.crocodile_https.engine.dns

/** How blocked names are answered. */
enum class BlockMode {
    /** A -> 0.0.0.0, AAAA -> ::, other types -> empty NOERROR. */
    NULL_IP,

    /** NXDOMAIN for every type. */
    NXDOMAIN,
}

/** Builders for responses the engine creates locally. */
object DnsResponses {
    private const val BLOCK_TTL = 60

    private fun base(q: DnsQuery, rcode: Int, extraFlags: Int, answers: ByteArray?, answerCount: Int): ByteArray {
        val question = q.raw.copyOfRange(12, q.questionEnd)
        val answerLen = answers?.size ?: 0
        val out = ByteArray(12 + question.size + answerLen)
        out[0] = (q.id shr 8).toByte()
        out[1] = q.id.toByte()
        val flags = DnsConst.FLAG_QR or (q.flags and 0x7800) or (q.flags and DnsConst.FLAG_RD) or
            DnsConst.FLAG_RA or extraFlags or (rcode and 0xF)
        out[2] = (flags shr 8).toByte()
        out[3] = flags.toByte()
        out[5] = 1
        out[6] = (answerCount shr 8).toByte()
        out[7] = answerCount.toByte()
        System.arraycopy(question, 0, out, 12, question.size)
        if (answers != null) System.arraycopy(answers, 0, out, 12 + question.size, answers.size)
        return out
    }

    fun servFail(q: DnsQuery): ByteArray = base(q, DnsConst.RCODE_SERVFAIL, 0, null, 0)

    fun nxdomain(q: DnsQuery): ByteArray = base(q, DnsConst.RCODE_NXDOMAIN, 0, null, 0)

    fun notImplemented(q: DnsQuery): ByteArray = base(q, DnsConst.RCODE_NOTIMP, 0, null, 0)

    /** TC=1, question only. The client is expected to retry over TCP. */
    fun truncated(q: DnsQuery): ByteArray = base(q, DnsConst.RCODE_NOERROR, DnsConst.FLAG_TC, null, 0)

    fun blocked(q: DnsQuery, mode: BlockMode): ByteArray {
        if (mode == BlockMode.NXDOMAIN) return nxdomain(q)
        if (q.qclass != DnsConst.CLASS_IN) return base(q, DnsConst.RCODE_NOERROR, 0, null, 0)
        val rdLen = when (q.type) {
            DnsConst.TYPE_A -> 4
            DnsConst.TYPE_AAAA -> 16
            else -> return base(q, DnsConst.RCODE_NOERROR, 0, null, 0)
        }
        val answer = ByteArray(12 + rdLen)
        answer[0] = 0xC0.toByte() // pointer to the question name at offset 12
        answer[1] = 0x0C
        answer[2] = (q.type shr 8).toByte()
        answer[3] = q.type.toByte()
        answer[5] = DnsConst.CLASS_IN.toByte()
        answer[6] = (BLOCK_TTL shr 24).toByte()
        answer[7] = (BLOCK_TTL shr 16).toByte()
        answer[8] = (BLOCK_TTL shr 8).toByte()
        answer[9] = BLOCK_TTL.toByte()
        answer[10] = (rdLen shr 8).toByte()
        answer[11] = rdLen.toByte()
        // RDATA stays all zero: 0.0.0.0 or ::
        return base(q, DnsConst.RCODE_NOERROR, 0, answer, 1)
    }

    /**
     * Header-only FORMERR for input that could not be parsed. Returns null if even the ID is missing,
     * or if the input is itself a response (never answer a response).
     */
    fun formatError(raw: ByteArray): ByteArray? {
        if (raw.size < 12) return null
        val inFlags = DnsMessages.u16(raw, 2)
        if ((inFlags and DnsConst.FLAG_QR) != 0) return null
        val out = ByteArray(12)
        out[0] = raw[0]
        out[1] = raw[1]
        val flags = DnsConst.FLAG_QR or (inFlags and 0x7800) or (inFlags and DnsConst.FLAG_RD) or
            DnsConst.FLAG_RA or DnsConst.RCODE_FORMERR
        out[2] = (flags shr 8).toByte()
        out[3] = flags.toByte()
        return out
    }
}
