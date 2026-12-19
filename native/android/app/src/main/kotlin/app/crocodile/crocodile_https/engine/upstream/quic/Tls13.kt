package app.crocodile.crocodile_https.engine.upstream.quic

import app.crocodile.crocodile_https.engine.upstream.IpLiteral
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import java.io.ByteArrayInputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.Locale
import javax.crypto.KeyAgreement
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

private fun tlsFail(msg: String) = UpstreamFailure(UpstreamFailure.Kind.TLS, msg)

/** Decides whether a certificate chain is trusted. The default uses the platform trust store. */
fun interface ChainValidator {
    @Throws(CertificateException::class)
    fun validate(chain: List<X509Certificate>, authType: String)

    companion object {
        fun platform(): ChainValidator {
            val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            factory.init(null as java.security.KeyStore?)
            val tm = factory.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                ?: throw IllegalStateException("no X509TrustManager on this platform")
            return ChainValidator { chain, authType -> tm.checkServerTrusted(chain.toTypedArray(), authType) }
        }
    }
}

/** Server identity check (RFC 6125 / 9525): subjectAltName only, never the common name. */
internal object HostnameMatcher {
    fun matches(cert: X509Certificate, host: String): Boolean {
        val sans = try { cert.subjectAlternativeNames } catch (_: CertificateException) { null } ?: return false
        val ip = IpLiteral.parse(host)
        for (entry in sans) {
            val type = entry[0] as? Int ?: continue
            val value = entry[1] as? String ?: continue
            if (ip != null) {
                if (type == 7) {
                    val san = IpLiteral.parse(value)
                    if (san != null && san == ip) return true
                }
            } else if (type == 2 && dnsMatches(value, host)) {
                return true
            }
        }
        return false
    }

    fun dnsMatches(pattern: String, host: String): Boolean {
        val p = pattern.lowercase(Locale.ROOT).trimEnd('.')
        val h = host.lowercase(Locale.ROOT).trimEnd('.')
        if (p.isEmpty() || h.isEmpty()) return false
        if (!p.startsWith("*.")) return p == h
        // Wildcard: only the whole left-most label, and at least two labels must remain after it.
        val suffix = p.substring(1) // ".example.com"
        if (suffix.count { it == '.' } < 2) return false
        if (!h.endsWith(suffix)) return false
        val first = h.substring(0, h.length - suffix.length)
        return first.isNotEmpty() && !first.contains('.')
    }
}

/**
 * TLS 1.3 client handshake as used by QUIC (RFC 8446 + RFC 9001): no record layer, handshake
 * messages travel in QUIC CRYPTO frames. One cipher suite (TLS_AES_128_GCM_SHA256), one group
 * (secp256r1), full certificate validation. No resumption, no 0-RTT, no client certificates.
 */
internal class Tls13Client(
    private val serverName: String,
    private val transportParameters: ByteArray,
    private val validator: ChainValidator,
    random: SecureRandom = SecureRandom(),
) {
    enum class Level { INITIAL, HANDSHAKE, APPLICATION }

    private enum class State { WAIT_SH, WAIT_EE, WAIT_CERT, WAIT_CV, WAIT_FIN, CONNECTED }

    private val transcript = java.io.ByteArrayOutputStream()
    private var state = State.WAIT_SH
    private val keyPair = KeyPairGenerator.getInstance("EC").also {
        it.initialize(ECGenParameterSpec("secp256r1"), random)
    }.generateKeyPair()
    private val clientRandom = ByteArray(32).also { random.nextBytes(it) }

    private var handshakeSecret = ByteArray(0)
    private var clientHsSecret = ByteArray(0)
    private var serverHsSecret = ByteArray(0)
    private var chain: List<X509Certificate> = emptyList()
    private var certVerifyHash = ByteArray(0)

    /** Raw bytes of the server's `quic_transport_parameters` extension, set after EncryptedExtensions. */
    var peerTransportParameters: ByteArray? = null
        private set

    /** Secrets announced to the QUIC layer, in order. */
    var onHandshakeSecrets: ((client: ByteArray, server: ByteArray) -> Unit)? = null
    var onApplicationSecrets: ((client: ByteArray, server: ByteArray) -> Unit)? = null

    /** Handshake bytes to send at each level (drained by the QUIC layer). */
    val outgoing = mutableMapOf(Level.INITIAL to java.io.ByteArrayOutputStream(), Level.HANDSHAKE to java.io.ByteArrayOutputStream())

    val isConnected: Boolean get() = state == State.CONNECTED

    private fun hash(): ByteArray = MessageDigest.getInstance("SHA-256").digest(transcript.toByteArray())

    fun start() {
        val hello = buildClientHello()
        transcript.write(hello)
        outgoing.getValue(Level.INITIAL).write(hello)
    }

    private fun buildClientHello(): ByteArray {
        val ext = ByteWriter()
        // server_name (not sent for IP literals, RFC 6066)
        if (IpLiteral.parse(serverName) == null) {
            val name = serverName.toByteArray(Charsets.US_ASCII)
            ext.u16(0).u16(name.size + 5).u16(name.size + 3).u8(0).u16(name.size).bytes(name)
        }
        ext.u16(10).u16(4).u16(2).u16(0x0017) // supported_groups: secp256r1
        ext.u16(13).u16(10).u16(8).u16(0x0403).u16(0x0503).u16(0x0804).u16(0x0805) // signature_algorithms
        ext.u16(16).u16(6).u16(4).u8(3).bytes("doq".toByteArray(Charsets.US_ASCII)) // ALPN
        ext.u16(43).u16(3).u8(2).u16(0x0304) // supported_versions: TLS 1.3
        val point = encodePoint(keyPair.public as ECPublicKey)
        ext.u16(51).u16(point.size + 6).u16(point.size + 4).u16(0x0017).u16(point.size).bytes(point) // key_share
        ext.u16(0x39).u16(transportParameters.size).bytes(transportParameters) // quic_transport_parameters
        val extBytes = ext.toByteArray()

        val body = ByteWriter()
            .u16(0x0303).bytes(clientRandom)
            .u8(0) // legacy_session_id: empty in QUIC (RFC 9001 §8.4)
            .u16(2).u16(0x1301) // TLS_AES_128_GCM_SHA256
            .u8(1).u8(0) // compression: null
            .u16(extBytes.size).bytes(extBytes)
            .toByteArray()
        return ByteWriter().u8(1).u24(body.size).bytes(body).toByteArray()
    }

    /**
     * Feeds one complete handshake message (header included) received at [level].
     * Level rules (RFC 9001 §4.1.3): ServerHello in Initial, everything else in Handshake.
     */
    fun receive(level: Level, message: ByteArray) {
        val type = message[0].toInt() and 0xFF
        val body = ByteReader(message, 4)
        when (state) {
            State.WAIT_SH -> {
                if (type != 2 || level != Level.INITIAL) throw tlsFail("expected ServerHello")
                handleServerHello(message, body)
            }
            State.WAIT_EE -> {
                if (type != 8 || level != Level.HANDSHAKE) throw tlsFail("expected EncryptedExtensions")
                handleEncryptedExtensions(body)
                transcript.write(message)
                state = State.WAIT_CERT
            }
            State.WAIT_CERT -> {
                if (type != 11 || level != Level.HANDSHAKE) throw tlsFail("expected Certificate")
                handleCertificate(body)
                transcript.write(message)
                certVerifyHash = hash()
                state = State.WAIT_CV
            }
            State.WAIT_CV -> {
                if (type != 15 || level != Level.HANDSHAKE) throw tlsFail("expected CertificateVerify")
                handleCertificateVerify(body)
                transcript.write(message)
                state = State.WAIT_FIN
            }
            State.WAIT_FIN -> {
                if (type != 20 || level != Level.HANDSHAKE) throw tlsFail("expected Finished")
                handleFinished(message, body)
            }
            State.CONNECTED -> {
                // NewSessionTicket and KeyUpdate are ignored: no resumption, and QUIC has its own key update.
                if (level != Level.APPLICATION) throw tlsFail("unexpected handshake message")
                if (type != 4) throw tlsFail("unexpected post-handshake message")
            }
        }
    }

    private fun handleServerHello(message: ByteArray, r: ByteReader) {
        if (r.u16() != 0x0303) throw tlsFail("bad ServerHello version")
        val random = r.bytes(32)
        if (random.contentEquals(HELLO_RETRY_REQUEST)) throw tlsFail("HelloRetryRequest is not supported")
        if (r.u8() != 0) throw tlsFail("unexpected session id")
        if (r.u16() != 0x1301) throw tlsFail("unsupported cipher suite")
        if (r.u8() != 0) throw tlsFail("unexpected compression")
        val exts = r.sub(r.u16())
        var version = 0
        var serverShare: ByteArray? = null
        val seen = HashSet<Int>()
        while (exts.remaining > 0) {
            val t = exts.u16()
            val e = exts.sub(exts.u16())
            if (!seen.add(t)) throw tlsFail("duplicate extension")
            when (t) {
                43 -> version = e.u16()
                51 -> {
                    if (e.u16() != 0x0017) throw tlsFail("unexpected key share group")
                    serverShare = e.bytes(e.u16())
                }
                else -> throw tlsFail("unexpected ServerHello extension")
            }
        }
        if (version != 0x0304) throw tlsFail("TLS 1.3 not negotiated")
        val share = serverShare ?: throw tlsFail("missing key share")
        val shared = ecdh(share)
        transcript.write(message)

        val zeros = ByteArray(32)
        val early = Hkdf.extract(zeros, zeros)
        val emptyHash = Hkdf.sha256(ByteArray(0))
        val derived = Hkdf.expandLabel(early, "derived", emptyHash, 32)
        handshakeSecret = Hkdf.extract(derived, shared)
        val h = hash()
        clientHsSecret = Hkdf.expandLabel(handshakeSecret, "c hs traffic", h, 32)
        serverHsSecret = Hkdf.expandLabel(handshakeSecret, "s hs traffic", h, 32)
        onHandshakeSecrets?.invoke(clientHsSecret, serverHsSecret)
        state = State.WAIT_EE
    }

    private fun handleEncryptedExtensions(r: ByteReader) {
        val exts = r.sub(r.u16())
        var alpn: String? = null
        val seen = HashSet<Int>()
        while (exts.remaining > 0) {
            val t = exts.u16()
            val e = exts.sub(exts.u16())
            if (!seen.add(t)) throw tlsFail("duplicate extension")
            when (t) {
                16 -> {
                    val list = e.sub(e.u16())
                    val name = list.bytes(list.u8())
                    if (list.remaining != 0) throw tlsFail("multiple ALPN protocols selected")
                    alpn = String(name, Charsets.US_ASCII)
                }
                0x39 -> peerTransportParameters = e.bytes(e.remaining)
                else -> Unit // server_name acknowledgement and unknown extensions are harmless
            }
        }
        if (alpn != "doq") throw tlsFail("server did not select ALPN doq")
        if (peerTransportParameters == null) throw tlsFail("server sent no QUIC transport parameters")
    }

    private fun handleCertificate(r: ByteReader) {
        if (r.u8() != 0) throw tlsFail("unexpected certificate request context")
        val list = r.sub(r.u24())
        val factory = CertificateFactory.getInstance("X.509")
        val certs = ArrayList<X509Certificate>()
        while (list.remaining > 0) {
            val der = list.bytes(list.u24())
            list.skip(list.u16()) // per-certificate extensions (OCSP etc.) are ignored
            try {
                certs += factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            } catch (e: CertificateException) {
                throw tlsFail("malformed certificate")
            }
            if (certs.size > 8) throw tlsFail("certificate chain too long")
        }
        if (certs.isEmpty()) throw tlsFail("empty certificate chain")
        val leaf = certs[0]
        if (!HostnameMatcher.matches(leaf, serverName)) throw tlsFail("certificate does not match host name")
        val authType = if (leaf.publicKey is ECPublicKey) "ECDHE_ECDSA" else "ECDHE_RSA"
        try {
            validator.validate(certs, authType)
        } catch (e: CertificateException) {
            throw UpstreamFailure(UpstreamFailure.Kind.TLS, "certificate is not trusted", e)
        }
        chain = certs
    }

    private fun handleCertificateVerify(r: ByteReader) {
        val alg = r.u16()
        val sig = r.bytes(r.u16())
        val content = ByteWriter()
            .bytes(ByteArray(64) { 0x20 })
            .bytes("TLS 1.3, server CertificateVerify".toByteArray(Charsets.US_ASCII))
            .u8(0).bytes(certVerifyHash).toByteArray()
        val key = chain[0].publicKey
        val ok = try {
            verifySignature(alg, key, content, sig)
        } catch (e: java.security.GeneralSecurityException) {
            false
        }
        if (!ok) throw tlsFail("invalid CertificateVerify signature")
    }

    private fun handleFinished(message: ByteArray, r: ByteReader) {
        val verify = r.bytes(r.remaining)
        val finishedKey = Hkdf.expandLabel(serverHsSecret, "finished", ByteArray(0), 32)
        val expected = Hkdf.hmacSha256(finishedKey, hash())
        if (!MessageDigest.isEqual(expected, verify)) throw tlsFail("server Finished does not verify")
        transcript.write(message)

        val h = hash() // transcript through server Finished
        val emptyHash = Hkdf.sha256(ByteArray(0))
        val derived = Hkdf.expandLabel(handshakeSecret, "derived", emptyHash, 32)
        val master = Hkdf.extract(derived, ByteArray(32))
        val clientAp = Hkdf.expandLabel(master, "c ap traffic", h, 32)
        val serverAp = Hkdf.expandLabel(master, "s ap traffic", h, 32)

        val clientFinKey = Hkdf.expandLabel(clientHsSecret, "finished", ByteArray(0), 32)
        val clientVerify = Hkdf.hmacSha256(clientFinKey, h)
        val fin = ByteWriter().u8(20).u24(clientVerify.size).bytes(clientVerify).toByteArray()
        transcript.write(fin)
        outgoing.getValue(Level.HANDSHAKE).write(fin)
        state = State.CONNECTED
        onApplicationSecrets?.invoke(clientAp, serverAp)
    }

    private fun ecdh(peerPoint: ByteArray): ByteArray {
        val params = (keyPair.public as ECPublicKey).params
        val pub = decodePoint(peerPoint, params)
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(keyPair.private)
        ka.doPhase(pub, true)
        val secret = ka.generateSecret()
        if (secret.all { it.toInt() == 0 }) throw tlsFail("degenerate key share")
        return secret
    }

    companion object {
        private val HELLO_RETRY_REQUEST = QuicCrypto.hex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

        fun encodePoint(key: ECPublicKey): ByteArray {
            fun fixed(v: java.math.BigInteger): ByteArray {
                val raw = v.toByteArray()
                val out = ByteArray(32)
                val n = minOf(raw.size, 32)
                System.arraycopy(raw, raw.size - n, out, 32 - n, n)
                return out
            }
            return byteArrayOf(4) + fixed(key.w.affineX) + fixed(key.w.affineY)
        }

        fun decodePoint(data: ByteArray, params: ECParameterSpec): PublicKey {
            if (data.size != 65 || data[0].toInt() != 4) throw tlsFail("bad EC point encoding")
            val x = java.math.BigInteger(1, data.copyOfRange(1, 33))
            val y = java.math.BigInteger(1, data.copyOfRange(33, 65))
            val field = params.curve.field as? java.security.spec.ECFieldFp ?: throw tlsFail("unsupported curve")
            val prime = field.p
            if (x >= prime || y >= prime) throw tlsFail("invalid EC point")
            val lhs = y.multiply(y).mod(prime)
            val rhs = x.multiply(x).multiply(x).add(params.curve.a.multiply(x)).add(params.curve.b).mod(prime)
            if (lhs != rhs) throw tlsFail("EC point is not on the curve")
            try {
                return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params))
            } catch (e: java.security.GeneralSecurityException) {
                throw tlsFail("invalid EC point")
            }
        }

        fun verifySignature(alg: Int, key: PublicKey, content: ByteArray, sig: ByteArray): Boolean {
            val s: Signature = when (alg) {
                0x0403 -> if (key is ECPublicKey) Signature.getInstance("SHA256withECDSA") else return false
                0x0503 -> if (key is ECPublicKey) Signature.getInstance("SHA384withECDSA") else return false
                0x0804, 0x0805 -> {
                    if (key !is java.security.interfaces.RSAPublicKey) return false
                    val (md, len) = if (alg == 0x0804) "SHA-256" to 32 else "SHA-384" to 48
                    try {
                        Signature.getInstance("RSASSA-PSS").also {
                            it.setParameter(PSSParameterSpec(md, "MGF1", MGF1ParameterSpec(md), len, 1))
                        }
                    } catch (_: java.security.NoSuchAlgorithmException) {
                        // Older Android providers expose PSS under the digest-specific name (salt length = digest length).
                        Signature.getInstance(if (alg == 0x0804) "SHA256withRSA/PSS" else "SHA384withRSA/PSS")
                    }
                }
                else -> return false
            }
            s.initVerify(key)
            s.update(content)
            return s.verify(sig)
        }
    }
}
