package app.crocodile.crocodile_https.engine.inspect

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/** A certificate for one site name, with the key that goes with it and the CA above it. */
class IssuedCertificate(val chain: List<X509Certificate>, val key: PrivateKey)

/**
 * The local certificate authority of the HTTPS inspection (beta).
 *
 * It exists only on this device and signs certificates for sites that the user chose to inspect. It protects
 * nothing by itself: an app trusts it only if the user has installed the certificate on this phone, and most apps
 * refuse such certificates (Android 7+), which is the intended safety limit. The private key must never leave the
 * device; [privateKeyPkcs8] is for the app's own encrypted storage and nothing else.
 *
 * All keys are ECDSA P-256 and every signature is ecdsa-with-SHA256. Encoding is done by [Der], without any
 * dependency, and the tests check the result with the JDK's own certificate parser and path validator.
 */
class CertificateAuthority private constructor(
    val certificate: X509Certificate,
    private val key: PrivateKey,
    private val random: SecureRandom,
    private val clock: () -> Long,
) {
    /** One key pair for all site certificates: generating one per site would cost far more than it protects. */
    private val leafKeys: KeyPair by lazy { newKeyPair(random) }
    private val cache = object : LinkedHashMap<String, IssuedCertificate>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, IssuedCertificate>?) = size > CACHE
    }

    val privateKeyPkcs8: ByteArray get() = key.encoded
    val certificateDer: ByteArray get() = certificate.encoded

    fun fingerprintSha256(): String =
        MessageDigest.getInstance("SHA-256").digest(certificate.encoded).joinToString(":") { "%02X".format(it) }

    fun pem(): String {
        val body = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(certificate.encoded)
        return "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n"
    }

    /** True when [host] is a plain DNS name that may be put into a certificate. */
    fun canIssueFor(host: String): Boolean = validHost(host)

    @Synchronized
    fun issue(host: String): IssuedCertificate {
        require(validHost(host)) { "not a usable host name" }
        val name = host.lowercase()
        cache[name]?.let { c ->
            if (clock() < c.chain[0].notAfter.time - RENEW_BEFORE_MS) return c
        }
        val now = clock()
        val spki = leafKeys.public.encoded
        val serial = BigInteger(63, random).add(BigInteger.ONE)
        val tbs = Der.sequence(
            Der.explicit(0, Der.integer(2)), // version 3
            Der.integer(serial),
            SIGNATURE_ALGORITHM,
            certificate.subjectX500Principal.encoded,
            Der.sequence(Der.time(now - SKEW_MS), Der.time(now + LEAF_VALID_MS)),
            subject(name),
            spki,
            Der.explicit(
                3,
                Der.sequence(
                    extension("2.5.29.19", true, Der.sequence()), // basicConstraints: not a CA
                    extension("2.5.29.15", true, Der.bits(byteArrayOf(0x80.toByte()), 7)), // digitalSignature
                    extension("2.5.29.37", false, Der.sequence(Der.oid("1.3.6.1.5.5.7.3.1"))), // serverAuth
                    extension("2.5.29.17", false, Der.sequence(Der.tlv(0x82, name.toByteArray(Charsets.US_ASCII)))), // dNSName
                    extension("2.5.29.14", false, Der.octets(sha1(spki))),
                    extension("2.5.29.35", false, Der.sequence(Der.tlv(0x80, sha1(certificate.publicKey.encoded)))),
                ),
            ),
        )
        val cert = parse(sign(tbs, key))
        val issued = IssuedCertificate(listOf(cert, certificate), leafKeys.private)
        cache[name] = issued
        return issued
    }

    companion object {
        private const val CACHE = 256
        private const val SKEW_MS = 60L * 60 * 1000
        private const val LEAF_VALID_MS = 30L * 24 * 60 * 60 * 1000
        private const val RENEW_BEFORE_MS = 24L * 60 * 60 * 1000
        const val CA_VALID_DAYS = 365L

        private val SIGNATURE_ALGORITHM = Der.sequence(Der.oid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256

        fun create(
            commonName: String = "Crocodile HTTPS local inspection CA",
            random: SecureRandom = SecureRandom(),
            clock: () -> Long = System::currentTimeMillis,
        ): CertificateAuthority {
            val pair = newKeyPair(random)
            val now = clock()
            val spki = pair.public.encoded
            val name = Der.sequence(
                Der.set(Der.sequence(Der.oid("2.5.4.10"), Der.utf8("Crocodile HTTPS (this device only)"))),
                Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))),
            )
            val tbs = Der.sequence(
                Der.explicit(0, Der.integer(2)),
                Der.integer(BigInteger(63, random).add(BigInteger.ONE)),
                SIGNATURE_ALGORITHM,
                name,
                Der.sequence(Der.time(now - SKEW_MS), Der.time(now + CA_VALID_DAYS * 24 * 60 * 60 * 1000)),
                name,
                spki,
                Der.explicit(
                    3,
                    Der.sequence(
                        // A CA that may sign site certificates but no further CA.
                        extension("2.5.29.19", true, Der.sequence(Der.bool(true), Der.integer(0))),
                        extension("2.5.29.15", true, Der.bits(byteArrayOf(0x06), 1)), // keyCertSign, cRLSign
                        extension("2.5.29.14", false, Der.octets(sha1(spki))),
                    ),
                ),
            )
            return CertificateAuthority(parse(sign(tbs, pair.private)), pair.private, random, clock)
        }

        fun restore(
            certificateDer: ByteArray,
            privateKeyPkcs8: ByteArray,
            random: SecureRandom = SecureRandom(),
            clock: () -> Long = System::currentTimeMillis,
        ): CertificateAuthority {
            val cert = parse(certificateDer)
            val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(privateKeyPkcs8))
            // The key must be the one the certificate was made for, or every site certificate would be rejected.
            val probe = "crocodile".toByteArray()
            val s = Signature.getInstance("SHA256withECDSA")
            s.initSign(key)
            s.update(probe)
            val sig = s.sign()
            val v = Signature.getInstance("SHA256withECDSA")
            v.initVerify(cert.publicKey)
            v.update(probe)
            require(v.verify(sig)) { "the key does not belong to the certificate" }
            return CertificateAuthority(cert, key, random, clock)
        }

        fun validHost(host: String): Boolean {
            if (host.isEmpty() || host.length > 253) return false
            if (host.all { it.isDigit() || it == '.' }) return false // an IPv4 literal is not a name
            val labels = host.split('.')
            if (labels.size < 2) return false
            return labels.all { l ->
                l.isNotEmpty() && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-') &&
                    l.all { it.isLetterOrDigit() && it.code < 128 || it == '-' || it == '_' }
            }
        }

        private fun newKeyPair(random: SecureRandom): KeyPair {
            val g = KeyPairGenerator.getInstance("EC")
            g.initialize(ECGenParameterSpec("secp256r1"), random)
            return g.generateKeyPair()
        }

        private fun subject(host: String) =
            Der.sequence(Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(host.take(64)))))

        private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
            if (critical) Der.sequence(Der.oid(oid), Der.bool(true), Der.octets(value)) else Der.sequence(Der.oid(oid), Der.octets(value))

        private fun sha1(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(b)

        private fun sign(tbs: ByteArray, key: PrivateKey): ByteArray {
            val s = Signature.getInstance("SHA256withECDSA")
            s.initSign(key)
            s.update(tbs)
            val sig = s.sign()
            return Der.sequence(tbs, SIGNATURE_ALGORITHM, Der.bits(sig, 0))
        }

        private fun parse(der: ByteArray): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }
}
