package app.crocodile.crocodile_https.engine.upstream.quic

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** HKDF (RFC 5869) with SHA-256 and the TLS 1.3 label format (RFC 8446 §7.1). */
internal object Hkdf {
    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (key.isEmpty()) ByteArray(32) else key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = hmac(key, data)

    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray = hmac(salt, ikm)

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "bad HKDF length" }
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var produced = 0
        var counter = 1
        while (produced < length) {
            previous = hmac(prk, previous + info + byteArrayOf(counter.toByte()))
            val n = minOf(previous.size, length - produced)
            System.arraycopy(previous, 0, out, produced, n)
            produced += n
            counter++
        }
        return out
    }

    fun expandLabel(secret: ByteArray, label: String, context: ByteArray, length: Int): ByteArray {
        val full = "tls13 $label".toByteArray(Charsets.US_ASCII)
        val info = ByteWriter(16 + full.size + context.size)
            .u16(length).u8(full.size).bytes(full).u8(context.size).bytes(context).toByteArray()
        return expand(secret, info, length)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}

/** AEAD key, IV and header-protection key of one direction and one encryption level (RFC 9001 §5.1). */
internal class PacketKeys(val key: ByteArray, val iv: ByteArray, val hp: ByteArray) {
    private val hpCipher: Cipher by lazy {
        Cipher.getInstance("AES/ECB/NoPadding").also { it.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hp, "AES")) }
    }
    private val keySpec = SecretKeySpec(key, "AES")

    private fun nonce(pn: Long): ByteArray {
        val n = iv.copyOf()
        for (i in 0 until 8) n[n.size - 1 - i] = (n[n.size - 1 - i].toInt() xor (pn shr (8 * i)).toInt()).toByte()
        return n
    }

    fun seal(pn: Long, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, nonce(pn)))
        c.updateAAD(aad)
        return c.doFinal(plaintext)
    }

    /** Returns null when authentication fails (forged, corrupted or wrong key). */
    fun open(pn: Long, aad: ByteArray, ciphertext: ByteArray): ByteArray? = try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nonce(pn)))
        c.updateAAD(aad)
        c.doFinal(ciphertext)
    } catch (_: java.security.GeneralSecurityException) {
        null
    }

    /** First five bytes of the AES-ECB output over the 16-byte sample (RFC 9001 §5.4.3). */
    fun headerMask(sample: ByteArray): ByteArray = hpCipher.doFinal(sample, 0, 16)

    companion object {
        fun fromSecret(secret: ByteArray): PacketKeys = PacketKeys(
            Hkdf.expandLabel(secret, "quic key", ByteArray(0), 16),
            Hkdf.expandLabel(secret, "quic iv", ByteArray(0), 12),
            Hkdf.expandLabel(secret, "quic hp", ByteArray(0), 16),
        )
    }
}

internal object QuicCrypto {
    const val VERSION_1 = 1L

    private val INITIAL_SALT_V1 = hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    private val RETRY_KEY_V1 = hex("be0c690b9f66575a1d766b54e368c84e")
    private val RETRY_NONCE_V1 = hex("461599d35d632bf2239825bb")

    class InitialSecrets(val client: ByteArray, val server: ByteArray)

    fun initialSecrets(dcid: ByteArray): InitialSecrets {
        val initial = Hkdf.extract(INITIAL_SALT_V1, dcid)
        return InitialSecrets(
            Hkdf.expandLabel(initial, "client in", ByteArray(0), 32),
            Hkdf.expandLabel(initial, "server in", ByteArray(0), 32),
        )
    }

    /** Integrity tag of a Retry packet (RFC 9001 §5.8) over the pseudo packet built from [originalDcid]. */
    fun retryTag(originalDcid: ByteArray, retryWithoutTag: ByteArray): ByteArray {
        val pseudo = ByteWriter(32 + retryWithoutTag.size).u8(originalDcid.size).bytes(originalDcid).bytes(retryWithoutTag).toByteArray()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(RETRY_KEY_V1, "AES"), GCMParameterSpec(128, RETRY_NONCE_V1))
        c.updateAAD(pseudo)
        return c.doFinal(ByteArray(0))
    }

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
