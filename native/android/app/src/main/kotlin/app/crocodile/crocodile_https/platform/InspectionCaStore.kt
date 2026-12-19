package app.crocodile.crocodile_https.platform

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.inspect.CertificateAuthority
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** What the screen shows about the certificate authority of this device. */
internal data class CaStatus(
    val exists: Boolean,
    /** The user installed it in Android's settings (so that apps which accept user certificates trust it). */
    val installed: Boolean,
    val expired: Boolean,
    val fingerprint: String?,
    val notAfterMillis: Long?,
)

/**
 * The certificate authority that HTTPS inspection signs site certificates with. It is made on this device, never leaves
 * it except as the PUBLIC certificate that the user exports to install, and its private key is stored encrypted with a
 * key that lives in the Android Keystore (it cannot be read out of the hardware or the keystore process).
 * Deleting it here makes every certificate it signed useless; the user then removes the installed copy in Android's settings.
 */
internal class InspectionCaStore(context: Context) {
    private val dir = File(context.applicationContext.filesDir, "inspection")
    private val certFile = File(dir, "ca.der")
    private val keyFile = File(dir, "ca.key.enc")

    fun exists(): Boolean = certFile.isFile && keyFile.isFile

    /** Makes a new authority, replacing any old one. */
    @Throws(IOException::class)
    fun create(): CertificateAuthority {
        val ca = CertificateAuthority.create()
        try {
            if (!dir.isDirectory && !dir.mkdirs()) throw IOException("인증서 폴더를 만들지 못했습니다.")
            val wrapped = encrypt(ca.privateKeyPkcs8)
            writeAtomically(keyFile, wrapped)
            writeAtomically(certFile, ca.certificateDer)
        } catch (e: GeneralSecurityException) {
            delete()
            EngineLog.error("could not protect the inspection key", e)
            throw IOException("인증서 개인키를 안전하게 보관하지 못했습니다.")
        }
        return ca
    }

    /** The stored authority, or null when there is none or it cannot be read (then it should be made again). */
    fun load(): CertificateAuthority? {
        if (!exists()) return null
        return try {
            CertificateAuthority.restore(certFile.readBytes(), decrypt(keyFile.readBytes()))
        } catch (e: GeneralSecurityException) {
            EngineLog.warn("the stored inspection certificate could not be opened")
            null
        } catch (e: IOException) {
            EngineLog.warn("the stored inspection certificate could not be read")
            null
        } catch (e: IllegalArgumentException) {
            EngineLog.warn("the stored inspection certificate is damaged")
            null
        }
    }

    fun delete() {
        certFile.delete()
        keyFile.delete()
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
            ks.load(null)
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        } catch (e: GeneralSecurityException) {
            EngineLog.warn("could not remove the keystore key")
        } catch (e: IOException) {
            EngineLog.warn("could not remove the keystore key")
        }
    }

    fun status(): CaStatus {
        val certificate = certificate() ?: return CaStatus(false, false, false, null, null)
        val now = System.currentTimeMillis()
        return CaStatus(
            exists = true,
            installed = isInstalled(certificate),
            expired = now > certificate.notAfter.time,
            fingerprint = fingerprint(certificate),
            notAfterMillis = certificate.notAfter.time,
        )
    }

    /** The public certificate as PEM text, to be saved and installed by the user. */
    fun pem(): String? = load()?.pem()

    private fun certificate(): X509Certificate? = try {
        if (!certFile.isFile) null else java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(certFile.inputStream()) as X509Certificate
    } catch (e: GeneralSecurityException) {
        null
    } catch (e: IOException) {
        null
    }

    /** Whether Android's list of user-installed certificates holds exactly this certificate. */
    private fun isInstalled(certificate: X509Certificate): Boolean = try {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null)
        val wanted = certificate.encoded
        ks.aliases().asSequence().filter { it.startsWith("user:") }.any { alias ->
            (ks.getCertificate(alias)?.encoded)?.contentEquals(wanted) == true
        }
    } catch (e: GeneralSecurityException) {
        false
    } catch (e: IOException) {
        false
    }

    // ---------------------------------------------------------------- key protection

    private fun wrappingKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
        ks.load(null)
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
        val iv = cipher.iv
        return byteArrayOf(iv.size.toByte()) + iv + cipher.doFinal(plain)
    }

    private fun decrypt(blob: ByteArray): ByteArray {
        if (blob.isEmpty()) throw GeneralSecurityException("empty")
        val ivLength = blob[0].toInt() and 0xFF
        if (ivLength < 12 || blob.size <= 1 + ivLength) throw GeneralSecurityException("damaged")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, blob, 1, ivLength))
        return cipher.doFinal(blob, 1 + ivLength, blob.size - 1 - ivLength)
    }

    @Throws(IOException::class)
    private fun writeAtomically(target: File, bytes: ByteArray) {
        val tmp = File(dir, target.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IOException("인증서를 저장하지 못했습니다.")
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "crocodile_inspection_ca_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        fun fingerprint(certificate: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(certificate.encoded).joinToString(":") { "%02X".format(it) }
    }
}
