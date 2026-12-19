package app.crocodile.crocodile_https.engine.inspect

import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CertificateAuthorityTest {
    private fun validate(ca: CertificateAuthority, issued: IssuedCertificate, at: Date = Date()) {
        val path = CertificateFactory.getInstance("X.509").generateCertPath(listOf(issued.chain[0]))
        val params = PKIXParameters(setOf(TrustAnchor(ca.certificate, null)))
        params.isRevocationEnabled = false
        params.date = at
        CertPathValidator.getInstance("PKIX").validate(path, params)
    }

    @Test
    fun theCaIsACaThatMaySignSiteCertificatesButNoFurtherCa() {
        val ca = CertificateAuthority.create()
        assertEquals("pathLen 0", 0, ca.certificate.basicConstraints)
        assertTrue("keyCertSign", ca.certificate.keyUsage!![5])
        ca.certificate.verify(ca.certificate.publicKey) // self-signed
        assertTrue(ca.certificate.notAfter.time - System.currentTimeMillis() <= (CertificateAuthority.CA_VALID_DAYS + 1) * 24 * 3600 * 1000)
    }

    @Test
    fun aSiteCertificateChainsToTheCaAndNamesTheSite() {
        val ca = CertificateAuthority.create()
        val issued = ca.issue("www.Example.com")
        validate(ca, issued)
        val leaf = issued.chain[0]
        assertEquals(-1, leaf.basicConstraints)
        assertTrue("digitalSignature", leaf.keyUsage!![0])
        assertEquals(listOf("1.3.6.1.5.5.7.3.1"), leaf.extendedKeyUsage)
        val san = leaf.subjectAlternativeNames.map { it[0] as Int to it[1] as String }
        assertEquals(listOf(2 to "www.example.com"), san)
        assertTrue(leaf.notAfter.time - leaf.notBefore.time < 32L * 24 * 3600 * 1000)
        assertTrue("backdated a little for clock skew", leaf.notBefore.time < System.currentTimeMillis())
    }

    @Test
    fun anotherCaDoesNotValidateIt() {
        val ca = CertificateAuthority.create()
        val other = CertificateAuthority.create()
        try {
            validate(other, ca.issue("a.example.com"))
            fail("a certificate must not validate under a different CA")
        } catch (_: java.security.cert.CertPathValidatorException) {
        }
    }

    @Test
    fun aSiteCertificateIsNotValidAfterItsTime() {
        val ca = CertificateAuthority.create()
        val issued = ca.issue("a.example.com")
        try {
            validate(ca, issued, Date(System.currentTimeMillis() + 40L * 24 * 3600 * 1000))
            fail("expired")
        } catch (_: java.security.cert.CertPathValidatorException) {
        }
    }

    @Test
    fun theSameSiteGetsTheSameCertificateFromTheCache_andOtherSitesGetOthers() {
        val ca = CertificateAuthority.create()
        assertSame(ca.issue("a.example.com"), ca.issue("A.example.com"))
        assertFalse(ca.issue("a.example.com").chain[0] == ca.issue("b.example.com").chain[0])
    }

    @Test
    fun aCertificateNearItsEndIsReplaced() {
        var now = System.currentTimeMillis()
        val ca = CertificateAuthority.create(clock = { now })
        val first = ca.issue("a.example.com")
        now += 29L * 24 * 3600 * 1000 + 3600_000 // less than a day left
        val second = ca.issue("a.example.com")
        assertFalse(first.chain[0] == second.chain[0])
    }

    @Test
    fun theCaSurvivesSavingAndLoading_andTheNewCopySignsValidCertificates() {
        val ca = CertificateAuthority.create()
        val restored = CertificateAuthority.restore(ca.certificateDer, ca.privateKeyPkcs8)
        assertEquals(ca.fingerprintSha256(), restored.fingerprintSha256())
        validate(ca, restored.issue("restored.example.com"))
    }

    @Test
    fun aKeyThatDoesNotBelongToTheCertificateIsRefused() {
        val a = CertificateAuthority.create()
        val b = CertificateAuthority.create()
        try {
            CertificateAuthority.restore(a.certificateDer, b.privateKeyPkcs8)
            fail("mismatched key")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun theExportIsAPemThatTheJdkReadsBack() {
        val ca = CertificateAuthority.create()
        val pem = ca.pem()
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----\n"))
        assertTrue(pem.endsWith("-----END CERTIFICATE-----\n"))
        val back = CertificateFactory.getInstance("X.509").generateCertificate(pem.byteInputStream()) as X509Certificate
        assertEquals(ca.fingerprintSha256(), CertificateAuthority.restore(back.encoded, ca.privateKeyPkcs8).fingerprintSha256())
        assertTrue(ca.fingerprintSha256().matches(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")))
    }

    @Test
    fun onlyPlainDnsNamesAreAccepted() {
        for (ok in listOf("example.com", "a.b.example.co.kr", "xn--abc.example", "my_host.example.com", "a-b.example.org")) {
            assertTrue(ok, CertificateAuthority.validHost(ok))
        }
        for (bad in listOf("", "localhost", "1.2.3.4", "-a.example.com", "a-.example.com", "a..example.com", "한글.example.com",
            "a b.example.com", "a.example.com/", "x".repeat(64) + ".com", ("a.".repeat(130) + "com"), "*.example.com", "a.example.com:443")) {
            assertFalse("'$bad' must be refused", CertificateAuthority.validHost(bad))
        }
        try {
            CertificateAuthority.create().issue("1.2.3.4")
            fail("an address is not a name")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun theDerEncoderHandlesTheTrickyCases() {
        assertNotNull(Der.oid("1.2.840.10045.4.3.2"))
        assertEquals("06 08 2A 86 48 CE 3D 04 03 02", Der.oid("1.2.840.10045.4.3.2").joinToString(" ") { "%02X".format(it) })
        assertEquals("06 03 55 04 03", Der.oid("2.5.4.3").joinToString(" ") { "%02X".format(it) })
        assertEquals(0x7F + 2, Der.tlv(0x04, ByteArray(0x7F)).size) // short form: tag + 1 length byte
        assertEquals(0x81, Der.tlv(0x04, ByteArray(0x80))[1].toInt() and 0xFF) // long form from 128 bytes
        assertEquals(0x82, Der.tlv(0x04, ByteArray(300))[1].toInt() and 0xFF)
    }
}
