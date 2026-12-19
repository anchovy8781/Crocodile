package app.crocodile.crocodile_https.engine.inspect

import java.security.SecureRandom
import javax.net.ssl.SSLContext

/**
 * What the relay needs to inspect HTTPS (the beta option). [authority] makes the certificates the app sees,
 * [upstream] decides whether the REAL server is trusted (the platform's normal trust, in the app; tests inject their own),
 * and [store] is where the readable result is kept, in memory only.
 */
class InspectionConfig(
    val authority: CertificateAuthority,
    val upstream: SSLContext,
    val store: InspectionStore,
) {
    /** Turned off when the user switches inspection off while the protection runs: no new connection is inspected then. */
    @Volatile var enabled: Boolean = true

    companion object {
        /** The platform's own trust store and rules: this is what keeps the real server's certificate honestly checked. */
        fun platformUpstream(): SSLContext = SSLContext.getInstance("TLS").apply { init(null, null, SecureRandom()) }
    }
}
