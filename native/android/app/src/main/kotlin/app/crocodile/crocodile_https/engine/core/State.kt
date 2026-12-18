package app.crocodile.crocodile_https.engine.core

import java.io.IOException

enum class EngineState { DISCONNECTED, PREPARING, CONNECTING, ACTIVE, ERROR }

data class EngineStatus(
    val state: EngineState,
    /** Present for [EngineState.ERROR]; a short Korean sentence suitable for the UI. */
    val message: String? = null,
    /** Name of the upstream that proved the path works, for [EngineState.ACTIVE]. */
    val serverName: String? = null,
)

/**
 * Evidence that protection really works. The only way to obtain one is [SelfCheck.run], so the state
 * machine cannot be moved to ACTIVE by calling code that did not pass the checks.
 */
class ActiveProof internal constructor(val serverName: String, val latencyMs: Long)

/** Single source of truth for the VPN state. Everything the UI shows is derived from this. */
class EngineStateMachine {
    private val lock = Any()
    private var status = EngineStatus(EngineState.DISCONNECTED)
    private val listeners = java.util.concurrent.CopyOnWriteArrayList<(EngineStatus) -> Unit>()

    fun current(): EngineStatus = synchronized(lock) { status }

    fun addListener(l: (EngineStatus) -> Unit) { listeners.add(l) }

    fun removeListener(l: (EngineStatus) -> Unit) { listeners.remove(l) }

    private fun allowed(from: EngineState, to: EngineState): Boolean = when (from) {
        EngineState.DISCONNECTED -> to == EngineState.PREPARING || to == EngineState.CONNECTING
        EngineState.PREPARING -> to == EngineState.CONNECTING || to == EngineState.DISCONNECTED || to == EngineState.ERROR
        EngineState.CONNECTING -> to == EngineState.ACTIVE || to == EngineState.ERROR || to == EngineState.DISCONNECTED
        EngineState.ACTIVE -> to == EngineState.DISCONNECTED || to == EngineState.ERROR
        EngineState.ERROR -> to == EngineState.PREPARING || to == EngineState.CONNECTING || to == EngineState.DISCONNECTED
    }

    /** Moves to PREPARING, CONNECTING or DISCONNECTED. Returns false if the transition is not allowed. */
    fun moveTo(to: EngineState): Boolean {
        require(to != EngineState.ACTIVE && to != EngineState.ERROR) { "use activate()/fail()" }
        return set(to, EngineStatus(to))
    }

    /** Only possible from CONNECTING and only with proof from [SelfCheck]. */
    fun activate(proof: ActiveProof): Boolean =
        set(EngineState.ACTIVE, EngineStatus(EngineState.ACTIVE, null, proof.serverName))

    fun fail(message: String): Boolean = set(EngineState.ERROR, EngineStatus(EngineState.ERROR, message))

    private fun set(to: EngineState, next: EngineStatus): Boolean {
        synchronized(lock) {
            if (!allowed(status.state, to)) return false
            status = next
            for (l in listeners) {
                try {
                    l(next)
                } catch (e: RuntimeException) {
                    EngineLog.error("state listener failed", e)
                }
            }
            return true
        }
    }
}

/** Verifies that the operating system really routes DNS through our tunnel. Null means "yes". */
fun interface TunnelVerifier {
    fun verify(): String?
}

/** Verifies that connections made by this device really travel through the relay. Null means "yes". */
fun interface RelayProbe {
    fun probe(): String?
}

sealed class SelfCheckResult {
    class Passed(val proof: ActiveProof) : SelfCheckResult()
    class Failed(val reason: String) : SelfCheckResult()
}

/**
 * The gate in front of "보호 활성화":
 *  1. the operating system must report that DNS goes through our tunnel, and
 *  2. a real query must succeed end to end over an encrypted upstream.
 */
class SelfCheck(private val resolver: DnsResolver, private val verifier: TunnelVerifier) {
    /** Set when the connection bypass is on: a real connection must then also work through the relay. */
    var relayProbe: RelayProbe? = null

    fun run(): SelfCheckResult {
        val tunnelProblem = try {
            verifier.verify()
        } catch (e: RuntimeException) {
            EngineLog.error("tunnel verification crashed", e)
            "VPN 경로를 확인하지 못했습니다."
        }
        if (tunnelProblem != null) return SelfCheckResult.Failed(tunnelProblem)
        return try {
            val p = resolver.probe()
            val relayProblem = relayProbe?.let {
                try {
                    it.probe()
                } catch (e: RuntimeException) {
                    EngineLog.error("relay probe crashed", e)
                    "접속 우회 경로를 확인하지 못했습니다."
                }
            }
            if (relayProblem != null) SelfCheckResult.Failed(relayProblem)
            else SelfCheckResult.Passed(ActiveProof(p.server.name, p.latencyMs))
        } catch (e: IOException) {
            EngineLog.warn("self-check upstream probe failed: ${e.javaClass.simpleName}")
            SelfCheckResult.Failed("암호화된 DNS 서버에 연결하지 못했습니다. 네트워크를 확인해 주세요.")
        }
    }
}
