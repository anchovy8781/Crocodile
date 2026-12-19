package app.crocodile.crocodile_https.engine.settings

enum class AutoConnectAction { START, NEED_PERMISSION, NOTHING }

/** What to do when the phone has booted or the app was updated. Pure logic so it can be tested without Android. */
object AutoConnectPolicy {
    fun decide(autoConnect: Boolean, alreadyRunning: Boolean, permissionGranted: Boolean): AutoConnectAction = when {
        !autoConnect || alreadyRunning -> AutoConnectAction.NOTHING
        permissionGranted -> AutoConnectAction.START
        else -> AutoConnectAction.NEED_PERMISSION // Android needs the user to confirm the VPN once, on screen
    }
}

/** When an imported block list is downloaded again. Only ever for a list the user imported, and only if they opted in. */
object ListUpdatePolicy {
    const val INTERVAL_MS = 24L * 60 * 60 * 1000
    const val RETRY_MS = 60L * 60 * 1000

    fun due(
        autoUpdate: Boolean,
        hasSource: Boolean,
        protectionActive: Boolean,
        importedAtMillis: Long,
        lastAttemptMillis: Long,
        nowMillis: Long,
    ): Boolean {
        if (!autoUpdate || !hasSource || !protectionActive) return false
        if (nowMillis - importedAtMillis < INTERVAL_MS) return false
        // After a failed attempt wait before trying again; a clock that went backwards counts as "just tried".
        return lastAttemptMillis == 0L || nowMillis - lastAttemptMillis >= RETRY_MS && nowMillis >= lastAttemptMillis
    }
}
