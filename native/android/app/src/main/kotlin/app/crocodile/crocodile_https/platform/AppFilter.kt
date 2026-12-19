package app.crocodile.crocodile_https.platform

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.settings.AppFilterMode
import app.crocodile.crocodile_https.engine.settings.AppSettings

internal object AppFilter {
    /**
     * Restricts the tunnel to the chosen apps. In "only" mode this app itself is added too, so its own traffic (the
     * self-check, list downloads) takes the same path as the protected apps'; in "exclude" mode it is never excluded.
     * Returns the number of apps the tunnel covers explicitly (0 = every app).
     */
    fun apply(builder: VpnService.Builder, settings: AppSettings, ownPackage: String): Int {
        val packages = settings.effectiveApps.filter { it != ownPackage }
        var count = 0
        when (settings.appFilterMode) {
            AppFilterMode.ALL -> return 0
            AppFilterMode.EXCLUDE -> for (p in packages) {
                if (tryAdd(p) { builder.addDisallowedApplication(p) }) count++
            }
            AppFilterMode.ONLY -> {
                for (p in packages) if (tryAdd(p) { builder.addAllowedApplication(p) }) count++
                if (count > 0) builder.addAllowedApplication(ownPackage)
            }
        }
        return count
    }

    private inline fun tryAdd(pkg: String, add: () -> Unit): Boolean = try {
        add()
        true
    } catch (e: PackageManager.NameNotFoundException) {
        EngineLog.warn("app filter: a selected app is no longer installed")
        false
    } catch (e: IllegalArgumentException) {
        EngineLog.warn("app filter: an app entry was refused")
        false
    }
}

/** The apps the user can pick from: everything with a launcher icon (this needs no special package-visibility permission). */
internal object InstalledApps {
    fun list(context: Context): List<Map<String, Any?>> {
        val pm = context.packageManager
        val own = context.packageName
        val query = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val found = pm.queryIntentActivities(query, 0)
        return found.mapNotNull { info ->
            val ai = info.activityInfo ?: return@mapNotNull null
            if (ai.packageName == own) return@mapNotNull null
            mapOf(
                "package" to ai.packageName,
                "label" to (info.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: ai.packageName),
                "system" to ((ai.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0),
            )
        }.distinctBy { it["package"] }.sortedBy { (it["label"] as String).lowercase() }
    }
}
