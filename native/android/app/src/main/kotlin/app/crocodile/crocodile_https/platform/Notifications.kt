package app.crocodile.crocodile_https.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import app.crocodile.crocodile_https.MainActivity
import app.crocodile.crocodile_https.R

internal object Notifications {
    private const val CHANNEL_STATUS = "protection_status"
    private const val CHANNEL_ALERT = "protection_alert"
    const val ID_STATUS = 1001
    private const val ID_ALERT = 1002

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_STATUS, "보호 상태", NotificationManager.IMPORTANCE_LOW).apply {
                description = "DNS 보호가 켜져 있는 동안 표시됩니다."
                setShowBadge(false)
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERT, "보호 중단 알림", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "보호가 예기치 않게 중단되었을 때 알려 줍니다."
            },
        )
    }

    fun status(context: Context, text: String): Notification {
        val stop = PendingIntent.getService(
            context,
            1,
            Intent(context, CrocodileVpnService::class.java).setAction(ProtectionHub.ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val action = Notification.Action.Builder(
            Icon.createWithResource(context, R.drawable.ic_stat_crocodile),
            "연결 해제",
            stop,
        ).build()
        return Notification.Builder(context, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_stat_crocodile)
            .setContentTitle("Crocodile HTTPS")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setContentIntent(openApp(context))
            .addAction(action)
            .build()
    }

    fun updateStatus(context: Context, text: String) {
        context.getSystemService(NotificationManager::class.java).notify(ID_STATUS, status(context, text))
    }

    /** Shown when protection stops without the user asking for it, because DNS is then unprotected. */
    fun alert(context: Context, text: String, title: String = "DNS 보호가 중단되었습니다") {
        val n = Notification.Builder(context, CHANNEL_ALERT)
            .setSmallIcon(R.drawable.ic_stat_crocodile)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .build()
        context.getSystemService(NotificationManager::class.java).notify(ID_ALERT, n)
    }

    fun clearAlert(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(ID_ALERT)
    }

    private fun openApp(context: Context): PendingIntent = PendingIntent.getActivity(
        context,
        0,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
}
