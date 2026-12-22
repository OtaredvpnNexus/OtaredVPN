package io.otared.vpn.engine

import android.Manifest
import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import io.otared.vpn.R
import io.otared.vpn.ui.MainActivity

/** Central notification helpers with correct permissions for API 24..35. */
object NotificationManagerCompatSafe {

    private const val TRADE_ALERT_ID = 8
    private const val DISCONNECT_WARNING_ID = 9
    private const val UNEXPECTED_DISCONNECT_ID = 10
    private const val VPN_CONFLICT_ID = 11

    /** Shows an accurate VPN conflict notification without guessing external app names. */
    fun vpnConflictNotice(context: Context, kind: VpnConflictDetector.ConflictKind) {
        if (!canNotify(context) || kind == VpnConflictDetector.ConflictKind.NONE) return
        val title = context.getString(
            if (kind == VpnConflictDetector.ConflictKind.EXTERNAL_VPN_ACTIVE) R.string.vpn_conflict_external_title
            else R.string.vpn_conflict_internal_title,
        )
        val body = context.getString(
            if (kind == VpnConflictDetector.ConflictKind.EXTERNAL_VPN_ACTIVE) R.string.vpn_conflict_external_body
            else R.string.vpn_conflict_internal_body,
        )
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(contentIntent(context))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
        notifySafely(context, VPN_CONFLICT_ID, builder.build(), foreground = false)
    }

    /**
     * Fires ONLY when a genuinely predictable scheduled disconnect is 10 seconds away
     * (verified via [io.otared.core.engine.DisconnectWarningPolicy]). Never triggered
     * by an artificial timer.
     */
    fun scheduledDisconnectWarning(context: Context) {
        if (!canNotify(context)) return
        val text = context.getString(R.string.notif_disconnect_warning_10s)
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent(context))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
        notifySafely(context, DISCONNECT_WARNING_ID, builder.build(), foreground = false)
    }

    /** Immediate honest notice when a sudden/external disconnect is detected. */
    fun unexpectedDisconnectNotice(context: Context, cause: String) {
        if (!canNotify(context)) return
        val text = context.getString(R.string.notif_unexpected_disconnect, cause)
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent(context))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
        notifySafely(context, UNEXPECTED_DISCONNECT_ID, builder.build(), foreground = false)
    }

    private fun canNotify(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= 33) {
            if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                return false
            }
        }
        return NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    private fun contentIntent(context: Context): PendingIntent =
        PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun stopIntent(context: Context): PendingIntent =
        PendingIntent.getBroadcast(
            context, 1,
            android.content.Intent(OtaredVpnService.ACTION_STOP).setPackage(context.packageName),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    /** Notification for startForeground — always built, regardless of notification permission. */
    fun buildStatusNotification(context: Context, text: String, connected: Boolean): Notification {
        val title = if (connected) context.getString(R.string.notif_connected) else context.getString(R.string.app_name)
        val builder = NotificationCompat.Builder(context, "vpn")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(contentIntent(context))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
        if (connected) builder.addAction(0, context.getString(R.string.disconnect), stopIntent(context))
        return builder.build()
    }

    fun status(context: Context, text: String, connected: Boolean) {
        if (!canNotify(context)) return
        val title = if (connected) context.getString(R.string.notif_connected) else context.getString(R.string.app_name)
        val builder = NotificationCompat.Builder(context, "vpn")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(contentIntent(context))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
        if (connected) {
            builder.addAction(0, context.getString(R.string.disconnect), stopIntent(context))
        }
        notifySafely(context, OtaredVpnService.NOTIFICATION_ID, builder.build(), foreground = true)
    }

    /**
     * Immediate Trade Mode protection alert (separate id so it never replaces
     * the VPN status notification). Requires the POST_NOTIFICATIONS runtime
     * permission on Android 13+ — canNotify() already gates this.
     */
    fun tradeAlert(context: Context, text: String) {
        if (!canNotify(context)) return
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(context.getString(R.string.tm_title))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent(context))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
        notifySafely(context, TRADE_ALERT_ID, builder.build(), foreground = false)
    }

    /** Called by the engine for auxiliary notifications. */
    fun engineNotification(context: Context, n: io.nekohasekai.libbox.Notification) {
        if (!canNotify(context)) return
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(n.title)
            .setContentText(n.body)
            .setContentIntent(contentIntent(context))
            .setCategory(NotificationCompat.CATEGORY_EVENT)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
        if (n.subtitle.isNotBlank()) builder.setContentInfo(n.subtitle)
        if (n.openURL.isNotBlank()) {
            builder.setContentIntent(
                PendingIntent.getActivity(
                    context, n.typeID,
                    android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(n.openURL)),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            )
        }
        notifySafely(context, n.identifier.hashCode(), builder.build(), foreground = false)
    }

    fun cancelEngine(context: Context, typeID: Int) {
        runCatching { NotificationManagerCompat.from(context).cancel(typeID) }
    }

    fun cancel(context: Context, id: Int) {
        runCatching { NotificationManagerCompat.from(context).cancel(id) }
    }

    fun alert(context: Context, alert: io.otared.vpn.engine.Alert, message: String?) {
        if (!canNotify(context)) return
        val text = when (alert) {
            io.otared.vpn.engine.Alert.EMPTY_CONFIGURATION -> context.getString(R.string.alert_empty_config)
            io.otared.vpn.engine.Alert.START_COMMAND_SERVER -> context.getString(R.string.alert_start_command_server)
            io.otared.vpn.engine.Alert.CREATE_SERVICE -> context.getString(R.string.alert_create_service, message ?: "")
            io.otared.vpn.engine.Alert.START_SERVICE -> context.getString(R.string.alert_start_service, message ?: "")
            io.otared.vpn.engine.Alert.SERVER_UNREACHABLE -> context.getString(R.string.alert_server_unreachable, message ?: "")
            io.otared.vpn.engine.Alert.REQUEST_LOCATION_PERMISSION -> context.getString(R.string.alert_location_permission)
            io.otared.vpn.engine.Alert.REQUEST_VPN_PERMISSION -> context.getString(R.string.alert_vpn_permission)
        }
        val builder = NotificationCompat.Builder(context, "alerts")
            .setSmallIcon(R.drawable.ic_wordmark)
            .setContentTitle(context.getString(R.string.notif_alert))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent(context))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
        notifySafely(context, 9001, builder.build(), foreground = false)
    }

    private fun notifySafely(context: Context, id: Int, notification: Notification, foreground: Boolean) {
        runCatching {
            NotificationManagerCompat.from(context).notify(id, notification)
        }
    }
}
