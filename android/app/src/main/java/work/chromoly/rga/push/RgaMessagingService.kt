package work.chromoly.rga.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import work.chromoly.rga.R
import work.chromoly.rga.data.Api
import work.chromoly.rga.sanitizePreview

/**
 * 通知は「何の署名か」と「誰からか」までしか載せない。データ本体・digest・
 * コミットメッセージはサーバから送らない（送られても表示しない）。
 */
class RgaMessagingService : FirebaseMessagingService() {

    override fun onNewToken(token: String) {
        getSharedPreferences("rga", Context.MODE_PRIVATE).edit().putString(KEY_FCM, token).apply()
    }

    override fun onMessageReceived(message: RemoteMessage) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val requestId = message.data["id"].orEmpty()
        val notifId = if (requestId.isEmpty()) message.messageId.hashCode() else requestId.hashCode()

        // 解決した要求は通知を下げる（FCM に取り消し API は無いので合図で来る）。
        if (message.data["op"] == "cancel") {
            runCatching { manager.cancel(notifId) }
            return
        }

        val purpose = sanitizePreview(message.data["purpose"].orEmpty().ifEmpty { "署名要求" })
        val client = sanitizePreview(message.data["clientName"].orEmpty())
        val body = if (client.isEmpty()) "$purpose が届いています" else "$client から $purpose"

        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, "承認待ち", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "署名要求が届いたときの通知"
                },
            )
        }
        val open = android.app.PendingIntent.getActivity(
            this,
            0,
            android.content.Intent(this, work.chromoly.rga.MainActivity::class.java)
                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP),
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification_lock)
            .setContentTitle("Remote GPG Agent")
            .setContentText(body)
            .setContentIntent(open)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(notifId, notification) }

        // 解錠後に走る最初の一覧取得が待たないよう、通知の時点で接続を温める。
        val base = getSharedPreferences("rga", Context.MODE_PRIVATE)
            .getString("server_url", "").orEmpty()
        Api.warmup(base)
    }

    companion object {
        const val CHANNEL = "approvals"
        const val KEY_FCM = "fcm_token"
    }
}
