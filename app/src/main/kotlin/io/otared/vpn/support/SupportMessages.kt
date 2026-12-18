package io.otared.vpn.support

import android.content.Context
import android.content.Intent
import android.net.Uri
import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.vpn.R

/**
 * v138 — SUPPORT READY MESSAGES (پیام آماده) restored: the v2.9.23(70) topic
 * buttons (Send Logs / Request Traffic / Receive Gift / Add User) were dropped
 * from the (73) rewrite — the strings stayed in resources but nothing used
 * them, and the user lost the ready-made message flow entirely. This class
 * builds each topic's pre-filled, redacted message (metadata + the full
 * diagnostics report for the logs topic) and hands it to the Telegram deep
 * link (t.me/Otaredwp) or the clipboard when Telegram is missing.
 *
 * Nothing is ever sent automatically: the user reviews the text and presses
 * Send themselves (the support_autosend_note string).
 */
object SupportMessages {

    /** The support Telegram handle the deep link opens. */
    const val SUPPORT_TELEGRAM = "Otaredwp"

    /** The four ready-made topics, in the order the (70) screen showed them. */
    enum class Topic(val titleRes: Int, val subtitleRes: Int) {
        SEND_LOGS(R.string.topic_send_logs_title, R.string.topic_send_logs_subtitle),
        REQUEST_TRAFFIC(R.string.topic_request_traffic_title, R.string.topic_request_traffic_subtitle),
        RECEIVE_GIFT(R.string.topic_receive_gift_title, R.string.topic_receive_gift_subtitle),
        ADD_USER(R.string.topic_add_user_title, R.string.topic_add_user_subtitle),
    }

    /**
     * The ready-made message for [topic]: the metadata line, the topic header
     * (from resources, so it follows the app language), the user's optional
     * free-text issue, and — for the logs topic — the full redacted
     * diagnostics report. Always masked by [SupportRedactor].
     */
    fun buildMessage(context: Context, topic: Topic, issue: String): String = buildString {
        appendLine(SupportCenter.metadataLine(context))
        appendLine(context.getString(topic.titleRes))
        if (issue.isNotBlank()) appendLine("issue: ${issue.take(300)}")
        if (topic == Topic.SEND_LOGS) {
            appendLine()
            append(ImportDiagnostics.copyForShare())
        }
        appendLine()
        append("user-id: ${UserIdManager.getUserId(context)}")
    }.let { SupportRedactor.mask(it) }

    /**
     * Opens the support chat in Telegram with the message on the clipboard
     * (Telegram intents cannot pre-fill message text). Returns false when no
     * Telegram client can handle the link — the caller then shows the
     * copy-only hint.
     */
    fun openTelegram(context: Context): Boolean {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/$SUPPORT_TELEGRAM")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching { context.startActivity(intent) }.isSuccess
    }
}
