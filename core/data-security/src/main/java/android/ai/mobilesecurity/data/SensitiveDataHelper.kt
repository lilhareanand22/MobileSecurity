package android.ai.mobilesecurity.data

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.view.WindowManager

/**
 * Utilities for minimizing exposure of PII and confidential data in UI,
 * screenshots/Recents, logs, and the system clipboard.
 */
object SensitiveDataHelper {

    /**
     * Enables or disables [WindowManager.LayoutParams.FLAG_SECURE] on [activity]'s window.
     * When enabled, Android blocks screenshots, screen recording, and hides the app's
     * preview thumbnail in the Recent Apps switcher.
     */
    fun setScreenCaptureBlocked(activity: Activity, blocked: Boolean) {
        if (blocked) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun isScreenCaptureBlocked(activity: Activity): Boolean {
        return (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
    }

    /**
     * Copies a sensitive value to the system clipboard and marks it with
     * [ClipDescription.EXTRA_IS_SENSITIVE] on Android 13+ (API 33+) so the OS
     * clipboard popup obscures the secret.
     */
    fun copySensitiveToClipboard(
        context: Context,
        label: String,
        secretValue: String
    ): String {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, secretValue)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            clipboard.setPrimaryClip(clip)
            return "Copied with EXTRA_IS_SENSITIVE=true (OS clipboard preview hidden)."
        }
        clipboard.setPrimaryClip(clip)
        return "Copied to clipboard (API < 33; OS sensitivity flag not supported)."
    }
}

/**
 * Masks Personally Identifiable Information (PII) for safe UI display and logging.
 */
object PiiMasker {

    fun maskEmail(email: String): String {
        val trimmed = email.trim()
        val atIndex = trimmed.indexOf('@')
        if (atIndex <= 0) return "***"
        val local = trimmed.substring(0, atIndex)
        val domain = trimmed.substring(atIndex)
        return when {
            local.length == 1 -> "*$domain"
            local.length == 2 -> "${local.first()}*$domain"
            else -> "${local.first()}${"*".repeat(local.length - 2)}${local.last()}$domain"
        }
    }

    fun maskPhone(phone: String): String {
        val digits = phone.filter { it.isDigit() }
        if (digits.length <= 4) return "*".repeat(digits.length.coerceAtLeast(4))
        return "*".repeat(digits.length - 4) + digits.takeLast(4)
    }

    fun maskCardNumber(cardNumber: String): String {
        val digits = cardNumber.filter { it.isDigit() }
        if (digits.length <= 4) return "****"
        return "**** **** **** ${digits.takeLast(4)}"
    }
}
