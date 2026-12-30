package dev.silentbridge.probe.lifecycle

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build

/**
 * Records process stop reasons using ApplicationExitInfo on API 30+ (G0 0.3, F06).
 */
object ExitReasonRecorder {
    data class ExitEntry(
        val reasonCode: Int,
        val reasonLabel: String,
        val timestampMillis: Long,
        val importance: Int,
        val description: String,
    )

    fun readRecentExitReasons(context: Context, maxEntries: Int = 5): List<ExitEntry> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return listOf(
                ExitEntry(
                    reasonCode = -1,
                    reasonLabel = "UNAVAILABLE_BELOW_API_30",
                    timestampMillis = 0L,
                    importance = -1,
                    description = "API ${Build.VERSION.SDK_INT} lacks ApplicationExitInfo",
                )
            )
        }
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        return runCatching {
            am.getHistoricalProcessExitReasons(context.packageName, 0, maxEntries).map { info ->
                ExitEntry(
                    reasonCode = info.reason,
                    reasonLabel = reasonName(info.reason),
                    timestampMillis = info.timestamp,
                    importance = info.importance,
                    description = info.description.orEmpty().take(120),
                )
            }
        }.getOrElse { err ->
            listOf(
                ExitEntry(
                    reasonCode = -2,
                    reasonLabel = "QUERY_ERROR",
                    timestampMillis = System.currentTimeMillis(),
                    importance = -1,
                    description = err::class.simpleName.orEmpty(),
                )
            )
        }
    }

    private fun reasonName(code: Int): String = when (code) {
        ApplicationExitInfo.REASON_EXIT_SELF -> "EXIT_SELF"
        ApplicationExitInfo.REASON_SIGNALED -> "SIGNALED"
        ApplicationExitInfo.REASON_LOW_MEMORY -> "LOW_MEMORY"
        ApplicationExitInfo.REASON_CRASH -> "CRASH"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> "CRASH_NATIVE"
        ApplicationExitInfo.REASON_ANR -> "ANR"
        ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> "INIT_FAILURE"
        ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "PERMISSION_CHANGE"
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "EXCESSIVE_RESOURCE"
        ApplicationExitInfo.REASON_USER_REQUESTED -> "USER_REQUESTED"
        ApplicationExitInfo.REASON_USER_STOPPED -> "USER_STOPPED"
        ApplicationExitInfo.REASON_DEPENDENCY_DIED -> "DEPENDENCY_DIED"
        ApplicationExitInfo.REASON_OTHER -> "OTHER"
        else -> "CODE_$code"
    }
}
