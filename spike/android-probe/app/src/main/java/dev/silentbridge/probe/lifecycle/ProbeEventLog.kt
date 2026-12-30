package dev.silentbridge.probe.lifecycle

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Thread-safe G0 probe event log stored only in app-private storage (no personal paths/secrets).
 */
class ProbeEventLog(context: Context) {
    private val logFile = File(context.filesDir, "probe_events.log")
    private val entries = CopyOnWriteArrayList<String>()
    private val formatter = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    @Synchronized
    fun record(tag: String, message: String) {
        val ts = formatter.get()?.format(Date()) ?: System.currentTimeMillis().toString()
        val line = "[$ts][$tag] $message"
        entries.add(line)
        while (entries.size > MAX_MEMORY_LINES) {
            entries.removeAt(0)
        }
        runCatching {
            logFile.appendText("$line\n", Charsets.UTF_8)
        }
    }

    fun recentText(maxLines: Int = 80): String {
        val snapshot = entries.toList()
        val start = (snapshot.size - maxLines).coerceAtLeast(0)
        return snapshot.subList(start, snapshot.size).joinToString("\n")
    }

    @Synchronized
    fun clear() {
        entries.clear()
        runCatching { logFile.delete() }
    }

    companion object {
        private const val MAX_MEMORY_LINES = 200
    }
}
