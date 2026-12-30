package dev.silentbridge.probe.lifecycle

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.FileNotFoundException

/**
 * Inspects an incoming Share URI safely for expired grants, null size, and seekability (G0 0.3, F08).
 * Never logs raw personal filenames or persists untrusted URIs.
 */
object ShareUriInspector {
    enum class Status {
        ACCESSIBLE_SEEKABLE,
        ACCESSIBLE_NON_SEEKABLE_OR_UNKNOWN_SIZE,
        EXPIRED_OR_DENIED,
        MISSING_TARGET,
        ERROR,
    }

    data class InspectionResult(
        val status: Status,
        val scheme: String?,
        val reportedSizeBytes: Long?,
        val statSizeBytes: Long?,
        val hasDisplayName: Boolean,
        val detail: String,
    )

    fun inspect(context: Context, uri: Uri): InspectionResult {
        val resolver = context.contentResolver
        var reportedSize: Long? = null
        var hasName = false

        try {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                            hasName = cursor.getString(nameIdx).isNotEmpty()
                        }
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                            reportedSize = cursor.getLong(sizeIdx)
                        }
                    }
                }
        } catch (e: SecurityException) {
            return InspectionResult(
                status = Status.EXPIRED_OR_DENIED,
                scheme = uri.scheme,
                reportedSizeBytes = null,
                statSizeBytes = null,
                hasDisplayName = false,
                detail = "Grant expired/denied during query: ${e::class.simpleName}",
            )
        } catch (e: FileNotFoundException) {
            return InspectionResult(
                status = Status.MISSING_TARGET,
                scheme = uri.scheme,
                reportedSizeBytes = null,
                statSizeBytes = null,
                hasDisplayName = false,
                detail = "Target missing during query",
            )
        }

        return try {
            val statSize = resolver.openFileDescriptor(uri, "r")?.use { pfd ->
                pfd.statSize
            }
            if (statSize != null && statSize >= 0L) {
                InspectionResult(
                    status = Status.ACCESSIBLE_SEEKABLE,
                    scheme = uri.scheme,
                    reportedSizeBytes = reportedSize,
                    statSizeBytes = statSize,
                    hasDisplayName = hasName,
                    detail = "URI readable; statSize=$statSize, reportedSize=$reportedSize",
                )
            } else {
                InspectionResult(
                    status = Status.ACCESSIBLE_NON_SEEKABLE_OR_UNKNOWN_SIZE,
                    scheme = uri.scheme,
                    reportedSizeBytes = reportedSize,
                    statSizeBytes = statSize,
                    hasDisplayName = hasName,
                    detail = "URI opened without known file size (possible pipe/stream)",
                )
            }
        } catch (e: SecurityException) {
            InspectionResult(
                status = Status.EXPIRED_OR_DENIED,
                scheme = uri.scheme,
                reportedSizeBytes = reportedSize,
                statSizeBytes = null,
                hasDisplayName = hasName,
                detail = "Grant expired/denied on open: ${e::class.simpleName}",
            )
        } catch (_: FileNotFoundException) {
            InspectionResult(
                status = Status.MISSING_TARGET,
                scheme = uri.scheme,
                reportedSizeBytes = reportedSize,
                statSizeBytes = null,
                hasDisplayName = hasName,
                detail = "Target file not found on open",
            )
        } catch (e: Exception) {
            InspectionResult(
                status = Status.ERROR,
                scheme = uri.scheme,
                reportedSizeBytes = reportedSize,
                statSizeBytes = null,
                hasDisplayName = hasName,
                detail = "Open error: ${e::class.simpleName}",
            )
        }
    }
}
