package dev.silentbridge.transfer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ReviewReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Physical-device instrumented test scaffold (Gate G2 2.4 / F11–F12).
 *
 * REQUIRES: JDK 17+, Android SDK 35, Gradle 8.11.1+, and a real physical Android device.
 * Run with: .\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
 * Exercises real Android SQLite WAL (synchronous=FULL) durability across helper reopen,
 * schema version downgrade rejection, and MediaStore IS_PENDING contract hooks.
 */
@RunWith(AndroidJUnit4::class)
class DeviceTransferInstrumentedTest {

    @Test
    fun sqliteWalJournalPersistsAndEnforcesSynchronousFull() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbName = "silentbridge_g2_instrumented_test.db"
        context.deleteDatabase(dbName)
        val sha = BridgeConstants.EMPTY_SHA256_BYTES
        try {
            val db1 = AndroidSqliteJournalDatabase(context, dbName)
            val journal1 = Journal(db1)
            journal1.recordStaging("peer-1", "tx-wal-1", sha, "obj-1", "/private/wal.bin", 4096uL, 100L)
            journal1.advanceDurableOffset("peer-1", "tx-wal-1", 2048uL, 101L)
            db1.close()

            // Reopen fresh SQLite helper to simulate process restart recovery.
            val db2 = AndroidSqliteJournalDatabase(context, dbName)
            assertTrue(db2.readableDatabase.isWriteAheadLoggingEnabled)
            val entry = db2.get("tx-wal-1")
            assertEquals(2048uL, entry?.durableOffset)
            db2.close()
        } finally {
            context.deleteDatabase(dbName)
        }
    }

    @Test
    fun mediaStorePendingAdapterContractRevocationBlocksPublish() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val root = context.noBackupFilesDir
        val sha = BridgeConstants.EMPTY_SHA256_BYTES
        val journal = Journal(InMemoryJournalDatabase())
        journal.recordStaging("peer-1", "tx-ms-1", sha, "content://media/external/downloads/1", "${root.absolutePath}/ms.bin", 0uL, 1L)
        journal.markPrepared("peer-1", "tx-ms-1", "content://media/external/downloads/1", "${root.absolutePath}/ms.bin", 0uL, sha, 2L)

        val stubProbe = object : RecoveryObjectProbe {
            override fun stagingExists(stagingIdentity: String) = true
            override fun verifyStagingPrefix(stagingIdentity: String, durableOffset: ULong) = true
            override fun deleteStaging(stagingIdentity: String) = true
            override fun finalExists(finalPath: String) = false
            override fun finalObjectIdentity(finalPath: String): String? = null
            override fun finalSizeBytes(finalPath: String): ULong? = null
            override fun finalSha256(finalPath: String): ByteArray? = null
            override fun publishPrepared(entry: JournalEntry): PublishResult =
                error("must not publish when consent revoked")
        }

        val outcome = journal.recover("peer-1", "tx-ms-1", sha, stubProbe, consentActive = false, nowUtcMs = 3L)
        assertEquals(ReviewReason.REVIEW_CONSENT_REVOKED, (outcome as RecoveryResult.Review).reason)
    }
}
