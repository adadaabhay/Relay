package dev.silentbridge.probe

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import dev.silentbridge.probe.core.DeterministicGenerator
import dev.silentbridge.probe.lifecycle.ExitReasonRecorder
import dev.silentbridge.probe.lifecycle.NetworkTracker
import dev.silentbridge.probe.lifecycle.ProbeEventLog
import dev.silentbridge.probe.lifecycle.ShareUriInspector
import dev.silentbridge.probe.lifecycle.TransferProbeService
import dev.silentbridge.probe.storage.StorageProbeRunner
import dev.silentbridge.probe.tls.EphemeralIdentity
import dev.silentbridge.probe.tls.TlsProbeTransport
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Minimal G0 probe UI exposing stable resource IDs for Send, Accept, Stop, and Verify actions.
 */
class MainActivity : AppCompatActivity() {
    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var eventLog: ProbeEventLog
    private lateinit var networkTracker: NetworkTracker
    private lateinit var storageRunner: StorageProbeRunner

    private lateinit var statusText: TextView
    private lateinit var localFingerprintText: TextView
    private lateinit var logText: TextView
    private lateinit var hostInput: EditText
    private lateinit var portInput: EditText
    private lateinit var expectedFingerprintInput: EditText
    private lateinit var storagePathSpinner: Spinner

    private var localIdentity: EphemeralIdentity.IdentityMaterial? = null

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        eventLog.record("PERM", "POST_NOTIFICATIONS granted=$granted")
        refreshLog()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        eventLog = ProbeEventLog(this)
        storageRunner = StorageProbeRunner(this)
        networkTracker = NetworkTracker(this) { snap ->
            runOnUiThread {
                statusText.text = getString(R.string.status_network_fmt, snap.summary)
            }
        }

        statusText = findViewById(R.id.status_text)
        localFingerprintText = findViewById(R.id.local_fingerprint_text)
        logText = findViewById(R.id.log_text)
        hostInput = findViewById(R.id.host_input)
        portInput = findViewById(R.id.port_input)
        expectedFingerprintInput = findViewById(R.id.expected_fingerprint_input)
        storagePathSpinner = findViewById(R.id.storage_path_spinner)

        storagePathSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            StorageProbeRunner.StoragePath.entries.map { it.name },
        )

        findViewById<Button>(R.id.btn_send).setOnClickListener { onSendClicked() }
        findViewById<Button>(R.id.btn_accept).setOnClickListener { onAcceptClicked() }
        findViewById<Button>(R.id.btn_stop).setOnClickListener { onStopClicked() }
        findViewById<Button>(R.id.btn_verify).setOnClickListener { onVerifyStorageClicked() }
        findViewById<Button>(R.id.btn_test_cancel).setOnClickListener { onCancelTestClicked() }
        findViewById<Button>(R.id.btn_test_denied).setOnClickListener { onDeniedTestClicked() }
        findViewById<Button>(R.id.btn_show_exit_info).setOnClickListener { onShowExitInfoClicked() }

        initLocalIdentity()
        handleIncomingShareIntent(intent)
        refreshLog()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingShareIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        networkTracker.start()
    }

    override fun onStop() {
        networkTracker.stop()
        super.onStop()
    }

    override fun onDestroy() {
        uiScope.cancel()
        super.onDestroy()
    }

    private fun initLocalIdentity() {
        uiScope.launch(Dispatchers.IO) {
            val result = runCatching { EphemeralIdentity.loadOrCreate() }
            withContext(Dispatchers.Main) {
                result.onSuccess { id ->
                    localIdentity = id
                    localFingerprintText.text = getString(
                        R.string.local_fp_fmt,
                        id.hardwareBackingSummary,
                        id.fingerprintHex,
                    )
                    eventLog.record("TLS", "Identity ready backing=${id.hardwareBackingSummary}")
                }.onFailure { err ->
                    localFingerprintText.text = "Keystore error: ${err::class.simpleName}"
                    eventLog.record("TLS", "Identity error: ${err::class.simpleName}: ${err.message}")
                }
                refreshLog()
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun onSendClicked() {
        requestNotificationPermissionIfNeeded()
        // Start paced foreground service for G0 0.3 lifecycle checks.
        ContextCompat.startForegroundService(this, TransferProbeService.sendStartIntent(this, isSend = true))
        eventLog.record("UI", "Send clicked: started foreground service")
        val host = hostInput.text.toString().trim()
        val port = portInput.text.toString().trim().toIntOrNull()
        val expectedFp = expectedFingerprintInput.text.toString().trim()
        val id = localIdentity
        if (host.isNotEmpty() && port != null && id != null) {
            statusText.text = "Running TLS client exchange to $host:$port..."
            uiScope.launch(Dispatchers.IO) {
                val tlsResult = TlsProbeTransport.runClientExchange(
                    identity = id,
                    host = host,
                    port = port,
                    expectedPeerFingerprintHex = expectedFp.ifBlank { null },
                    bindNetwork = networkTracker.latestNetwork,
                )
                withContext(Dispatchers.Main) {
                    eventLog.record("TLS", formatTlsResult(tlsResult))
                    statusText.text = "TLS ${tlsResult.role}: ${if (tlsResult.passed) "PASS" else "FAIL"} (${tlsResult.negotiatedProtocol ?: "none"})"
                    refreshLog()
                }
            }
        } else {
            statusText.text = "Lifecycle simulation started. Enter host, port and fingerprint for a TLS exchange."
        }
        refreshLog()
    }

    private fun onAcceptClicked() {
        requestNotificationPermissionIfNeeded()
        ContextCompat.startForegroundService(this, TransferProbeService.sendStartIntent(this, isSend = false))
        eventLog.record("UI", "Accept clicked: started foreground service")
        val port = portInput.text.toString().trim().toIntOrNull() ?: 0
        val expectedFp = expectedFingerprintInput.text.toString().trim()
        val id = localIdentity
        if (id != null) {
            uiScope.launch(Dispatchers.IO) {
                val tlsResult = TlsProbeTransport.runSingleServerExchange(
                    identity = id,
                    port = port,
                    expectedPeerFingerprintHex = expectedFp.ifBlank { null },
                    onListening = { actualPort ->
                        runOnUiThread {
                            statusText.text = "TLS server listening on port $actualPort..."
                            eventLog.record("TLS", "Server listening port=$actualPort")
                            refreshLog()
                        }
                    },
                )
                withContext(Dispatchers.Main) {
                    eventLog.record("TLS", formatTlsResult(tlsResult))
                    statusText.text = "TLS ${tlsResult.role}: ${if (tlsResult.passed) "PASS" else "FAIL"} (${tlsResult.negotiatedProtocol ?: "none"})"
                    refreshLog()
                }
            }
        }
        refreshLog()
    }

    private fun onStopClicked() {
        startService(TransferProbeService.stopIntent(this))
        statusText.text = "Stop requested for the lifecycle simulation"
        eventLog.record("UI", "Stop clicked")
        refreshLog()
    }

    private fun onVerifyStorageClicked() {
        val selectedName = storagePathSpinner.selectedItem?.toString()
        val path = StorageProbeRunner.StoragePath.entries.firstOrNull { it.name == selectedName }
            ?: StorageProbeRunner.StoragePath.APP_PRIVATE
        statusText.text = "Running 1 GiB storage probe ($path)..."
        eventLog.record("STORE", "Starting 1 GiB probe path=$path")
        refreshLog()

        uiScope.launch(Dispatchers.IO) {
            val report = storageRunner.runWriteCheckpointPublish(
                storagePath = path,
                totalBytes = DeterministicGenerator.G0_FILE_SIZE_BYTES,
                onProgress = { offset, total, phase ->
                    if (offset % (64L * 1024L * 1024L) == 0L || offset == total) {
                        runOnUiThread {
                            statusText.text = "$phase: ${offset / (1024 * 1024)} / ${total / (1024 * 1024)} MiB"
                        }
                    }
                },
            )
            withContext(Dispatchers.Main) {
                eventLog.record("STORE", formatStorageReport(report))
                statusText.text = "Storage ${report.outcome} (${report.storagePath}, untracked=${report.untrackedStagingCount})"
                refreshLog()
            }
        }
    }

    private fun onCancelTestClicked() {
        uiScope.launch(Dispatchers.IO) {
            val report = storageRunner.runCancelTest()
            withContext(Dispatchers.Main) {
                eventLog.record("STORE", formatStorageReport(report))
                statusText.text = "Cancel test: ${report.outcome} (untracked=${report.untrackedStagingCount})"
                refreshLog()
            }
        }
    }

    private fun onDeniedTestClicked() {
        uiScope.launch(Dispatchers.IO) {
            val report = storageRunner.runDeniedDestinationTest()
            withContext(Dispatchers.Main) {
                eventLog.record("STORE", formatStorageReport(report))
                statusText.text = "Denied dest test: ${report.outcome} (state=${report.finalState})"
                refreshLog()
            }
        }
    }

    private fun onShowExitInfoClicked() {
        val entries = ExitReasonRecorder.readRecentExitReasons(this)
        entries.forEach { e ->
            eventLog.record("EXIT", "reason=${e.reasonLabel}(${e.reasonCode}) imp=${e.importance} ts=${e.timestampMillis}")
        }
        statusText.text = "Recorded ${entries.size} exit reason entries"
        refreshLog()
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        val uri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        } ?: intent.data
        if (uri == null) {
            eventLog.record("SHARE", "ACTION_SEND received with null URI")
            return
        }
        val inspection = ShareUriInspector.inspect(this, uri)
        eventLog.record(
            "SHARE",
            "status=${inspection.status} scheme=${inspection.scheme} size=${inspection.reportedSizeBytes} stat=${inspection.statSizeBytes}",
        )
        statusText.text = "Share URI: ${inspection.status}"
        refreshLog()
    }

    private fun formatStorageReport(r: StorageProbeRunner.StorageProbeReport): String =
        "${r.testName} ${r.outcome} state=${r.finalState} bytes=${r.publishedBytes}/${r.requestedBytes} " +
            "chk=${r.checkpointOffsetBytes} hashOk=${r.hashMatched} untracked=${r.untrackedStagingCount} " +
            "writeMs=${r.writeNanos / 1_000_000} flushMs=${r.flushNanos / 1_000_000} " +
            "hashMs=${r.hashNanos / 1_000_000} pubMs=${r.publishNanos / 1_000_000} detail=${r.detail}"

    private fun formatTlsResult(r: TlsProbeTransport.TlsProbeResult): String =
        "${r.role} pass=${r.passed} proto=${r.negotiatedProtocol} cipher=${r.cipherSuite} " +
            "backing=${r.localHardwareBacking} sent=${r.sentBytes} recv=${r.receivedBytes} " +
            "ms=${r.elapsedMillis} detail=${r.detail}"

    private fun refreshLog() {
        logText.text = eventLog.recentText()
    }
}
