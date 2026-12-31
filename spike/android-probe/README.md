# Relay Android G0 Probe (`dev.silentbridge.probe`)

The foreground service simulates progress for lifecycle tests. Only the separate TLS exchange measures network transfer. Stop ends the simulation.

Standalone Android project for checking storage, network connectivity and transfer behavior.

## Modules

- `core/` (pure JVM Kotlin, unit-testable without Android SDK/device):
  - `DeterministicGenerator`: 64-bit position-dependent SplitMix64 generator (`1,073,741,824` B storage probe, `1,048,576` B TLS fixture).
  - `Sha256Helper`: independent streaming SHA-256 + constant-time hex comparison.
  - `CheckpointMath`: 64-bit chunking, beyond-halfway checkpoint, and resume validation (no 32-bit overflow, handles 0-byte and 7 GB+).
  - `StagingStateMachine`: explicit lifecycle state machine enforcing idempotent cancel before `PREPARED`, `REVIEW` at/after `PREPARED`, and untracked staging checks.
  - `ProtocolFraming`: length-prefixed framing with pre-allocation cap (`4 MiB`), handling fragmentation and coalescing.
  - `IdentityPinning`: SHA-256 X.509 DER fingerprint verification rejecting missing certs, missing pins, invalid dates, and mismatches.
- `storage/StorageProbeRunner`: `APP_PRIVATE` (same-volume rename) and `MEDIA_STORE_PENDING` (API 29+ `IS_PENDING`) paths with preflight space check, checkpoint beyond halfway, close/reopen, independent SHA-256 readback, separate write/flush/hash/publish timings, cancel test, denied-destination test, and zero-untracked-staging verification.
- `lifecycle/`: `TransferProbeService` (`START_NOT_STICKY`, `dataSync` FGS, API 35 `onTimeout`), `NetworkTracker` (distinguishes validated Wi-Fi, local-only Wi-Fi without internet, and cellular), `ExitReasonRecorder` (`ApplicationExitInfo` on API 30+), `ShareUriInspector` (expired Share URI / unknown size detection), `ProbeEventLog`.
- `tls/`: `EphemeralIdentity` (`AndroidKeyStore` EC P-256 with generic `CN=SilentBridgeProbe` subject and backing reporting without requiring StrongBox) and `TlsProbeTransport` (mutual TLS via platform `SSLContext`, TLS 1.3 preferred with TLS 1.2 compat for API 24–28, explicit post-handshake peer check, 1 MiB bidirectional fixture exchange).

## Physical phone checks

Run from the project root with JDK 17, Android SDK 35, platform tools and one authorized USB phone. Use a fresh probe installation if its disposable key predates the TLS signing fix.

```powershell
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest :app:lintDebug
adb -d install -r -t .\spike\android-probe\app\build\outputs\apk\debug\app-debug.apk
adb -d install -r -t .\spike\android-probe\app\build\outputs\apk\androidTest\debug\app-debug-androidTest.apk
$runner = 'dev.silentbridge.probe.test/androidx.test.runner.AndroidJUnitRunner'
$test = 'dev.silentbridge.probe.TlsInteropInstrumentedTest'
adb -d shell am instrument -w -e notClass "$test#exchangeWithWindowsOverAdb" $runner
```

For a separate 1 MiB exchange each way, copy the phone's `relayPin` from the output. In a second terminal run `dotnet run --project .\spike\pc -c Release -- --tls-accept --bind 127.0.0.1 --port 0 --peer-pin PHONE_PIN` with .NET 10. Use the printed Windows port and certificate fingerprint in the first terminal.

```powershell
$pcPort = Read-Host 'Windows port'
$pcPin = Read-Host 'Windows SHA-256 fingerprint'
$phonePort = adb -d reverse tcp:0 "tcp:$pcPort"
if ($LASTEXITCODE -or $phonePort -notmatch '^\d+$') { throw 'USB tunnel failed' }
try {
    adb -d shell am instrument -w -e class "$test#exchangeWithWindowsOverAdb" -e relayPort $phonePort -e relayPeer $pcPin $runner
} finally {
    adb -d reverse --remove "tcp:$phonePort"
}
```

Require Android `OK (1 test)`, Windows `[PASS]`, both certificates present and each sent hash equal to the other side's received hash. USB bypasses LAN discovery and firewall reachability.

## Stable UI Resource IDs

- `dev.silentbridge.probe:id/btn_send` — Send (starts lifecycle simulation + TLS client if host/port/fingerprint set)
- `dev.silentbridge.probe:id/btn_accept` — Accept (starts lifecycle simulation + TLS server listener)
- `dev.silentbridge.probe:id/btn_stop` — Stop (explicit stop; `START_NOT_STICKY`, no auto-restart)
- `dev.silentbridge.probe:id/btn_verify` — Verify (1 GiB storage probe on selected storage path)
- `dev.silentbridge.probe:id/btn_test_cancel`, `btn_test_denied`, `btn_show_exit_info`
- `dev.silentbridge.probe:id/host_input`, `port_input`, `expected_fingerprint_input`, `storage_path_spinner`, `local_fingerprint_text`, `status_text`, `log_text`
