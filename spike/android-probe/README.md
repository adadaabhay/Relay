# SilentBridge Android G0 Probe (`dev.silentbridge.probe`)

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

## Environment Status / Missing Wrapper Files

At scaffold time, no JDK, Android SDK, Gradle installation, Android Studio, or `adb.exe` was present on this host (only leftover `~/.android` emulator metadata exists). Therefore:

- `gradle/wrapper/gradle-wrapper.jar`, `gradlew`, and `gradlew.bat` are intentionally **not** fabricated offline. Only `gradle/wrapper/gradle-wrapper.properties` (targeting Gradle 8.11.1) is included.
- Once JDK 17+, Android SDK (platform 35 + build-tools), and Gradle 8.11+ are installed, bootstrap the official wrapper and run:

```powershell
gradle -p .\spike\android-probe wrapper --gradle-version 8.11.1
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
# Run ONLY when a real authorized physical Android phone is connected:
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:connectedDebugAndroidTest
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:installDebug
```

## Stable UI Resource IDs

- `dev.silentbridge.probe:id/btn_send` — Send (starts paced FGS + TLS client if host/port/fingerprint set)
- `dev.silentbridge.probe:id/btn_accept` — Accept (starts paced FGS + TLS server listener)
- `dev.silentbridge.probe:id/btn_stop` — Stop (explicit stop; `START_NOT_STICKY`, no auto-restart)
- `dev.silentbridge.probe:id/btn_verify` — Verify (1 GiB storage probe on selected storage path)
- `dev.silentbridge.probe:id/btn_test_cancel`, `btn_test_denied`, `btn_show_exit_info`
- `dev.silentbridge.probe:id/host_input`, `port_input`, `expected_fingerprint_input`, `storage_path_spinner`, `local_fingerprint_text`, `status_text`, `log_text`
