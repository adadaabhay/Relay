# Relay

Relay is a local-first companion app for Android and Windows. The goal is to move files and text directly between your devices, browse folders you choose to share, and use your phone as a mouse or keyboard. No account or cloud storage is planned.

**Development checkpoint.** The transfer engine has completed a 7 GB round trip on physical hardware. Pairing and file transfer through the app screens are still under development.

## What works today

The [device test runner](spike/wifi-test/) connected a Windows PC to an Android 16 phone over a USB debugging tunnel. It supplied the endpoints and test approvals. Relay's pairing and transfer code used mutual TLS 1.3, saved progress to disk, and verified the published files with SHA-256.

| Direction | File size | Time | Effective speed |
|---|---:|---:|---:|
| Windows → Android | 7 GB | 4 min 22 s | 26.7 MB/s |
| Android → Windows | 7 GB | 3 min 53 s | 30.1 MB/s |

The phone's screen was off during the transfer. The returned file matched the original. These are single-run USB measurements. Direct Wi-Fi connections timed out on the test network.

In separate tests, the runner interrupted smaller transfers near 10%, 50% and 90%. After a 60-second pause, each resumed from its last saved checkpoint and returned a matching file.

## Build and test

From the repository root in PowerShell, use the .NET 10 SDK, JDK 17 and Android SDK 35. The Gradle wrappers are included.

```powershell
dotnet test .\windows\SilentBridge.slnx -c Release
.\android\gradlew.bat -p .\android :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

See [setup and verification](docs/setup-and-release.md) for the device tests and release checklist. The Android app requires API 24 or newer. Hardware testing so far covers one Android 16 phone and one Windows PC.

## Repository guide

| Path | Contents |
|---|---|
| [android/](android/) | Kotlin client, Android Keystore integration, SQLite transfer journal and device tests |
| [windows/](windows/) | .NET desktop host, transfer engine and tests |
| [proto/](proto/) and [spec/vectors/](spec/vectors/) | Shared message schema and cross-platform test cases |
| [spike/](spike/) | Standalone storage, networking and lifecycle probes, plus the physical-device test runner |

The app is named **Relay**. The existing Android package `dev.silentbridge`, Windows solution name and protocol identifiers remain stable for compatibility.

## Next steps

1. Verify direct Wi-Fi transfers on a network that allows devices to reach each other.
2. Connect the pairing and transfer screens to the tested components.
3. Verify recovery after a real network outage, process termination and Windows sleep.
