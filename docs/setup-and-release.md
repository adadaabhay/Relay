# SilentBridge · Environment Setup, Verification & Release Guide

This document lists exact commands to install missing toolchains, run G0–G7 verification, and prepare/rollback a release once authorized. **Do not** run installs, alter firewall/power policy, sign with production keys, or publish without explicit approval.

---

## 1. Toolchain Setup (`uv` vs `winget`)

On the audited host (`Windows 26H2 build 26300.10251`, X64), `PowerShell 5.1.26100.10248`, `Git 2.55.0`, `Python 3.14.6`, `uv 0.13.17`, `winget`, `VS Build Tools 2022 (17.14.47)`, and `Windows Kits 10 (10.0.26100.0)` are already present.

### What `uv` CAN install (Python/protobuf tooling only — run outside sandbox with network)
`uv` manages Python environments only; it **cannot** install `.NET 10 SDK`, `JDK 17`, `Android SDK`, or `Gradle`.

```powershell
# Isolated protobuf validation & descriptor tooling (does not modify global Python)
uvx --from grpcio-tools python -m grpc_tools.protoc --version
uvx --from grpcio-tools python -m grpc_tools.protoc -I .\proto --descriptor_set_out=$env:TEMP\bridge.desc --include_imports .\proto\bridge.proto
```

> **Warning:** A cached `libprotoc 3.13.0` binary inside old PyTorch wheels in `%LOCALAPPDATA%\uv\cache` is too old for `proto3 optional` fields. Do **not** use it for codegen.

### What requires `winget` (run outside sandbox with user approval)

```powershell
winget install --id Microsoft.DotNet.SDK.10 -e
winget install --id EclipseAdoptium.Temurin.17.JDK -e
winget install --id Google.AndroidStudio -e      # Install Android SDK API 35 + build-tools;35.0.0 via SDK Manager
winget install --id Google.PlatformTools -e      # Standalone adb.exe if not using Android Studio SDK path
winget install --id Gradle.Gradle -e             # Used once to bootstrap gradle-wrapper.jar (8.11.1)
winget install --id Google.Protobuf -e           # Standalone protoc.exe (alternative to uvx grpcio-tools)
```

After installing JDK 17 + Gradle, generate the committed Gradle wrapper JAR/scripts (offline bootstrapping is blocked without Gradle/network):

```powershell
gradle -p .\spike\android-probe wrapper --gradle-version 8.11.1
gradle -p .\android wrapper --gradle-version 8.11.1
```

For future generated bindings in place of the self-contained codecs:
- **Windows (`SilentBridge.Core`):** wire `Grpc.Tools` NuGet (or `protoc --csharp_out`) into `SilentBridge.Core.csproj` and swap the adapter inside `Protocol/ProtoCodec.cs`.
- **Android (`:app`):** wire `com.google.protobuf` Gradle plugin (or `protoc --java_out`/`--kotlin_out`) into `android/app/build.gradle.kts` and swap the adapter inside `protocol/ProtoCodec.kt`.

---

## 2. Verification Commands (Run from Repository Root)

### Pure-Python Contract & Recovery Vector Checks (works today, zero SDKs needed)

```powershell
python .\spec\vectors\verify_vectors.py
python .\spec\vectors\verify_recovery.py
```

### Gate G0 Probes

```powershell
# Run outside sandbox to observe IPGlobalProperties listener table & netsh advfirewall rules directly
.\spike\win-probe.ps1 -RedactNames

dotnet.exe build .\spike\pc\Bridge.Probe.csproj -c Release
dotnet.exe run --project .\spike\pc\Bridge.Probe.csproj -c Release --no-build -- --self-test
# Interactive PC↔phone lab probe:
dotnet.exe run --project .\spike\pc\Bridge.Probe.csproj -c Release --no-build

.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
# Authorized physical phone ONLY (redact serials when logging evidence):
adb.exe devices -l
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:connectedDebugAndroidTest
.\spike\android-probe\gradlew.bat -p .\spike\android-probe :app:installDebug
```

### Production Workspace (`windows/` and `android/`)

```powershell
dotnet.exe build .\windows\SilentBridge.slnx -c Release
dotnet.exe test .\windows\SilentBridge.slnx -c Release --no-build

.\android\gradlew.bat -p .\android :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
# Physical Android target ONLY:
.\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
```

### Idle, Power & Whole-File Hash Checks

```powershell
powercfg.exe /requests
adb.exe shell dumpsys meminfo dev.silentbridge
adb.exe shell dumpsys batterystats dev.silentbridge
Get-FileHash -Algorithm SHA256 <file-path>
```

Require zero failed tests, zero lint errors, and non-empty discovered test counts. Record the build, device, steps, expected outcome and actual result locally. Redact device serials, SSIDs and personal paths.

---

## 3. Release, Distribution & Rollback Checklist (G7 7.1–7.3)

### Packaging & Signature Continuity
- **Android (`android/`):**
  - Provide signing credentials **only** via environment variables (`SILENTBRIDGE_KEYSTORE_PATH`, etc.) — **never** commit keystores or secrets.
  - Verify `minSdk = 24`, resolved merged manifest permissions (no `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK`, or FCM), bundled ABIs, and R8/ProGuard keep rules for `silentbridge.v1` codecs, manifest components, and SQLite helpers.
  - Confirm **APK update signature continuity** against any previous shipped build and verify current Android developer-verification requirements for each target distribution region.
- **Windows (`windows/SilentBridge.Installer/`):**
  - Install cleanly as a **standard user**; decline optional integrations and confirm core pairing + file transfer still work.
  - Apply Windows code signing only from authorized release infrastructure (never production keys in development runs).
  - Run `Generate-Checksums.ps1` to emit SHA-256 checksums and third-party dependency notices alongside release artifacts.
  - Keep external publication strictly separate and user-authorized.

### Upgrade, Repair & Schema Rollback Rules
- Test upgrading over an existing install holding a **paused/resumable transfer**; confirm SQLite schema migration succeeds, trust/permissions remain intact, and recovery completes without duplicate publication.
- **Never downgrade** across an incompatible SQLite journal schema version. If a regression occurs after an incompatible schema bump or OS downgrade block:
  1. Disable the affected capability flag, close active sessions, and preserve recoverable staging objects.
  2. Ship a forward corrective signed update rather than a blind downgrade.
- Support local repair by re-running the installer without overwriting user-published inbox files or resetting trust unless the user explicitly chooses revocation/reset.

### Android Inbox Lifetime & Export
- Because Android uninstall can happen with no app callback, surface the **inbox lifetime notice** and an explicit **Export** action inside the app (`InboxExportGuide.kt`). Files stored in app-private storage are deleted on uninstall; published MediaStore files remain in user storage.

### Windows Clean Uninstall
- Run the app's uninstall cleanup (`windows/SilentBridge.Installer/Uninstall-CleanupPlan.ps1`, defaults to dry-run `-WhatIf`) and verify:
  - **Removed:** app-owned startup entries, shortcuts, app-owned firewall rule names (if user approved any), trust store, and temporary staging data.
  - **Preserved:** all user-published files.
  - **Reinstall check:** reinstalling starts clean with **no inherited pairing or trust**.

### Workspace Hygiene
- Keep changes uncommitted unless explicitly instructed to commit.
- Keep large test fixtures (1 GiB / 7 GB), secrets, signing material, raw device dumps, and personal paths **outside** the repository.
