# SilentBridge Android Release Notes Template (Gate G7)

> **Status:** Template only — no release APK has been built, signed, or published.

## 1. Tested Compatibility Matrix
Record **only** physically verified combinations. Leave unmeasured cells `UNTESTED`.

| API / OS | ABI | Device Class | Storage Path | TLS Version | G1–G3 | G4 | G5 | G6 | Status |
|---|---|---|---|---|---|---|---|---|---|
| API 24 (Android 7.0) | armeabi-v7a / arm64-v8a | UNTESTED | `APP_PRIVATE` | TLS 1.2 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |
| API 28 (Android 9) | arm64-v8a | UNTESTED | `APP_PRIVATE` | TLS 1.2 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |
| API 29 (Android 10) | arm64-v8a | UNTESTED | `MEDIA_STORE_PENDING` | TLS 1.3 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |
| API 31–33 | arm64-v8a | UNTESTED | `MEDIA_STORE_PENDING` | TLS 1.3 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |
| API 34 (UIDT) | arm64-v8a | UNTESTED | `MEDIA_STORE_PENDING` | TLS 1.3 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |
| API 35–37 | arm64-v8a | UNTESTED | `MEDIA_STORE_PENDING` | TLS 1.3 | UNTESTED | UNTESTED | UNTESTED | UNTESTED | UNTESTED |

## 2. Signature Continuity & Checksums
- Release signing reads strictly from environment variables (`SILENTBRIDGE_KEYSTORE_PATH`, `SILENTBRIDGE_KEYSTORE_PASSWORD`, `SILENTBRIDGE_KEY_ALIAS`, `SILENTBRIDGE_KEY_PASSWORD`). Never commit keys or passwords.
- Verify update signature continuity before distributing:
  ```powershell
  apksigner verify --print-certs SilentBridge-release.apk
  Get-FileHash -Algorithm SHA256 SilentBridge-release.apk
  ```
- Include third-party dependency license notices (AndroidX Core/AppCompat/Activity, Kotlin stdlib, Coroutines).

## 3. Rollback & Downgrade Policy
- **Do NOT downgrade** across an incompatible SQLite journal schema (`AndroidSqliteJournalDatabase.onDowngrade` fails closed by design).
- Prefer a signed forward-fix update when Android blocks version downgrade.
- Before uninstalling, use the in-app Export action for any files held in `APP_PRIVATE` storage (uninstall removes app-private files with no OS callback).
