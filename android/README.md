# Relay Android Client (`android/`) — Gate G1

Native Kotlin Android client (`applicationId = dev.silentbridge`, `minSdk = 24`, `compileSdk = 35`, `targetSdk = 35`).

## Versions & Build Root
- **AGP:** `8.8.0`
- **Kotlin:** `2.1.0` (JVM target `17`)
- **Gradle:** `8.11.1` (configured in `gradle/wrapper/gradle-wrapper.properties`)
- **Backup & Cleartext:** `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, explicit API 24–30 `backup_rules.xml` and API 31+ `data_extraction_rules.xml` excluding all domains.

## Build and test
Run the included wrapper from the repository root with JDK 17 and Android SDK 35. The last command requires a connected test device.

```powershell
.\android\gradlew.bat -p .\android :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
.\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
```

## Protobuf Binding Swap-In Hook
G1 ships a self-contained, bounded `proto3` wire codec (`dev.silentbridge.protocol.ProtoCodec`) with **zero** external runtime dependency so `silentbridge.v1` matches `../proto/bridge.proto` verbatim offline. When `protoc` and `protobuf-gradle-plugin` are enabled later:
1. Uncomment `id("com.google.protobuf")` in `app/build.gradle.kts`.
2. Add `protobuf-javalite` to `dependencies` and configure `sourceSets.main.proto` to include `../proto`.
3. Swap `EnvelopeWireAdapter` in `ProtoCodec.kt` to delegate to `dev.silentbridge.proto.v1.Envelope.parseFrom` / `toByteArray()` while keeping `FrameCodec`, `Negotiation`, and `ChunkMath` unchanged.

## Physical device testing

See the [verified results](../README.md#what-works-today) and [round-trip instructions](../docs/setup-and-release.md#relay-round-trip-on-a-physical-phone). The device runner exercises the transfer components with test approvals. Pairing through the Android screen is still disabled.
