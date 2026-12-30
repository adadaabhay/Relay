# Keep SilentBridge protocol, session, transfer, sharing, browse, and control models
# safe under R8/ProGuard shrinking when isMinifyEnabled = true for release candidates (G7).
-keep class dev.silentbridge.protocol.** { *; }
-keep class dev.silentbridge.session.** { *; }
-keep class dev.silentbridge.transfer.** { *; }
-keep class dev.silentbridge.share.** { *; }
-keep class dev.silentbridge.browse.** { *; }
-keep class dev.silentbridge.control.** { *; }

# Preserve Android manifest entrypoints and SQLiteOpenHelper subclass constructors.
-keep public class * extends androidx.appcompat.app.AppCompatActivity
-keep public class * extends android.service.quicksettings.TileService
-keep public class * extends android.database.sqlite.SQLiteOpenHelper { *; }
