# Hardened R8 / ProGuard rules for eNotesMgr Android

# Preserve metadata required by kotlinx.serialization, Room, JNA, and reflection
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod

# JNA & native JNI methods (required by Lazysodium JNI bridge)
-dontwarn java.awt.**
-dontwarn javax.swing.**
-dontwarn com.sun.jna.**
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * extends com.sun.jna.Union { *; }
-keepclassmembers class * {
    native <methods>;
}

# Lazysodium (libsodium bindings)
-keep class com.goterl.lazysodium.** { *; }
-keep interface com.goterl.lazysodium.** { *; }
-dontwarn com.goterl.lazysodium.**

# kotlinx.serialization (all app packages: data.model, core.deaddrop, core.backup, core.lockout, autofill, etc.)
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.ddastoor.enotesmgr.**$$serializer { *; }
-keepclassmembers class com.ddastoor.enotesmgr.** {
    *** Companion;
}
-keepclasseswithmembers class com.ddastoor.enotesmgr.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep class * implements kotlinx.serialization.KSerializer {
    public static ** INSTANCE;
    *;
}
-keep class kotlinx.serialization.** { *; }

# Room v2 database, entities, DAOs & migrations
-keep class androidx.room.** { *; }
-keep class * extends androidx.room.RoomDatabase { *; }
-keep @androidx.room.Entity class * { *; }
-keep @androidx.room.Dao class * { *; }
-keep class com.ddastoor.enotesmgr.data.local.*Dao* { *; }
-keep class * extends androidx.room.migration.Migration { *; }
-dontwarn androidx.room.paging.**
-dontwarn androidx.lifecycle.LiveData

# OkHttp, Okio & optional compile-only annotations
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn org.codehaus.mojo.animal_sniffer.*
-dontwarn de.robv.android.xposed.**

# FileProvider (secure internal file sharing & export)
-keep class androidx.core.content.FileProvider { *; }

# Wave 4 Native AutofillService & Inline Keyboard Suggestions
-keep class * extends android.service.autofill.AutofillService { *; }
-keep class com.ddastoor.enotesmgr.autofill.** { *; }
-keep class androidx.autofill.** { *; }
-dontwarn androidx.autofill.**

# Google Play Services Auth
-keep class com.google.android.gms.auth.** { *; }
-keep class com.google.android.gms.common.** { *; }
-dontwarn com.google.android.gms.**

# Phase 6 Wave C: WorkManager workers, Quick Settings tiles & pure-Java ZXing QR decoder
-keep class * extends androidx.work.ListenableWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class com.ddastoor.enotesmgr.worker.** { *; }
-keep class * extends android.service.quicksettings.TileService { *; }
-keep class com.ddastoor.enotesmgr.tiles.** { *; }
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**

# Phase 6 Wave D: Android 14+ Passkeys CredentialProviderService & Unbundled ML Kit OCR
-keep class * extends androidx.credentials.provider.CredentialProviderService { *; }
-keep class com.ddastoor.enotesmgr.passkeys.ENotesMgrCredentialProviderService { *; }
-keep class com.ddastoor.enotesmgr.passkeys.PasskeyAuthActivity { *; }
-keep class com.ddastoor.enotesmgr.core.passkeys.** { *; }
-keep class androidx.credentials.** { *; }
-dontwarn androidx.credentials.**
-keep class com.google.mlkit.vision.text.** { *; }
-keep class com.google.mlkit.vision.common.** { *; }
-dontwarn com.google.mlkit.**
-dontwarn com.google.android.gms.internal.mlkit_**

# Strip verbose/debug/info logs in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
