# Keep the plugin class registered by Flutter
-keep class com.visionflutter.biometric_signature.BiometricSignaturePlugin { *; }

# Keep Pigeon-generated API interface, data classes, enums, and codec (needed for serialization)
-keep class com.visionflutter.biometric_signature.BiometricSignatureApi { *; }
-keep class com.visionflutter.biometric_signature.FlutterError { *; }
-keep enum com.visionflutter.biometric_signature.* { *; }
-keep class com.visionflutter.biometric_signature.*Result { *; }
-keep class com.visionflutter.biometric_signature.*Config { *; }
-keep class com.visionflutter.biometric_signature.BiometricAvailability { *; }
-keep class com.visionflutter.biometric_signature.KeyInfo { *; }

# The X-Wing native library finds these methods by name.
-keep class com.visionflutter.biometric_signature.XWingNative {
    native <methods>;
}

# Keep class names only (not members) for readable stack traces
-keepnames class com.visionflutter.biometric_signature.**

# Keep reflection targets in androidx.biometric for detecting biometric types
-keep class androidx.biometric.BiometricManager {
    *** getStrings(...);
}
-keep class androidx.biometric.BiometricManager$Strings {
    *** getButtonLabel(...);
    *** getPromptMessage(...);
    *** getSettingButtonLabel(...);
}

# Keep the callbacks that receive fingerprint results on Android 8.1 and older, and on Samsung
# devices with Android 9 for signing and decryption. API 37 no longer contains their parent class,
# FingerprintManager.AuthenticationCallback, so R8 treats them as unused in apps that compile
# against it. androidx.biometric 1.4.0 ships the same rule itself.
-keepclassmembers class androidx.biometric.internal.FingerprintManagerCompat$Api23Impl$1 {
    <methods>;
}
