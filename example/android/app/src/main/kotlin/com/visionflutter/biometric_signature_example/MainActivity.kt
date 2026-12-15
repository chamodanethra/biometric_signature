package com.visionflutter.biometric_signature_example

import android.content.pm.PackageManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        // Explorer diagnostic only. These features include lock-screen-only
        // sensors and say nothing about enrollment or prompt eligibility.
        val pm = applicationContext.packageManager
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "biometric_signature_example/device")
            .setMethodCallHandler { call, result ->
                if (call.method == "biometricHardware") {
                    result.success(buildList {
                        if (pm.hasSystemFeature(PackageManager.FEATURE_FACE)) add("Face")
                        if (pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) add("Fingerprint")
                        if (pm.hasSystemFeature(PackageManager.FEATURE_IRIS)) add("Iris")
                    })
                } else {
                    result.notImplemented()
                }
            }
    }
}
