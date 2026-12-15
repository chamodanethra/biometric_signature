package com.visionflutter.biometric_signature_example

import android.app.Activity
import android.content.pm.PackageManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.visionflutter.biometric_signature.BiometricAvailability
import com.visionflutter.biometric_signature.BiometricSignaturePlugin
import com.visionflutter.biometric_signature.BiometricStrength
import com.visionflutter.biometric_signature.BiometricType
import io.flutter.embedding.android.ExclusiveAppComponent
import io.flutter.embedding.engine.FlutterEngine
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BiometricAvailabilityTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @Test
    fun hardwareIsIndependentOfPromptStrengthEnrollmentAndActivity() {
        val pm = instrumentation.targetContext.packageManager
        val expected = mapOf(
            PackageManager.FEATURE_FACE to BiometricType.FACE,
            PackageManager.FEATURE_FINGERPRINT to BiometricType.FINGERPRINT,
            PackageManager.FEATURE_IRIS to BiometricType.IRIS,
        ).filterKeys(pm::hasSystemFeature).values.toSet()

        lateinit var engine: FlutterEngine
        instrumentation.runOnMainSync { engine = FlutterEngine(instrumentation.targetContext) }
        try {
            val background = availability(engine, BiometricStrength.WEAK)
            assertEquals("NO_ACTIVITY", background.reason)
            assertEquals(false, background.canAuthenticate)
            assertEquals(emptyList<BiometricType>(), background.availableBiometrics)
            assertEquals(expected, background.biometricHardware?.toSet())

            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                scenario.onActivity { activity ->
                    engine.activityControlSurface.attachToActivity(
                        object : ExclusiveAppComponent<Activity> {
                            override fun detachFromFlutterEngine() {}
                            override fun getAppComponent(): Activity = activity
                        },
                        activity.lifecycle,
                    )
                }
                try {
                    for (strength in BiometricStrength.values()) {
                        val foreground = availability(engine, strength)
                        assertNotEquals("NO_ACTIVITY", foreground.reason)
                        assertEquals(strength.name, expected, foreground.biometricHardware?.toSet())
                        if (foreground.canAuthenticate == false) {
                            assertEquals(emptyList<BiometricType>(), foreground.availableBiometrics)
                        }
                    }
                } finally {
                    instrumentation.runOnMainSync { engine.activityControlSurface.detachFromActivity() }
                }
            }
        } finally {
            instrumentation.runOnMainSync { engine.destroy() }
        }
    }

    private fun availability(engine: FlutterEngine, strength: BiometricStrength): BiometricAvailability {
        val answer = ArrayBlockingQueue<Result<BiometricAvailability>>(1)
        instrumentation.runOnMainSync {
            val plugin = engine.plugins.get(BiometricSignaturePlugin::class.java) as BiometricSignaturePlugin
            plugin.biometricAuthAvailable(strength) { answer.add(it) }
        }
        return checkNotNull(answer.poll(10, TimeUnit.SECONDS)) { "No availability result" }.getOrThrow()
    }
}
