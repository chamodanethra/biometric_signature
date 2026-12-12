package com.visionflutter.biometric_signature

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// Keystore and app files are shared by all Flutter engines in the process.
// Hold the same suspending lock across check, prompt, use and rollback. This
// also makes deleteAll and background-engine calls atomic with respect to
// individual aliases. Never block the main thread waiting for another engine.
// simplePrompt takes it too: an activity's prompts share one androidx view
// model, so a second prompt would take over the first one's result. Holding
// the lock across a prompt relies on BiometricPromptHelper.authenticate always
// answering, even when the activity is in the background or destroyed.
internal object KeyLifecycle {
    private val lock = Mutex()

    suspend fun <T> exclusive(operation: suspend () -> T): T = lock.withLock { operation() }
}

internal fun CoroutineScope.launchKeyOperation(operation: suspend () -> Unit) =
    launch { KeyLifecycle.exclusive(operation) }
