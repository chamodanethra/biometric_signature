package com.visionflutter.biometric_signature

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// Keystore and app files are shared by all Flutter engines in the process.
// Hold the same suspending lock across check, prompt, use and rollback. This
// also makes deleteAll and background-engine calls atomic with respect to
// individual aliases. Never block the main thread waiting for another engine.
internal object KeyLifecycle {
    private val lock = Mutex()

    suspend fun <T> exclusive(operation: suspend () -> T): T = lock.withLock { operation() }
}

internal fun CoroutineScope.launchKeyOperation(operation: suspend () -> Unit) =
    launch { KeyLifecycle.exclusive(operation) }
