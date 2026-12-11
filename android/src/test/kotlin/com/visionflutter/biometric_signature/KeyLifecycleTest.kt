package com.visionflutter.biometric_signature

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Test

class KeyLifecycleTest {
    @Test(timeout = 5000)
    fun `a second engine waits until cancelled creation finishes rollback`() = runBlocking {
        val events = mutableListOf<String>()
        val started = CompletableDeferred<Unit>()
        val first = CoroutineScope(Dispatchers.Unconfined).launchKeyOperation {
            try {
                events += "create"
                started.complete(Unit)
                CompletableDeferred<Unit>().await()
            } finally {
                withContext(NonCancellable) { events += "rollback" }
            }
        }
        started.await()
        val second = CoroutineScope(Dispatchers.Unconfined).launchKeyOperation { events += "delete" }
        assertEquals(listOf("create"), events)
        first.cancelAndJoin()
        second.join()
        assertEquals(listOf("create", "rollback", "delete"), events)
    }
}
