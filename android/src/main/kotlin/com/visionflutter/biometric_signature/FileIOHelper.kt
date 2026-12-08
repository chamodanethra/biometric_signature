package com.visionflutter.biometric_signature

import android.content.Context
import java.io.File

class FileIOHelper(private val appContext: Context) {
    fun writeFileAtomic(fileName: String, data: ByteArray) {
        val target = File(appContext.filesDir, fileName)
        val tmp = File(appContext.filesDir, "$fileName.tmp")
        tmp.outputStream().use { it.write(data) }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IllegalStateException("Failed to atomically write $fileName")
        }
    }

    fun readFileIfExists(fileName: String): ByteArray? {
        val file = File(appContext.filesDir, fileName)
        return if (!file.exists()) null else file.readBytes()
    }

    // The no-backup directory holds what only makes sense next to a keystore
    // key. Keystore keys never leave the device, so a file restored from a
    // backup or copied to a new phone would describe a key that isn't there.

    fun writeNoBackupFileAtomic(fileName: String, data: ByteArray) {
        val directory = appContext.noBackupFilesDir
        val target = File(directory, fileName)
        val tmp = File(directory, "$fileName.tmp")
        tmp.outputStream().use { it.write(data) }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IllegalStateException("Failed to atomically write $fileName")
        }
    }

    fun readNoBackupFileIfExists(fileName: String): ByteArray? {
        val file = File(appContext.noBackupFilesDir, fileName)
        return if (!file.exists()) null else file.readBytes()
    }

    /** Deletes [fileName] and what an interrupted write of it left behind. */
    fun deleteNoBackupFile(fileName: String) {
        val directory = appContext.noBackupFilesDir
        File(directory, fileName).delete()
        File(directory, "$fileName.tmp").delete()
    }

    /** Deletes every no-backup file whose name starts with [prefix]. */
    fun deleteNoBackupFilesWithPrefix(prefix: String) {
        appContext.noBackupFilesDir.listFiles()?.forEach { file ->
            if (file.name.startsWith(prefix)) file.delete()
        }
    }
}
