package com.visionflutter.biometric_signature

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

internal fun safeKeyFilename(name: String): Boolean =
    name.isNotEmpty() && name != "." && name != ".." && '/' !in name && '\u0000' !in name &&
        name.toByteArray(Charsets.UTF_8).size <= 255 - ".tmp".length

internal fun File.deleteIfPresent() {
    if (exists() && !delete() && exists()) throw IOException("Could not delete stored key material")
}

class FileIOHelper(private val appContext: Context) {
    fun writeFileAtomic(fileName: String, data: ByteArray) {
        require(safeKeyFilename(fileName))
        val target = File(appContext.filesDir, fileName)
        val tmp = File(appContext.filesDir, "$fileName.tmp")
        tmp.outputStream().use { it.write(data) }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IllegalStateException("Failed to atomically write $fileName")
        }
    }

    fun readFileIfExists(fileName: String): ByteArray? {
        if (!safeKeyFilename(fileName)) return null
        val file = File(appContext.filesDir, fileName)
        return if (!file.exists()) null else file.readBytes()
    }

    internal fun stageXWingRecord(fileName: String, record: XWingRecord, createTag: () -> ByteArray) =
        File(appContext.noBackupFilesDir, fileName).stageXWingRecord(record, createTag = createTag)

    internal fun writeXWingIndex(alias: String?) {
        val data = Constants.biometricKeyAlias(alias).toByteArray(Charsets.UTF_8)
        require(data.size <= MAX_X_WING_INDEX_BYTES)
        File(appContext.noBackupFilesDir, xWingIndexFilename(alias)).writeDurably { it.write(data) }
    }

    // Early v2 builds didn't store reversible names. An optional index
    // update must never prevent using or deleting an existing pair.
    internal fun backfillXWingIndex(alias: String?, hasMaterial: () -> Boolean = { true }) {
        try {
            if (!hasNoBackupFile(xWingIndexFilename(alias)) && hasMaterial()) writeXWingIndex(alias)
        } catch (_: Exception) {
            // Retry on a later lookup.
        }
    }

    // File.exists() also returns false on an I/O error. Only a missing
    // directory entry permits retrying an interrupted legacy migration.
    internal fun hasNoBackupFile(fileName: String): Boolean = try {
        Os.lstat(File(appContext.noBackupFilesDir, fileName).path)
        true
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.ENOENT) throw e
        false
    }

    internal fun readXWingFile(fileName: String): ByteArray {
        val file = File(appContext.noBackupFilesDir, fileName)
        return file.inputStream().use { stream ->
            val length = stream.channel.size()
            if (length > XWingRecord.ENCODED_BYTES + X_WING_TAG_BYTES) return ByteArray(0)
            val bytes = ByteArray(length.toInt())
            java.io.DataInputStream(stream).readFully(bytes)
            bytes
        }
    }

    internal fun deleteNoBackupFile(fileName: String, includeTemporary: Boolean = true) {
        val directory = appContext.noBackupFilesDir
        File(directory, fileName).deleteIfPresent()
        if (includeTemporary) File(directory, "$fileName.tmp").deleteIfPresent()
    }

    internal fun xWingFiles(): List<File> = appContext.noBackupFilesDir.listFiles()
        ?.filter { isXWingRecordFile(it.name) || isXWingIndexFile(it.name.removeSuffix(".tmp")) }
        ?: throw IOException("Could not list X-Wing records")

    internal fun deleteXWingFiles() {
        val files = xWingFiles()
        files.filter { isXWingRecordFile(it.name) }.forEach { it.deleteIfPresent() }
        files.filter { isXWingIndexFile(it.name.removeSuffix(".tmp")) }.forEach { it.deleteIfPresent() }
    }
}

// Reserve space for both the sealed record and its tag *before* changing
// any Keystore entry. The tag depends on the new signer's public key.
internal fun File.stageXWingRecord(
    record: XWingRecord,
    syncDirectory: (File) -> Unit = ::syncXWingDirectory,
    createTag: () -> ByteArray
) = writeDurably(syncDirectory) { file ->
    file.write(record.encode())
    file.write(ByteArray(X_WING_TAG_BYTES))
    file.fd.sync()
    val tag = createTag()
    check(tag.size == X_WING_TAG_BYTES)
    file.seek(XWingRecord.ENCODED_BYTES.toLong())
    file.write(tag)
}

// Sync both the file and the rename before importing its corresponding
// Keystore entry. A directory sync error must abort that import.
private fun File.writeDurably(
    syncDirectory: (File) -> Unit = ::syncXWingDirectory,
    write: (RandomAccessFile) -> Unit
) {
    val directory = parentFile ?: throw IOException("Missing X-Wing directory")
    if (exists() && !isFile) throw IOException("Invalid X-Wing file location")
    val tmp = File(directory, "$name.tmp")
    tmp.deleteIfPresent()
    try {
        RandomAccessFile(tmp, "rw").use { file ->
            file.setLength(0)
            write(file)
            file.fd.sync()
        }
        if (!tmp.renameTo(this)) throw IOException("Could not commit X-Wing file")
        syncDirectory(directory)
    } finally {
        tmp.delete()
    }
}

private fun syncXWingDirectory(directory: File) {
    val descriptor = Os.open(directory.path, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(descriptor)
    } finally {
        Os.close(descriptor)
    }
}
