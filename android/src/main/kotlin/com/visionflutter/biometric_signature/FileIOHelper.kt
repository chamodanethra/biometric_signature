package com.visionflutter.biometric_signature

import android.content.Context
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
        File(appContext.noBackupFilesDir, fileName).stageXWingRecord(record, createTag)

    internal fun hasNoBackupFile(fileName: String) = File(appContext.noBackupFilesDir, fileName).exists()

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

    internal fun deleteXWingFiles() {
        val files = appContext.noBackupFilesDir.listFiles()
            ?: throw IOException("Could not list X-Wing records")
        files.filter { isXWingRecordFile(it.name) }.forEach { it.deleteIfPresent() }
    }
}

// Reserve space for both the sealed record and its tag *before* changing
// any Keystore entry. The tag depends on the new signer's public key.
internal fun File.stageXWingRecord(record: XWingRecord, createTag: () -> ByteArray) {
    if (exists() && !isFile) throw IOException("Invalid X-Wing record location")
    val tmp = File(parentFile, "$name.tmp")
    tmp.deleteIfPresent()
    try {
        RandomAccessFile(tmp, "rw").use { file ->
            file.setLength(0)
            file.write(record.encode())
            file.write(ByteArray(X_WING_TAG_BYTES))
            file.fd.sync()
            val tag = createTag()
            check(tag.size == X_WING_TAG_BYTES)
            file.seek(XWingRecord.ENCODED_BYTES.toLong())
            file.write(tag)
            file.fd.sync()
        }
        if (!tmp.renameTo(this)) throw IOException("Could not commit X-Wing record")
    } finally {
        tmp.delete()
    }
}
