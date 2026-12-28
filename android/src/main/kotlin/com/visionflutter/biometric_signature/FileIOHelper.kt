package com.visionflutter.biometric_signature

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

internal fun safeKeyFilename(name: String): Boolean =
    name.isNotEmpty() &&
        name != "." &&
        name != ".." &&
        '/' !in name &&
        '\\' !in name &&
        name.none { it.code in 0x00..0x1F || it.code in 0x7F..0x9F } &&
        name.toByteArray(Charsets.UTF_8).size <= 255 - ".tmp".length

private const val ZERO_WIPE_CHUNK_BYTES = 4096

internal fun File.wipeAndDeleteIfPresent() {
    if (!exists()) return
    if (isFile) {
        runCatching {
            val remaining0 = length()
            RandomAccessFile(this, "rw").use { raf ->
                val zeros = ByteArray(ZERO_WIPE_CHUNK_BYTES)
                var remaining = remaining0
                while (remaining > 0) {
                    val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                    raf.write(zeros, 0, toWrite)
                    remaining -= toWrite
                }
                raf.fd.sync()
            }
        }
    }
    deleteIfPresent()
}

internal fun File.deleteIfPresent() {
    if (exists() && !delete() && exists()) throw IOException("Could not delete stored key material")
}

private fun resolveSafeFile(directory: File, fileName: String): File {
    require(safeKeyFilename(fileName)) { "Invalid stored key filename" }
    val base = directory.canonicalFile
    val candidate = File(base, fileName)
    require(candidate.canonicalFile.parentFile == base) { "Invalid stored key path" }
    return candidate
}

private fun resolveSafeTmpFile(directory: File, baseFileName: String): File {
    require(safeKeyFilename(baseFileName)) { "Invalid stored key filename" }
    val base = directory.canonicalFile
    val candidate = File(base, "$baseFileName.tmp")
    require(candidate.canonicalFile.parentFile == base) { "Invalid stored key path" }
    return candidate
}

private fun setOwnerReadWriteOnly(file: File) {
    try {
        Os.chmod(file.path, 0x180) // 0600
    } catch (_: Exception) {
    } catch (_: LinkageError) {
    }
}

class FileIOHelper(private val appContext: Context) {
    fun writeFileAtomic(fileName: String, data: ByteArray) {
        val target = resolveSafeFile(appContext.noBackupFilesDir, fileName)
        target.writeDurably { it.write(data) }
        // Remove any legacy copy in filesDir once the no-backup copy is durable.
        val legacy = resolveSafeFile(appContext.filesDir, fileName)
        if (legacy.exists()) {
            legacy.wipeAndDeleteIfPresent()
        }
        resolveSafeTmpFile(appContext.filesDir, fileName).wipeAndDeleteIfPresent()
    }

    fun readFileIfExists(fileName: String): ByteArray? {
        if (!safeKeyFilename(fileName)) return null
        val noBackup = resolveSafeFile(appContext.noBackupFilesDir, fileName)
        if (noBackup.exists()) return noBackup.readBytes()
        val legacy = resolveSafeFile(appContext.filesDir, fileName)
        return if (!legacy.exists()) null else legacy.readBytes()
    }

    internal fun hasEcFile(fileName: String): Boolean {
        if (!safeKeyFilename(fileName)) return false
        return resolveSafeFile(appContext.noBackupFilesDir, fileName).exists() ||
            resolveSafeFile(appContext.filesDir, fileName).exists()
    }

    internal fun deleteEcFilesForAlias(keyAlias: String?) {
        val names = listOf(
            Constants.ecWrappedFilename(keyAlias),
            Constants.ecPubFilename(keyAlias)
        ).filter(::safeKeyFilename)
        for (dir in listOf(appContext.noBackupFilesDir, appContext.filesDir)) {
            for (name in names) {
                resolveSafeFile(dir, name).wipeAndDeleteIfPresent()
                resolveSafeTmpFile(dir, name).wipeAndDeleteIfPresent()
            }
        }
    }

    internal fun deleteAllEcFiles() {
        for (dir in listOf(appContext.noBackupFilesDir, appContext.filesDir)) {
            val files = dir.listFiles() ?: throw IOException("Could not list EC key files")
            files.forEach { file ->
                if (file.name.startsWith("biometric_ec_wrapped") ||
                    file.name.startsWith("biometric_ec_pub")
                ) {
                    file.wipeAndDeleteIfPresent()
                }
            }
        }
    }

    internal fun stageXWingRecord(fileName: String, record: XWingRecord, createTag: () -> ByteArray) =
        resolveSafeFile(appContext.noBackupFilesDir, fileName).stageXWingRecord(record, createTag = createTag)

    internal fun writeXWingIndex(alias: String?) {
        val data = Constants.biometricKeyAlias(alias).toByteArray(Charsets.UTF_8)
        require(data.size <= MAX_X_WING_INDEX_BYTES)
        resolveSafeFile(appContext.noBackupFilesDir, xWingIndexFilename(alias)).writeDurably { it.write(data) }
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
    internal fun hasNoBackupFile(fileName: String): Boolean {
        if (!safeKeyFilename(fileName)) return false
        return try {
            Os.lstat(resolveSafeFile(appContext.noBackupFilesDir, fileName).path)
            true
        } catch (e: ErrnoException) {
            if (e.errno != OsConstants.ENOENT) throw e
            false
        }
    }

    internal fun readXWingFile(fileName: String): ByteArray {
        val file = resolveSafeFile(appContext.noBackupFilesDir, fileName)
        return file.inputStream().use { stream ->
            val length = stream.channel.size()
            if (length > XWingRecord.ENCODED_BYTES + X_WING_TAG_BYTES) return ByteArray(0)
            val bytes = ByteArray(length.toInt())
            java.io.DataInputStream(stream).readFully(bytes)
            bytes
        }
    }

    internal fun deleteNoBackupFile(fileName: String, includeTemporary: Boolean = true) {
        if (!safeKeyFilename(fileName)) return
        val directory = appContext.noBackupFilesDir
        resolveSafeFile(directory, fileName).deleteIfPresent()
        if (includeTemporary) {
            resolveSafeTmpFile(directory, fileName).deleteIfPresent()
        }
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
    val directory = parentFile ?: throw IOException("Missing key storage directory")
    if (exists() && !isFile) throw IOException("Invalid key storage file location")
    val tmp = File(directory, "$name.tmp")
    tmp.deleteIfPresent()
    try {
        RandomAccessFile(tmp, "rw").use { file ->
            setOwnerReadWriteOnly(tmp)
            file.setLength(0)
            write(file)
            file.fd.sync()
        }
        if (!tmp.renameTo(this)) throw IOException("Could not commit stored key file")
        setOwnerReadWriteOnly(this)
        syncDirectory(directory)
    } finally {
        tmp.delete()
    }
}

private fun syncXWingDirectory(directory: File) {
    if (!directory.isDirectory) throw IOException("Missing key storage directory")
    val descriptor = Os.open(directory.path, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(descriptor)
    } finally {
        Os.close(descriptor)
    }
}
