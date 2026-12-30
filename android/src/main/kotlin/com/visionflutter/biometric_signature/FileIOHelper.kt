package com.visionflutter.biometric_signature

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest

// Older versions allowed backslashes and non-NUL controls in aliases. These
// are ordinary filename characters on Android. Keep those single-component
// names readable and deletable, but never create new keys with them.
internal fun safeStoredKeyFilename(name: String): Boolean =
    name.isNotEmpty() &&
        name != "." &&
        name != ".." &&
        '/' !in name &&
        '\u0000' !in name &&
        name.toByteArray(Charsets.UTF_8).size <= 255 - ".tmp".length

internal fun safeKeyFilename(name: String): Boolean =
    safeStoredKeyFilename(name) &&
        '\\' !in name &&
        name.none { it.code in 0x00..0x1F || it.code in 0x7F..0x9F }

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

private fun resolveSafeFile(directory: File, fileName: String, temporary: Boolean = false): File {
    require(safeStoredKeyFilename(fileName)) { "Invalid stored key filename" }
    val base = directory.canonicalFile
    val candidate = File(base, if (temporary) "$fileName.tmp" else fileName)
    require(candidate.canonicalFile == candidate) { "Invalid stored key path" }
    return candidate
}

internal fun findEcFile(fileName: String, noBackupDir: File, legacyDir: File): File? {
    if (!safeStoredKeyFilename(fileName)) return null
    return resolveSafeFile(noBackupDir, fileName).takeIf { it.exists() }
        ?: resolveSafeFile(legacyDir, fileName).takeIf { it.exists() }
}

internal fun deleteAllEcFiles(directory: File) {
    val base = directory.canonicalFile
    val files = base.listFiles() ?: throw IOException("Could not list EC key files")
    for (file in files) {
        val name = file.name.removeSuffix(".tmp")
        // Both directories are shared with the app. Restrict deletion to the
        // exact key filename formats and never overwrite a symlink target.
        val managed = name == Constants.ecWrappedFilename(null) || name == Constants.ecPubFilename(null) ||
            (name.startsWith("biometric_ec_wrapped_") && name.endsWith(".bin")) ||
            (name.startsWith("biometric_ec_pub_") && name.endsWith(".der"))
        if (managed && safeStoredKeyFilename(name) && file.isFile && file.canonicalFile == file) {
            file.wipeAndDeleteIfPresent()
        }
    }
}

internal fun deleteAllXWingFiles(directory: File) {
    val base = directory.canonicalFile
    val files = base.listFiles()?.filter {
        isXWingRecordFile(it.name) || isXWingIndexFile(it.name.removeSuffix(".tmp"))
    } ?: throw IOException("Could not list X-Wing records")
    // Delete records before index files so a partial failure remains enumerable.
    // Never overwrite a symlink target.
    val records = files.filter { isXWingRecordFile(it.name) }
    val indexes = files.filter { isXWingIndexFile(it.name.removeSuffix(".tmp")) }
    for (file in records + indexes) {
        if (file.isFile && file.canonicalFile == file) {
            file.wipeAndDeleteIfPresent()
        }
    }
}

private fun setOwnerReadWriteOnly(file: File) {
    try {
        Os.chmod(file.path, 0x180) // 0600
    } catch (_: Exception) {
    } catch (_: LinkageError) {
    }
}

// Before Android 36.1 KeyInfo cannot report setUnlockedDeviceRequired.
// Keep a creation receipt bound to this generation, never just the alias.
// This is local provisioning metadata, not hardware attestation.
internal class UnlockReceipts(private val directory: File) {
    private fun name(alias: String?) = "biometric_unlock.${storedAliasId(alias)}.sha256"

    private fun digest(publicKey: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(publicKey)

    fun record(alias: String?, publicKey: ByteArray, sync: (File) -> Unit = ::syncXWingDirectory) {
        resolveSafeFile(directory, name(alias)).writeDurably(sync) { it.write(digest(publicKey)) }
    }

    fun matches(alias: String?, publicKey: ByteArray): Boolean {
        val file = resolveSafeFile(directory, name(alias))
        if (file.length() != 32L) return false
        return file.inputStream().use { input ->
            val stored = ByteArray(32)
            java.io.DataInputStream(input).readFully(stored)
            stored.contentEquals(digest(publicKey))
        }
    }

    fun delete(alias: String?) {
        resolveSafeFile(directory, name(alias)).wipeAndDeleteIfPresent()
        resolveSafeFile(directory, name(alias), temporary = true).wipeAndDeleteIfPresent()
    }

    fun deleteAll() {
        val pattern = Regex("""biometric_unlock\.[0-9a-f]{64}\.sha256(\.tmp)?""")
        val files = directory.listFiles() ?: throw IOException("Could not list unlock receipts")
        for (file in files) {
            if (pattern.matches(file.name)) {
                resolveSafeFile(directory, file.name).wipeAndDeleteIfPresent()
            }
        }
    }
}

class FileIOHelper(private val appContext: Context) {
    fun writeFileAtomic(fileName: String, data: ByteArray) {
        require(safeKeyFilename(fileName)) { "Invalid stored key filename" }
        val target = resolveSafeFile(appContext.noBackupFilesDir, fileName)
        target.writeDurably { it.write(data) }
        // Remove any legacy copy in filesDir once the no-backup copy is durable.
        val legacy = resolveSafeFile(appContext.filesDir, fileName)
        if (legacy.exists()) {
            legacy.wipeAndDeleteIfPresent()
        }
        resolveSafeFile(appContext.filesDir, fileName, temporary = true).wipeAndDeleteIfPresent()
    }

    fun readFileIfExists(fileName: String): ByteArray? =
        findEcFile(fileName, appContext.noBackupFilesDir, appContext.filesDir)?.readBytes()

    internal fun hasEcFile(fileName: String): Boolean =
        findEcFile(fileName, appContext.noBackupFilesDir, appContext.filesDir) != null

    internal fun deleteEcFilesForAlias(keyAlias: String?) {
        val names = listOf(
            Constants.ecWrappedFilename(keyAlias),
            Constants.ecPubFilename(keyAlias)
        ).filter(::safeStoredKeyFilename)
        for (dir in listOf(appContext.noBackupFilesDir, appContext.filesDir)) {
            for (name in names) {
                resolveSafeFile(dir, name).wipeAndDeleteIfPresent()
                resolveSafeFile(dir, name, temporary = true).wipeAndDeleteIfPresent()
            }
        }
    }

    internal fun deleteAllEcFiles() {
        deleteAllEcFiles(appContext.noBackupFilesDir)
        deleteAllEcFiles(appContext.filesDir)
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
        if (!safeStoredKeyFilename(fileName)) return false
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
        if (!safeStoredKeyFilename(fileName)) return
        val directory = appContext.noBackupFilesDir
        resolveSafeFile(directory, fileName).wipeAndDeleteIfPresent()
        if (includeTemporary) {
            resolveSafeFile(directory, fileName, temporary = true).wipeAndDeleteIfPresent()
        }
    }

    internal fun xWingFiles(): List<File> = appContext.noBackupFilesDir.listFiles()
        ?.filter { isXWingRecordFile(it.name) || isXWingIndexFile(it.name.removeSuffix(".tmp")) }
        ?: throw IOException("Could not list X-Wing records")

    internal fun deleteXWingFiles() {
        deleteAllXWingFiles(appContext.noBackupFilesDir)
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
        runCatching { tmp.wipeAndDeleteIfPresent() }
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
