package me.weishu.kernelsu.core.tasks

import chromeos_update_engine.UpdateMetadata.DeltaArchiveManifest
import chromeos_update_engine.UpdateMetadata.InstallOperation
import chromeos_update_engine.UpdateMetadata.PartitionUpdate
import me.weishu.kernelsu.core.utils.DataSourceChannel
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

class Payload(private val channel: DataSourceChannel) {
    private val manifest: DeltaArchiveManifest
    private var dataBase = 0L

    init {
        manifest = readPayloadHeader()
    }

    fun extract(
        outputFile: File,
        partitionName: String,
        console: (String) -> Unit,
        logger: (String) -> Unit,
    ) {
        val partition = findPartition(partitionName)
        console("- Found partition ${partition.partitionName}")

        val actualHash = extractPartition(outputFile, partition, console)

        if (!partition.newPartitionInfo.hasHash()) {
            logger("Hash verification skipped")
            return
        }

        fun toHex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

        val expectedHash = partition.newPartitionInfo.hash.toByteArray()
        if (!expectedHash.contentEquals(actualHash)) {
            throw IOException(
                "Hash mismatch, expected ${toHex(expectedHash)}, but got ${toHex(actualHash)}"
            )
        }
        logger("Hash verification passed")
    }

    fun partitionNames(): List<String> = manifest.partitionsList.map { it.partitionName }

    /**
     * Extracts the KMI from the payload's boot partition with minimal reads.
     * A miss means "unknown": the install page asks for a KMI manually and
     * remote downloads pass an explicit --kmi to ksud.
     */
    fun kernelKmi(onProgress: ((String) -> Unit)? = null): String? {
        for (name in BOOT_PARTITION_NAMES) {
            val partition = manifest.partitionsList.find { it.partitionName == name } ?: continue
            kernelKmi(partition, onProgress)?.let { return it }
        }
        return null
    }

    private fun kernelKmi(
        partition: PartitionUpdate,
        onProgress: ((String) -> Unit)? = null,
    ): String? {
        // The banner can sit deep (EFI PE GKI, ~45-55% into the kernel), so
        // probe the middle op first, then fall back to the sequential walk.
        probeKernelMiddle(partition, onProgress)?.let { return it }
        return walkKernelPrefix(partition, onProgress)
    }

    /**
     * Ops map to uncompressed ranges via dst extents, so only the op covering
     * the kernel middle needs to be fetched.
     */
    private fun probeKernelMiddle(
        partition: PartitionUpdate,
        onProgress: ((String) -> Unit)?,
    ): String? {
        val ranges = opRanges(partition) ?: return null
        val firstIndex = ranges.indexOfFirst { it.first == 0L }
        if (firstIndex < 0) return null
        val first = partition.operationsList[firstIndex]
        if (first.dataLength <= 0 || first.getType() !in KMI_OPERATION_TYPES) return null

        // Locate the kernel block from the first op's header.
        val header = channel.readFully(
            operationDataStart(first) ?: return null,
            minOf(first.dataLength, HEADER_PROBE_LIMIT),
        ) ?: return null
        val headerChunk = decodeChunk(header, first.getType()) ?: return null
        val (kernelOffset, kernelSize) = BootKernelVersion.bootKernelBlock(headerChunk) ?: return null
        if (kernelSize <= 0) return null

        val target = kernelOffset.toLong() + kernelSize / 2L
        val middleIndex = ranges.indexOfFirst { it.first <= target && target < it.second }
        if (middleIndex < 0) return null
        val count = partition.operationsCount
        // The banner can sit just left of the middle op boundary; also cover the
        // previous op.
        for (index in middleIndex downTo maxOf(0, middleIndex - 1)) {
            val operation = partition.operationsList[index]
            if (operation.dataLength <= 0 || operation.getType() !in KMI_OPERATION_TYPES) continue
            onProgress?.invoke("- Analyzing boot partition ${index + 1}/$count")
            val data = channel.readFully(
                operationDataStart(operation) ?: continue,
                minOf(operation.dataLength, KMI_PROBE_LIMIT),
            ) ?: return null
            val chunk = decodeChunk(data, operation.getType()) ?: continue
            BootKernelVersion.scanKmi(chunk)?.let { return it }
        }
        return null
    }

    private fun walkKernelPrefix(
        partition: PartitionUpdate,
        onProgress: ((String) -> Unit)?,
    ): String? {
        val prefix = ByteArrayOutputStream()
        var scannedPrefix = 0
        val count = partition.operationsCount
        for ((index, operation) in partition.operationsList.withIndex()) {
            if (onProgress != null && (index % 5 == 0 || index == count - 1)) {
                onProgress("- Analyzing boot partition ${index + 1}/$count")
            }
            if (operation.dataLength <= 0 || operation.dstExtentsCount == 0) continue
            val type = operation.getType()
            if (type !in KMI_OPERATION_TYPES) continue

            val readLength = minOf(operation.dataLength, KMI_PROBE_LIMIT)
            val data = channel.readFully(
                operationDataStart(operation) ?: return null, readLength
            ) ?: return null
            val chunk = decodeChunk(data, type) ?: return null
            prefix.write(chunk)
            BootKernelVersion.parseKmiFromBootData(prefix.toByteArray(), scannedPrefix)
                ?.let { return it }
            scannedPrefix = prefix.size()
            if (prefix.size() >= KMI_PROBE_LIMIT) return null
        }
        return null
    }

    private fun decodeChunk(data: ByteArray, type: InstallOperation.Type): ByteArray? {
        return when (type) {
            InstallOperation.Type.REPLACE -> data
            InstallOperation.Type.REPLACE_BZ, InstallOperation.Type.REPLACE_XZ ->
                decompressPrefix(data, type)

            else -> null
        }
    }

    private fun opRanges(partition: PartitionUpdate): List<Pair<Long, Long>>? {
        var offset = 0L
        val ranges = mutableListOf<Pair<Long, Long>>()
        for (operation in partition.operationsList) {
            var blocks = 0L
            for (extent in operation.dstExtentsList) {
                if (extent.startBlock < 0 || extent.numBlocks < 0) return null
                blocks = try {
                    Math.addExact(blocks, extent.numBlocks)
                } catch (_: ArithmeticException) {
                    return null
                }
            }
            val size = try {
                Math.multiplyExact(blocks, manifest.blockSize)
            } catch (_: ArithmeticException) {
                return null
            }
            val end = try {
                Math.addExact(offset, size)
            } catch (_: ArithmeticException) {
                return null
            }
            ranges.add(offset to end)
            offset = end
        }
        return ranges
    }

    /** Absolute start of an operation's data, or null when out of bounds. */
    private fun operationDataStart(operation: InstallOperation): Long? {
        if (operation.dataOffset < 0 || operation.dataLength < 0) return null
        val start = try {
            Math.addExact(dataBase, operation.dataOffset)
        } catch (_: ArithmeticException) {
            return null
        }
        return if (start <= channel.size()) start else null
    }

    private fun decompressPrefix(data: ByteArray, type: InstallOperation.Type): ByteArray? {
        return try {
            val stream = when (type) {
                InstallOperation.Type.REPLACE_BZ -> BZip2CompressorInputStream(ByteArrayInputStream(data))
                InstallOperation.Type.REPLACE_XZ -> XZCompressorInputStream(ByteArrayInputStream(data))
                else -> return null
            }
            stream.use { decompressPrefix(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun decompressPrefix(input: InputStream): ByteArray? {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        try {
            while (output.size() < KMI_PROBE_LIMIT) {
                val read = input.read(buffer)
                if (read < 0) break
                output.write(buffer, 0, minOf(read, (KMI_PROBE_LIMIT - output.size()).toInt()))
            }
        } catch (_: IOException) {
            // Truncated stream: keep the prefix decompressed so far.
        }
        return if (output.size() > 0) output.toByteArray() else null
    }

    /** Loops until [buffer] is full; a short read is a truncated payload. */
    @Throws(IOException::class)
    private fun readFullyExact(buffer: ByteBuffer) {
        while (buffer.hasRemaining()) {
            if (channel.read(buffer) < 0) {
                throw IOException("Invalid payload: unexpected end of data")
            }
        }
        buffer.flip()
    }

    @Throws(IOException::class)
    private fun readPayloadHeader(): DeltaArchiveManifest {
        val channelSize = channel.size()
        if (channelSize < PAYLOAD_HEADER_SIZE) {
            throw IOException("Invalid payload: file too small")
        }
        val magicBuffer = ByteBuffer.allocate(4)
        readFullyExact(magicBuffer)
        val magic = String(magicBuffer.array())
        if (magic != "CrAU") {
            throw IOException("Invalid payload: invalid magic")
        }

        val versionBuffer = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        readFullyExact(versionBuffer)
        val version = versionBuffer.long
        if (version != 2L) {
            throw IOException("Invalid payload: unsupported version: $version")
        }

        val manifestLenBuffer = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        readFullyExact(manifestLenBuffer)
        val manifestLenLong = manifestLenBuffer.long
        if (manifestLenLong <= 0 || manifestLenLong > MAX_MANIFEST_SIZE ||
            manifestLenLong > channelSize - PAYLOAD_HEADER_SIZE
        ) {
            throw IOException("Invalid payload: manifest length is invalid")
        }
        val manifestLen = manifestLenLong.toInt()

        val manifestSigLenBuffer = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN)
        readFullyExact(manifestSigLenBuffer)
        val manifestSigLen = manifestSigLenBuffer.int
        if (manifestSigLen <= 0 || manifestSigLen > MAX_MANIFEST_SIG_SIZE ||
            manifestSigLen.toLong() > channelSize - PAYLOAD_HEADER_SIZE - manifestLenLong
        ) {
            throw IOException("Invalid payload: manifest signature length is invalid")
        }

        val manifestBuffer = ByteBuffer.allocate(manifestLen)
        readFullyExact(manifestBuffer)
        val manifest = DeltaArchiveManifest.parseFrom(manifestBuffer.array())
        if (manifest.blockSize <= 0 || manifest.blockSize > MAX_BLOCK_SIZE) {
            throw IOException("Invalid payload: block size is invalid")
        }

        dataBase = PAYLOAD_HEADER_SIZE + manifestLenLong + manifestSigLen
        channel.position(dataBase)

        return manifest
    }

    @Throws(IOException::class)
    private fun findPartition(partitionName: String): PartitionUpdate {
        return manifest.partitionsList.find { it.partitionName == partitionName }
            ?: throw IOException("partition $partitionName not found in payload")
    }

    @Throws(IOException::class)
    private fun extractPartition(
        outputFile: File,
        partition: PartitionUpdate,
        console: (String) -> Unit,
    ): ByteArray {
        FileChannel.open(
            outputFile.toPath(),
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
            StandardOpenOption.READ,
            StandardOpenOption.TRUNCATE_EXISTING
        ).use { outChannel ->
            val size = partition.newPartitionInfo.size
            if (size <= 0 || size > MAX_PARTITION_SIZE) {
                throw IOException("Invalid payload: partition size is invalid")
            }
            outChannel.write(ByteBuffer.allocate(1), size - 1)

            val count = partition.operationsCount
            partition.operationsList.forEachIndexed { index, operation ->
                if (index % 5 == 0 || index == count - 1) {
                    console("- Downloading ${index + 1}/$count")
                }
                processOperation(outChannel, operation, size)
            }

            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteBuffer.allocate(1024 * 1024)
            var offset = 0L
            while (offset < size) {
                buffer.clear()
                buffer.limit(minOf(buffer.capacity().toLong(), size - offset).toInt())
                val read = outChannel.read(buffer, offset)
                if (read < 0) throw IOException("Invalid payload: truncated partition image")
                offset += read
                buffer.flip()
                digest.update(buffer)
            }
            return digest.digest()
        }
    }

    /**
     * Writes sequentially across all dst extents of an operation, capping
     * the total at the extents' combined capacity.
     */
    private class ExtentWriter(
        private val outChannel: FileChannel,
        private val extents: List<Pair<Long, Long>>, // (byte offset, byte length)
    ) {
        val capacity: Long = extents.sumOf { it.second }
        var bytesWritten: Long = 0
            private set
        private var extentIndex = 0
        private var offsetInExtent = 0L

        @Throws(IOException::class)
        fun write(source: ByteBuffer) {
            while (source.hasRemaining()) {
                if (extentIndex >= extents.size) {
                    throw IOException("Invalid payload: operation data exceeds dst extents")
                }
                val (extentOffset, extentLength) = extents[extentIndex]
                val chunk = minOf(source.remaining().toLong(), extentLength - offsetInExtent)
                if (chunk <= 0) {
                    extentIndex++
                    offsetInExtent = 0
                    continue
                }
                val slice = source.duplicate()
                slice.limit(slice.position() + chunk.toInt())
                var written = 0L
                while (slice.hasRemaining()) {
                    val n = outChannel.write(slice, extentOffset + offsetInExtent + written)
                    if (n <= 0) throw IOException("Failed to write partition image")
                    written += n
                }
                source.position(source.position() + chunk.toInt())
                offsetInExtent += chunk
                bytesWritten += chunk
                if (offsetInExtent >= extentLength) {
                    extentIndex++
                    offsetInExtent = 0
                }
            }
        }
    }

    @Throws(IOException::class)
    private fun validatedExtents(
        operation: InstallOperation,
        partitionSize: Long,
    ): List<Pair<Long, Long>> {
        if (operation.dstExtentsCount == 0) {
            throw IOException("Invalid payload: operation has no dst extents")
        }
        return operation.dstExtentsList.map { extent ->
            if (extent.startBlock < 0 || extent.numBlocks <= 0) {
                throw IOException("Invalid payload: dst extent is invalid")
            }
            val offset: Long
            val length: Long
            try {
                offset = Math.multiplyExact(extent.startBlock, manifest.blockSize)
                length = Math.multiplyExact(extent.numBlocks, manifest.blockSize)
            } catch (_: ArithmeticException) {
                throw IOException("Invalid payload: dst extent overflows")
            }
            // The final extent may pad past the partition size up to a
            // whole block; anything further is invalid.
            val paddedSize = partitionSize + manifest.blockSize - 1
            if (offset > paddedSize || length > paddedSize - offset) {
                throw IOException("Invalid payload: dst extent exceeds partition size")
            }
            offset to length
        }
    }

    @Throws(IOException::class)
    private fun processOperation(
        outChannel: FileChannel,
        operation: InstallOperation,
        partitionSize: Long,
    ) {
        val dataType = operation.getType()
        val writer = ExtentWriter(outChannel, validatedExtents(operation, partitionSize))
        if (dataType == InstallOperation.Type.ZERO) {
            // The output file is pre-sized, so extents already read as zero.
            return
        }

        if (operation.dataOffset < 0 || operation.dataLength < 0 ||
            operation.dataLength > MAX_OPERATION_DATA_SIZE
        ) {
            throw IOException("Invalid payload: operation data length is invalid")
        }
        val dataStart: Long
        try {
            dataStart = Math.addExact(dataBase, operation.dataOffset)
        } catch (_: ArithmeticException) {
            throw IOException("Invalid payload: operation data offset overflows")
        }
        if (dataStart > channel.size() || operation.dataLength > channel.size() - dataStart) {
            throw IOException("Invalid payload: operation data exceeds payload size")
        }
        val dataBuffer = ByteBuffer.allocate(operation.dataLength.toInt())
        var totalRead = 0
        while (dataBuffer.hasRemaining()) {
            val read = channel.read(dataBuffer, dataStart + totalRead)
            if (read < 0) throw IOException("Invalid payload: truncated operation data")
            totalRead += read
        }
        dataBuffer.flip()

        when (dataType) {
            InstallOperation.Type.REPLACE -> {
                if (dataBuffer.remaining().toLong() > writer.capacity) {
                    throw IOException("Invalid payload: operation data exceeds dst extents")
                }
                writer.write(dataBuffer)
            }

            InstallOperation.Type.REPLACE_BZ, InstallOperation.Type.REPLACE_XZ -> {
                val inputStream = dataBuffer.array().inputStream()
                if (dataType == InstallOperation.Type.REPLACE_BZ) {
                    BZip2CompressorInputStream(inputStream)
                } else {
                    XZCompressorInputStream(inputStream)
                }.use { decompressor ->
                    val bytes = ByteArray(8192)
                    var bytesRead: Int
                    while (decompressor.read(bytes).also { bytesRead = it } != -1) {
                        if (bytesRead > writer.capacity - writer.bytesWritten) {
                            throw IOException(
                                "Invalid payload: decompressed data exceeds dst extents"
                            )
                        }
                        writer.write(ByteBuffer.wrap(bytes, 0, bytesRead))
                    }
                }
            }

            else -> throw IOException("Unsupported operation type: $dataType")
        }
    }

    companion object {
        // KMI comes from the kernel block; init_boot only carries the ramdisk.
        private val BOOT_PARTITION_NAMES = listOf("boot", "vendor_kernel_boot")
        private val KMI_OPERATION_TYPES = setOf(
            InstallOperation.Type.REPLACE,
            InstallOperation.Type.REPLACE_BZ,
            InstallOperation.Type.REPLACE_XZ,
        )
        private const val KMI_PROBE_LIMIT = 24L * 1024 * 1024
        private const val HEADER_PROBE_LIMIT = 64L * 1024
        private const val PAYLOAD_HEADER_SIZE = 24L
        private const val MAX_MANIFEST_SIZE = 64L * 1024 * 1024
        private const val MAX_MANIFEST_SIG_SIZE = 1024 * 1024
        private const val MAX_BLOCK_SIZE = 16L * 1024 * 1024
        private const val MAX_OPERATION_DATA_SIZE = 512L * 1024 * 1024
        private const val MAX_PARTITION_SIZE = 128L * 1024 * 1024 * 1024
    }
}
