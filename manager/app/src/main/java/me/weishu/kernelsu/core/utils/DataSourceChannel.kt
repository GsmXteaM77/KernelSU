package me.weishu.kernelsu.core.utils

import okhttp3.OkHttpClient
import okhttp3.Request
import org.apache.commons.io.input.BoundedInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.Channels
import java.nio.channels.ClosedChannelException
import java.nio.channels.FileChannel
import java.nio.channels.NonWritableChannelException
import java.nio.channels.SeekableByteChannel

class DataSourceChannel private constructor(
    private val client: OkHttpClient?,
    private val url: String?,
    private val fileChannel: FileChannel?,
    private val startOffset: Long,
    private val totalSize: Long,
    private val ownsFileChannel: Boolean = true,
) : SeekableByteChannel {

    constructor(client: OkHttpClient, url: String) : this(client, url, null, 0, fetchTotalSize(client, url))

    private var pos = 0L
    private var open = true
    private var cache: ByteArray? = null
    private var cacheStart = -1L

    override fun isOpen(): Boolean = open

    override fun size(): Long = totalSize

    override fun position(): Long = pos

    override fun position(newPosition: Long): DataSourceChannel {
        if (!open) throw ClosedChannelException()
        if (newPosition < 0) throw IllegalArgumentException("Position out of bounds: $newPosition")
        pos = newPosition
        return this
    }

    override fun close() {
        open = false
        cache = null
        // Slices share the parent's file channel; only the owner closes it,
        // so closing a slice cannot break the parent (or vice versa).
        if (ownsFileChannel) fileChannel?.close()
    }

    override fun read(dst: ByteBuffer): Int {
        val bytesRead = read(dst, pos)
        if (bytesRead > 0) pos += bytesRead
        return bytesRead
    }

    fun read(dst: ByteBuffer, position: Long): Int {
        if (!open) throw ClosedChannelException()
        if (position < 0) throw IllegalArgumentException("Position out of bounds: $position")
        if (position >= totalSize) return -1

        val requestSize = dst.remaining()
        if (requestSize == 0) return 0

        if (requestSize > DIRECT_READ_THRESHOLD) {
            return handleLargeRead(dst, position)
        }

        var totalBytesRead = 0
        var currentPos = position
        if (isCacheHit(currentPos, 1)) {
            val bytesFromCache = readFromCache(dst, currentPos)
            totalBytesRead += bytesFromCache
            currentPos += bytesFromCache
        }

        if (dst.hasRemaining() && currentPos < totalSize) {
            loadCache(currentPos, requestSize)
            totalBytesRead += if (isCacheHit(currentPos, dst.remaining())) {
                readFromCache(dst, currentPos)
            } else {
                readDirectly(dst, currentPos)
            }
        }

        return totalBytesRead
    }

    fun slice(offset: Long, sliceSize: Long): DataSourceChannel {
        // Overflow-safe bounds check; never return `this`, because callers
        // close slices with use{} and must not close the parent channel.
        if (offset < 0 || sliceSize <= 0 || offset > totalSize || sliceSize > totalSize - offset) {
            throw IllegalArgumentException("Invalid slice parameters")
        }
        if (startOffset > Long.MAX_VALUE - offset) {
            throw IllegalArgumentException("Invalid slice parameters")
        }
        return DataSourceChannel(
            client, url, fileChannel, startOffset + offset, sliceSize,
            ownsFileChannel = false,
        )
    }

    /**
     * Reads up to [length] bytes at [position] into a fresh array, looping
     * until the request is filled or EOF; a short array means EOF.
     */
    fun readFully(position: Long, length: Long): ByteArray? {
        if (position < 0 || length <= 0 || length > Int.MAX_VALUE) return null
        val buffer = ByteBuffer.allocate(length.toInt())
        var total = 0
        while (buffer.hasRemaining()) {
            val bytesRead = read(buffer, position + total)
            if (bytesRead <= 0) break
            total += bytesRead
        }
        if (total == 0) return null
        buffer.flip()
        val data = ByteArray(total)
        buffer.get(data)
        return data
    }

    fun streamRead(position: Long, length: Long): InputStream {
        if (!open) throw ClosedChannelException()
        if (position < 0 || length < 0 || position > totalSize) {
            throw IllegalArgumentException("Invalid stream range: position=$position length=$length")
        }
        if (startOffset > Long.MAX_VALUE - position) {
            throw IllegalArgumentException("Invalid stream range: position=$position length=$length")
        }
        val readLength = minOf(length, totalSize - position)
        if (readLength == 0L) return java.io.ByteArrayInputStream(ByteArray(0))
        val startPosition = startOffset + position
        val endPosition = startPosition + readLength

        if (fileChannel != null) {
            fileChannel.position(startPosition)
            return BoundedInputStream.builder()
                .setInputStream(Channels.newInputStream(fileChannel))
                .setMaxCount(readLength)
                .setPropagateClose(false)
                .get()
        }

        val httpClient = client ?: throw IOException("No HTTP client for remote channel")
        val httpUrl = url ?: throw IOException("No URL for remote channel")
        val request = Request.Builder()
            .url(httpUrl)
            .header("Accept-Encoding", "identity")
            .header("Range", "bytes=$startPosition-${endPosition - 1}")
            .build()

        val response = httpClient.newCall(request).execute()
        if (response.code != 206) {
            response.close()
            throw IOException("Unexpected response code ${response.code}")
        }
        // The server must return exactly the range we asked for; anything
        // else would silently shift every subsequent offset.
        val contentRange = response.header("Content-Range")
        val match = contentRange?.let { RANGE_CONTENT_RANGE.matchEntire(it.trim()) }
        val rangeStart = match?.groupValues?.get(1)?.toLongOrNull()
        val rangeEnd = match?.groupValues?.get(2)?.toLongOrNull()
        if (rangeStart != startPosition || rangeEnd != endPosition - 1) {
            response.close()
            throw IOException("Unexpected Content-Range: $contentRange")
        }
        // Bound the body so a server ignoring the range end cannot stream
        // unbounded data into callers; closing it closes the response body.
        return BoundedInputStream.builder()
            .setInputStream(response.body.byteStream())
            .setMaxCount(readLength)
            .setPropagateClose(true)
            .get()
    }

    private fun handleLargeRead(dst: ByteBuffer, position: Long): Int {
        var bytesFromCache = 0
        var currentPos = position
        if (isCacheHit(currentPos, 1)) {
            bytesFromCache = readFromCache(dst, currentPos)
            currentPos += bytesFromCache
        }

        return if (dst.hasRemaining() && currentPos < totalSize) {
            bytesFromCache + readDirectly(dst, currentPos)
        } else {
            bytesFromCache
        }
    }

    private fun loadCache(requestPos: Long, requestSize: Int) {
        val lastCacheEnd = cache?.let { cacheStart + it.size } ?: -1L
        val newCacheSize: Int
        val newCacheStart: Long

        if (requestSize > SEQ_READ_THRESHOLD || lastCacheEnd == requestPos) {
            newCacheSize = SEQ_READ_CACHE_SIZE
            newCacheStart = requestPos
        } else {
            newCacheSize = RANDOM_READ_CACHE_SIZE
            newCacheStart = maxOf(0L, requestPos - newCacheSize / 2)
        }

        loadCacheAt(newCacheStart, newCacheSize)
    }

    private fun loadCacheAt(cacheStart: Long, cacheSize: Int) {
        val maxEnd = minOf(cacheStart + cacheSize, totalSize)
        val start = maxOf(0L, maxEnd - cacheSize)

        if (maxEnd <= start) throw IOException("Failed to fill cache.")
        val buffer = ByteBuffer.allocate((maxEnd - start).toInt())
        val bytesRead = readDirectly(buffer, start)
        if (bytesRead != buffer.capacity()) {
            throw IOException("Failed to fill cache.")
        }

        cache = buffer.array()
        this.cacheStart = start
    }

    private fun isCacheHit(pos: Long, bytesToRead: Int): Boolean {
        val cache = cache ?: return false
        val cacheEnd = cacheStart + cache.size
        val readEnd = minOf(pos + bytesToRead, totalSize)
        return pos >= cacheStart && readEnd <= cacheEnd
    }

    private fun readFromCache(dst: ByteBuffer, position: Long): Int {
        val cache = cache ?: return 0
        val relativePos = position - cacheStart
        val available = minOf(dst.remaining().toLong(), cache.size - relativePos).toInt()
        dst.put(cache, relativePos.toInt(), available)
        return available
    }

    private fun readDirectly(dst: ByteBuffer, position: Long): Int {
        Channels.newChannel(streamRead(position, dst.remaining().toLong())).use { channel ->
            var totalBytesRead = 0
            while (true) {
                val bytesRead = channel.read(dst)
                if (bytesRead <= 0) break
                totalBytesRead += bytesRead
            }
            return totalBytesRead
        }
    }

    override fun write(src: ByteBuffer): Int = throw NonWritableChannelException()

    override fun truncate(size: Long): DataSourceChannel = throw NonWritableChannelException()

    companion object {
        private const val RANDOM_READ_CACHE_SIZE = 16 * 1024
        private const val SEQ_READ_CACHE_SIZE = 1024 * 1024
        private const val SEQ_READ_THRESHOLD = 1024
        private const val DIRECT_READ_THRESHOLD = 512 * 1024
        private val SIZE_CONTENT_RANGE = Regex("bytes 0-0/(\\d+)", RegexOption.IGNORE_CASE)
        private val RANGE_CONTENT_RANGE = Regex("bytes (\\d+)-(\\d+)/(?:\\d+|\\*)", RegexOption.IGNORE_CASE)

        private fun fetchTotalSize(client: OkHttpClient, url: String): Long {
            val request = Request.Builder()
                .url(url)
                .header("Accept-Encoding", "identity")
                .header("Range", "bytes=0-0")
                .build()
            client.newCall(request).execute().use { response ->
                if (response.code != 206) {
                    throw IOException("Expected HTTP 206 for byte range, got ${response.code}")
                }
                val contentRange = response.header("Content-Range")
                    ?: throw IOException("Could not determine file size: missing Content-Range")
                return SIZE_CONTENT_RANGE.matchEntire(contentRange.trim())
                    ?.groupValues?.get(1)?.toLongOrNull()?.takeIf { it > 0 }
                    ?: throw IOException("Invalid Content-Range: $contentRange")
            }
        }
    }
}
