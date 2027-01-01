package me.weishu.kernelsu.ui.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Response
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resumeWithException

fun isNetworkAvailable(context: Context): Boolean {
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    val network = cm.activeNetwork ?: return false
    val caps = cm.getNetworkCapabilities(network) ?: return false

    val hasTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)

    return hasTransport &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
}

internal const val MAX_JSON_BODY_SIZE = 1024L * 1024
internal const val MAX_RESPONSE_BODY_SIZE = 2L * 1024 * 1024

/**
 * Reads [body] fully but aborts once it exceeds [maxBytes], so a hostile
 * or broken server cannot exhaust memory with an unbounded response.
 * The returned body is backed by the capped bytes.
 */
private fun ResponseBody.capped(maxBytes: Long): ResponseBody {
    val declared = contentLength()
    if (declared > maxBytes) throw IOException("Response body too large: $declared bytes")
    val output = java.io.ByteArrayOutputStream()
    byteStream().use { input ->
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > maxBytes) throw IOException("Response body too large")
            output.write(buffer, 0, read)
        }
    }
    return output.toByteArray().toResponseBody(contentType())
}

internal suspend fun Call.readJson(timeoutMillis: Long? = null): JSONObject =
    readBody(timeoutMillis, MAX_JSON_BODY_SIZE) { JSONObject(it.string()) }

internal suspend fun <T> Call.readBody(
    timeoutMillis: Long? = null,
    maxBytes: Long = MAX_RESPONSE_BODY_SIZE,
    consume: (ResponseBody) -> T,
): T = suspendCancellableCoroutine { continuation ->
    // Async calls start this timeout when OkHttp dispatches them.
    timeoutMillis?.let { timeout().timeout(it, TimeUnit.MILLISECONDS) }
    continuation.invokeOnCancellation { cancel() }
    enqueue(object : Callback {
        override fun onFailure(call: Call, e: IOException) {
            continuation.resumeWithException(e)
        }

        override fun onResponse(call: Call, response: Response) {
            continuation.resumeWith(runCatching {
                response.use {
                    if (!it.isSuccessful) throw IOException("HTTP ${it.code}")
                    consume(it.body.capped(maxBytes))
                }
            })
        }
    })
}
