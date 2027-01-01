package me.weishu.kernelsu.ui.screen.executemoduleaction

import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.weishu.kernelsu.R
import me.weishu.kernelsu.data.repository.ModuleRepositoryImpl
import me.weishu.kernelsu.ui.util.runModuleAction
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val MAX_LOG_CHARS = 512 * 1024

/** Appends keeping only the last [MAX_LOG_CHARS] characters. */
private fun appendCappedLog(log: StringBuilder, text: String) {
    synchronized(log) {
        log.append(text)
        if (log.length > MAX_LOG_CHARS) {
            log.delete(0, log.length - MAX_LOG_CHARS)
        }
    }
}

private fun String.capLogTail(): String =
    if (length > MAX_LOG_CHARS) substring(length - MAX_LOG_CHARS) else this

@Composable
fun ExecuteModuleActionEffect(
    moduleId: String,
    text: String,
    logContent: StringBuilder,
    fromShortcut: Boolean,
    onTextUpdate: (String) -> Unit,
    onComplete: () -> Unit = {},
    onExit: () -> Unit
) {
    val context = LocalContext.current
    val noModule = stringResource(R.string.no_such_module)
    val moduleUnavailable = stringResource(R.string.module_unavailable)
    val moduleActionSuccess = stringResource(R.string.module_action_success)

    LaunchedEffect(Unit) {
        if (text.isNotEmpty()) {
            return@LaunchedEffect
        }
        val repo = ModuleRepositoryImpl()
        val modules = repo.getModules().getOrDefault(emptyList())
        val moduleInfo = modules.find { info -> info.id == moduleId }
        if (moduleInfo == null) {
            Toast.makeText(context, noModule.format(moduleId), Toast.LENGTH_SHORT).show()
            onExit()
            return@LaunchedEffect
        }
        if (!moduleInfo.hasActionScript) {
            onExit()
            return@LaunchedEffect
        }
        if (!moduleInfo.enabled || moduleInfo.update || moduleInfo.remove) {
            Toast.makeText(context, moduleUnavailable.format(moduleInfo.name), Toast.LENGTH_SHORT).show()
            onExit()
            return@LaunchedEffect
        }
        var actionResult: Boolean
        var currentText = text
        val mainHandler = Handler(Looper.getMainLooper())
        withContext(Dispatchers.IO) {
            runModuleAction(
                moduleId = moduleId,
                onStdout = {
                    val tempText = "$it\n"
                    if (tempText.startsWith("[H[J")) { // clear command
                        currentText = tempText.substring(6)
                    } else {
                        currentText = (currentText + tempText).capLogTail()
                    }
                    mainHandler.post {
                        onTextUpdate(currentText)
                    }
                    appendCappedLog(logContent, "$it\n")
                },
                onStderr = {
                    appendCappedLog(logContent, "$it\n")
                }
            ).let {
                actionResult = it
            }
        }
        if (actionResult && fromShortcut) {
            Toast.makeText(
                context,
                moduleActionSuccess,
                Toast.LENGTH_SHORT
            ).show()
        }
        onComplete()
    }
}

fun saveLog(
    logContent: StringBuilder,
    scope: CoroutineScope,
    fileNamePrefix: String = "KernelSU_module_action_log",
    showMessage: (String) -> Unit
): () -> Unit {
    return {
        scope.launch {
            try {
                val format = SimpleDateFormat("yyyy-MM-dd-HH-mm-ss", Locale.getDefault())
                val date = format.format(Date())
                val file = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "${fileNamePrefix}_${date}.log"
                )
                val snapshot = synchronized(logContent) {
                    logContent.toString().capLogTail()
                }
                withContext(Dispatchers.IO) { file.writeText(snapshot) }
                showMessage("Log saved to ${file.absolutePath}")
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                showMessage("Failed to save log: ${e.message}")
            }
        }
    }
}
