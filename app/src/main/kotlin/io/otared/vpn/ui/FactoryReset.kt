package io.otared.vpn.ui

import android.content.Context
import io.otared.vpn.engine.EngineLog
import java.io.File

/**
 * Safe-mode factory reset: wipes user state (datastore settings, the secure
 * store, JSON state files and the safe-mode/crash markers) WITHOUT touching
 * the engine/core logs (diagnostics stay available for the next report).
 * The caller recreates the activity afterwards.
 */
fun performFactoryReset(context: Context) {
    runCatching {
        context.getSharedPreferences("otared_secure", Context.MODE_PRIVATE)
            .edit().clear().commit()
        File(context.filesDir, "datastore").deleteRecursively()
        listOf("bootguard-state.txt", "crash-pending.txt", "crash-latest.txt", "session-restore.json")
            .forEach { File(context.filesDir, it).delete() }
        File(context.filesDir, "data").listFiles()?.forEach { if (it.name.endsWith(".json")) it.delete() }
        EngineLog.step(context, "factory-reset: user state wiped")
    }
}
