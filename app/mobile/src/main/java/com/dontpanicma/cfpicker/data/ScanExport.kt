package com.dontpanicma.cfpicker.data

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Writes the scan output in the format the Termux script uses, so the files can
 * be handed to `resend_saved.py` / the GAS relay unchanged:
 *
 * - `picker_results.json` — summary + every result with latency, exit IP, error;
 * - `stage3_payload.json` — only the strict E2E PASS rows (ip/transport/latency).
 *
 * On Android 10+ the copy lands in the public Downloads folder through
 * MediaStore, so no storage permission is needed.
 */
object ScanExport {

    fun save(context: Context, summary: ScanSummary, results: List<ScanResult>): String {
        val detail = detailJson(summary, results).toString(2)
        val payload = payloadJson(results).toString(2)
        val location = write(context, "picker_results.json", detail)
        write(context, "stage3_payload.json", payload)
        return location
    }

    private fun detailJson(summary: ScanSummary, results: List<ScanResult>): JSONObject = JSONObject().apply {
        put(
            "summary",
            JSONObject().apply {
                put("target", summary.target)
                put("confirmed", summary.confirmed)
                put("stage1_tested", summary.stage1Tested)
                put("stage1_completed", summary.stage1Tested)
                put("tls_443_pass", summary.tlsPassByPort[443] ?: 0)
                put("tls_2053_pass", summary.tlsPassByPort[2053] ?: 0)
                put("admitted_to_e2e", summary.admitted)
                put("skipped_prefix16", 0)
                put("tls_sni", summary.sni)
                put("tls_timeout_seconds", summary.tlsTimeoutSeconds)
                put("port", summary.port)
                put("started_at", summary.startedAt)
            },
        )
        put("results", JSONArray().apply { results.forEach { put(it.toJson()) } })
    }

    private fun payloadJson(results: List<ScanResult>): JSONObject = JSONObject().apply {
        put(
            "results",
            JSONArray().apply {
                results.filter { it.e2eOk }.forEach { result ->
                    put(
                        JSONObject().apply {
                            put("ip", result.ip)
                            put("transport", result.transport)
                            put("latency_ms", result.latencyMs)
                            put("e2e_ok", true)
                        },
                    )
                }
            },
        )
    }

    private fun write(context: Context, name: String, content: String): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, "application/json")
                put("relative_path", "${Environment.DIRECTORY_DOWNLOADS}/CFPicker")
            }
            val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI
            val resolver = context.contentResolver
            resolver.delete(collection, "${MediaStore.MediaColumns.DISPLAY_NAME} = ? AND relative_path = ?",
                arrayOf(name, "${Environment.DIRECTORY_DOWNLOADS}/CFPicker"))
            val uri = resolver.insert(collection, values)
            if (uri != null) {
                resolver.openOutputStream(uri)?.use { it.write(content.toByteArray()) }
                return "Download/CFPicker/$name"
            }
        }

        val dir = context.getExternalFilesDir(null) ?: File(context.filesDir, "export")
        dir.mkdirs()
        File(dir, name).writeText(content)
        return "${dir.absolutePath}/$name"
    }
}
