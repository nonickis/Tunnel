package com.dontpanicma.wap

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Checks one server in the real chain: wap proxy → server → Internet.
 *
 * The check starts its own small core on [Wap.PROBE_PORT], so it runs without
 * the tunnel and does not touch the tunnel's config. The answer comes from the
 * same address lookup the tunnel uses, so a "работает" line means the server
 * really carries traffic through the operator's proxy.
 */
object Probe {

    /** What the screen shows for one profile. */
    data class Outcome(val serverId: String, val ok: Boolean, val text: String)

    suspend fun run(
        context: Context,
        server: Server,
        port: Int = Wap.PROBE_PORT,
        tag: String = "probe",
    ): Outcome = withContext(Dispatchers.IO) {
        knownProblem(server)?.let { return@withContext Outcome(server.id, false, it) }

        // The proxy test costs a moment and only sharpens the message later.
        val proxyOk = Checks.proxyReachable()
        val log = File(context.filesDir, "$tag.log")
        val core = Core(context, port, tag)
        val error = core.startConfig(Wap.probeConfig(log.absolutePath, server, port))
        if (error != null) {
            core.stop()
            return@withContext Outcome(server.id, false, short(error))
        }

        val ip = Checks.exitIp(port, timeoutMs = 12_000)
        core.stop()
        when {
            ip != null -> Outcome(server.id, true, "работает, выход $ip")
            !proxyOk -> Outcome(server.id, false, "прокси МТС не отвечает — включите точку wap")
            else -> Outcome(server.id, false, "цепочка поднялась, но сервер не ответил")
        }
    }

    /** A mistake in the link that the core would refuse anyway. */
    private fun knownProblem(server: Server): String? {
        if (server.address.isBlank()) return "в ссылке нет адреса"
        if (server.uuid.isBlank()) return "в ссылке нет ключа или пароля"
        val reality = server.security.equals("reality", ignoreCase = true)
        val network = server.network.lowercase()
        if (reality && server.publicKey.isBlank()) return "в ссылке нет ключа REALITY (pbk)"
        if (reality && network !in REALITY_NETWORKS) {
            return "REALITY работает только с tcp, xhttp и gRPC"
        }
        if (server.protocol == "shadowsocks" && server.encryption.isBlank()) {
            return "в ссылке нет метода шифрования"
        }
        return null
    }

    /** The core writes a long report; the screen needs the reason only. */
    private fun short(error: String): String {
        val line = error.lineSequence().lastOrNull { it.isNotBlank() }.orEmpty()
            .substringAfter("infra/conf: ")
            .substringAfter("Failed to start: ")
            .trim()
        return line.ifEmpty { "ядро не приняло конфиг" }.take(160)
    }

    private val REALITY_NETWORKS = setOf("", "tcp", "raw", "xhttp", "splithttp", "grpc")
}
