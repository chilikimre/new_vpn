package com.newvpn.app

import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import java.io.File
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.Executors

object CoreProcessManager {
    private const val TAG = "NewVpnCore"
    const val FALLBACK_UI_PORT = 8799
    const val FALLBACK_PROXY_PORT = 10808

    private val lock = Any()
    private val ioExecutor = Executors.newSingleThreadExecutor()

    @Volatile
    private var process: Process? = null

    @Volatile
    private var apiPort: Int = 0

    @Volatile
    private var proxyPort: Int = 0

    @Volatile
    private var apiToken: String = ""

    @Volatile
    private var proxyUser: String = ""

    @Volatile
    private var proxyPass: String = ""

    private var runtimeFile: File? = null

    /** Base URL of the control API on the ephemeral port the core actually bound. */
    fun uiUrl(): String = "http://127.0.0.1:${if (apiPort > 0) apiPort else FALLBACK_UI_PORT}"

    /** Local mixed (HTTP+SOCKS5) proxy port currently used by the live tunnel. */
    fun socksPort(): Int = if (proxyPort > 0) proxyPort else FALLBACK_PROXY_PORT

    fun apiTokenValue(): String = apiToken

    /** SOCKS credentials for the local proxy; both empty when auth is not active (desktop-like). */
    fun proxyCredentials(): Pair<String, String> = proxyUser to proxyPass

    fun ensureStarted(context: Context): Result<Unit> = synchronized(lock) {
        val current = process
        if (current != null && current.isAlive) {
            return Result.success(Unit)
        }

        // A dead core may have published ports from an earlier process. Never let a
        // restart probe or load the WebView through those stale endpoints.
        apiPort = 0
        proxyPort = 0
        apiToken = ""
        proxyUser = ""
        proxyPass = ""

        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        val doctorBin = File(nativeDir, "libvpn_doctor.so")
        val singBoxBin = File(nativeDir, "libsing_box.so")

        if (!doctorBin.exists()) {
            return Result.failure(IllegalStateException("Не найден бинарник ядра: ${doctorBin.absolutePath}"))
        }
        if (!singBoxBin.exists()) {
            return Result.failure(IllegalStateException("Не найден sing-box: ${singBoxBin.absolutePath}"))
        }

        // Per-launch secrets: any app on the device can dial 127.0.0.1, so the control
        // API and the local proxy must reject strangers. Never log or persist these.
        apiToken = randomSecret(24)
        proxyUser = "nv" + randomSecret(6)
        proxyPass = randomSecret(24)

        val stateFile = File(context.filesDir, "state.json")
        val rtFile = File(context.filesDir, "runtime.json").apply { runCatching { delete() } }
        runtimeFile = rtFile

        val pb = ProcessBuilder(
            doctorBin.absolutePath,
            "ui",
            "--addr", "127.0.0.1:$FALLBACK_UI_PORT",
            "--state", stateFile.absolutePath
        )
        pb.directory(context.filesDir)
        pb.redirectErrorStream(true)
        val env = pb.environment()
        env["SING_BOX_BIN"] = singBoxBin.absolutePath
        env["TMPDIR"] = context.cacheDir.absolutePath
        env["HOME"] = context.filesDir.absolutePath
        env["NEWVPN_ANDROID"] = "1"
        env["NEWVPN_API_TOKEN"] = apiToken
        env["NEWVPN_PROXY_USER"] = proxyUser
        env["NEWVPN_PROXY_PASS"] = proxyPass
        env["NEWVPN_RUNTIME_FILE"] = rtFile.absolutePath

        val certDirs = listOf(
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts"
        ).filter { File(it).isDirectory }
        if (certDirs.isNotEmpty()) {
            env["SSL_CERT_DIR"] = certDirs.joinToString(":")
        }

        val dnsServers = detectActiveDns(context)
        if (dnsServers.isNotEmpty()) {
            env["NEWVPN_DNS"] = dnsServers.joinToString(",")
        }

        return try {
            val started = pb.start()
            process = started
            Thread {
                runCatching {
                    started.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line -> Log.i(TAG, redact(line)) }
                    }
                }
            }.apply {
                isDaemon = true
                name = "vpn-doctor-log"
                start()
            }
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start vpn-doctor", e)
            Result.failure(e)
        }
    }

    fun waitUntilReady(timeoutMs: Long = 8000L): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val p = process
            if (p != null && !p.isAlive) {
                return false
            }
            readRuntimeFile()
            if (apiPort > 0 && isApiReachable()) {
                return true
            }
            try {
                Thread.sleep(150)
            } catch (_: InterruptedException) {
                return false
            }
        }
        return false
    }

    /** Re-read the port the live tunnel bound (published by the core on connect/disconnect). */
    fun refreshProxyPort() {
        readRuntimeFile()
    }

    private fun readRuntimeFile() {
        val rt = runtimeFile ?: return
        try {
            if (!rt.isFile) return
            val text = rt.readText()
            // Tiny flat JSON from the Go core: {"api_port":N,"proxy_port":N,"auth_active":bool}
            parseRuntimeInt(text, "api_port")?.let { apiPort = it }
            proxyPort = parseRuntimeInt(text, "proxy_port") ?: 0
        } catch (_: Exception) {
            // Transient: the core rewrites the file atomically. Keep previous values.
        }
    }

    private fun parseRuntimeInt(json: String, key: String): Int? {
        val idx = json.indexOf("\"$key\"")
        if (idx < 0) return null
        val colon = json.indexOf(':', idx + key.length + 2)
        if (colon < 0) return null
        var i = colon + 1
        while (i < json.length && (json[i] == ' ' || json[i] == '\t')) i++
        val start = i
        while (i < json.length && json[i].isDigit()) i++
        return json.substring(start, i).toIntOrNull()
    }

    fun isApiReachable(): Boolean {
        return try {
            val conn = (URL("${uiUrl()}/api/state").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 500
                readTimeout = 500
                if (apiToken.isNotEmpty()) setRequestProperty("X-NewVpn-Token", apiToken)
            }
            try {
                conn.responseCode in 200..299
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            false
        }
    }

    fun requestDisconnectAsync() {
        ioExecutor.execute {
            runCatching {
                val conn = (URL("${uiUrl()}/api/disconnect").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 1500
                    readTimeout = 2000
                    if (apiToken.isNotEmpty()) setRequestProperty("X-NewVpn-Token", apiToken)
                }
                try {
                    conn.responseCode
                } finally {
                    conn.disconnect()
                }
            }
        }
    }

    /** Wipe the runtime endpoint file so a restart never trusts stale ports. */
    fun clearRuntime() {
        runtimeFile?.let { runCatching { it.delete() } }
    }

    private fun redact(line: String): String {
        var out = line
        if (apiToken.isNotEmpty()) out = out.replace(apiToken, "[redacted]")
        if (proxyPass.isNotEmpty()) out = out.replace(proxyPass, "[redacted]")
        return out
    }

    private fun randomSecret(bytes: Int): String {
        val buf = ByteArray(bytes)
        SecureRandom().nextBytes(buf)
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(buf)
    }

    private fun detectActiveDns(context: Context): List<String> {
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val active = cm.activeNetwork ?: return emptyList()
            val props = cm.getLinkProperties(active) ?: return emptyList()
            props.dnsServers
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .filter { it.isNotBlank() }
        }.getOrDefault(emptyList())
    }
}
