package com.newvpn.app

import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import java.io.File
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.URL
import java.util.concurrent.Executors

object CoreProcessManager {
    private const val TAG = "NewVpnCore"
    const val UI_PORT = 8799
    const val UI_URL = "http://127.0.0.1:$UI_PORT"

    private val lock = Any()
    private val ioExecutor = Executors.newSingleThreadExecutor()

    @Volatile
    private var process: Process? = null

    fun ensureStarted(context: Context): Result<Unit> = synchronized(lock) {
        val current = process
        if (current != null && current.isAlive) {
            return Result.success(Unit)
        }

        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        val doctorBin = File(nativeDir, "libvpn_doctor.so")
        val singBoxBin = File(nativeDir, "libsing_box.so")

        if (!doctorBin.exists()) {
            return Result.failure(IllegalStateException("Не найден бинарник ядра: ${doctorBin.absolutePath}"))
        }
        if (!singBoxBin.exists()) {
            return Result.failure(IllegalStateException("Не найден sing-box: ${singBoxBin.absolutePath}"))
        }

        val stateFile = File(context.filesDir, "state.json")
        val pb = ProcessBuilder(
            doctorBin.absolutePath,
            "ui",
            "--addr", "127.0.0.1:$UI_PORT",
            "--state", stateFile.absolutePath
        )
        pb.directory(context.filesDir)
        pb.redirectErrorStream(true)
        val env = pb.environment()
        env["SING_BOX_BIN"] = singBoxBin.absolutePath
        env["TMPDIR"] = context.cacheDir.absolutePath
        env["HOME"] = context.filesDir.absolutePath
        env["NEWVPN_ANDROID"] = "1"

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
                        lines.forEach { line -> Log.i(TAG, line) }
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
            if (isApiReachable()) {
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

    fun isApiReachable(): Boolean {
        return try {
            val conn = (URL("$UI_URL/api/state").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 500
                readTimeout = 500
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
                val conn = (URL("$UI_URL/api/disconnect").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 1500
                    readTimeout = 2000
                }
                try {
                    conn.responseCode
                } finally {
                    conn.disconnect()
                }
            }
        }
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
