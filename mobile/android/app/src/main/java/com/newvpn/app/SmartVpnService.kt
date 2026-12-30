package com.newvpn.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import java.io.File

class SmartVpnService : VpnService() {

    companion object {
        private const val TAG = "SmartVpnService"
        private const val CHANNEL_ID = "smart_vpn_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_START = "com.newvpn.app.action.START_VPN"
        const val ACTION_STOP = "com.newvpn.app.action.STOP_VPN"
        const val ACTION_STOP_FROM_NOTIF = "com.newvpn.app.action.STOP_VPN_NOTIF"
        const val EXTRA_NODE_NAME = "node_name"
        const val EXTRA_SOCKS_PORT = "socks_port"
        const val EXTRA_SOCKS_USER = "socks_user"
        const val EXTRA_SOCKS_PASS = "socks_pass"

        // Russian apps that block access or misbehave when their traffic goes through a VPN
        // interface (Gosuslugi returns 403 / "turn off VPN"). Excluded packages are routed
        // directly via Wi-Fi/mobile — their IP stays Russian, which is what these services expect.
        private val BYPASS_PACKAGES = listOf(
            // Госуслуги и родственные приложения Ростелекома
            "ru.rostel",                  // Госуслуги
            "ru.rostel.gosuslugiauto",    // Госуслуги Авто
            "ru.rostel.dom",              // Госуслуги Дом
            "ru.rostel.culture",          // Госуслуги Культура
            "ru.gosuslugi.goskey",        // Госключ
            "ru.gosuslugi.pos",           // Госуслуги Решаем вместе
            // Банки (антивирусные/фрод-детекторы тоже ругаются на VPN)
            "ru.sberbank.android",        // СберБанк Онлайн
            "ru.sberbankpay",             // SberPay
            "ru.tinkoff.mobile",          // Т-Банк
            "ru.vtb.mobilebank",          // ВТБ Мобильный банк
            "ru.alfabank.mobile.android", // Альфа-Банк
            "ru.gazprombank.android",     // Газпромбанк
            "ru.pt.mobile",               // Почта Банк
            // Прочие сервисы, чувствительные к российскому IP
            "ru.russianpost",             // Почта России
            "ru.nalog.client"             // «Мой налог» / ФНС
        )

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var activeNodeName: String = ""
    private var activeSocksPort: Int = 0
    private var activeSocksUser: String = ""
    private var activeSocksPass: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // START_STICKY can redeliver a null intent after Android recreates this
        // service. The old one-shot credentials are not available then; never start
        // hev with a fallback port or reuse an earlier tproxy.conf.
        if (intent == null) {
            stopTunnel(notifyCore = false)
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel(notifyCore = false)
                return START_NOT_STICKY
            }
            ACTION_STOP_FROM_NOTIF -> {
                stopTunnel(notifyCore = true)
                return START_NOT_STICKY
            }
            else -> {
                val nodeName = intent?.getStringExtra(EXTRA_NODE_NAME).orEmpty()
                val socksPort = intent?.getIntExtra(EXTRA_SOCKS_PORT, CoreProcessManager.socksPort())
                    ?: CoreProcessManager.socksPort()
                val socksUser = intent?.getStringExtra(EXTRA_SOCKS_USER).orEmpty()
                val socksPass = intent?.getStringExtra(EXTRA_SOCKS_PASS).orEmpty()
                startOrUpdateTunnel(nodeName, socksPort, socksUser, socksPass)
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopTunnel(notifyCore = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel(notifyCore = false)
        super.onDestroy()
    }

    private fun startOrUpdateTunnel(nodeName: String, socksPort: Int, socksUser: String, socksPass: String) {
        activeNodeName = nodeName
        ensureNotificationChannel()
        val notif = buildNotification(nodeName)

        if (tunInterface != null && isRunning && activeSocksPort == socksPort &&
            activeSocksUser == socksUser && activeSocksPass == socksPass) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, notif)
            return
        }

        // The core randomizes the local proxy port on every connect, so a changed port
        // means the previous tunnel points at a dead socket: tear it down and rebuild.
        if (tunInterface != null && activeSocksPort != socksPort) {
            runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
            runCatching { tunInterface?.close() }
            tunInterface = null
            isRunning = false
        }
        if (tunInterface != null && isRunning &&
            (activeSocksUser != socksUser || activeSocksPass != socksPass)) {
            runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
            runCatching { tunInterface?.close() }
            tunInterface = null
            isRunning = false
            activeSocksPort = 0
            activeSocksUser = ""
            activeSocksPass = ""
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(8500)
            .setBlocking(false)
            .addAddress("198.18.0.1", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")

        // Exclude our own app (including vpn-doctor & sing-box child processes) to prevent routing loops.
        runCatching { builder.addDisallowedApplication(packageName) }
            .onFailure { Log.w(TAG, "Failed to disallow self package", it) }

        // Exclude Gosuslugi apps from the VPN tunnel so Android routes them directly
        // and the apps do not detect an active VPN interface (403 / "turn off VPN").
        for (pkg in BYPASS_PACKAGES) {
            runCatching { builder.addDisallowedApplication(pkg) }
                .onSuccess { Log.i(TAG, "Bypassed package from VPN: $pkg") }
        }

        val tun = builder.establish()
        if (tun == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null")
            stopTunnel(notifyCore = false)
            return
        }
        tunInterface = tun

        val configFile = File(cacheDir, "tproxy.conf")
        val configText = HevTProxyConfig.render(socksPort, socksUser, socksPass)

        try {
            // Replace any prior one-shot config before starting the native service.
            if (configFile.exists() && !configFile.delete()) {
                throw IllegalStateException("Could not remove stale tproxy.conf")
            }
            configFile.writeText(configText)
            Log.i(TAG, "Generated tproxy.conf: ${HevTProxyConfig.redactedSummary(socksPort, socksUser, socksPass)}")
            val ok = TProxyService.TProxyStartService(configFile.absolutePath, tun.fd)
            if (!ok) {
                Log.e(TAG, "TProxyStartService returned false")
                stopTunnel(notifyCore = false)
                return
            }
            isRunning = true
            activeSocksPort = socksPort
            activeSocksUser = socksUser
            activeSocksPass = socksPass
            Log.i(TAG, "TUN tunnel started -> 127.0.0.1:$socksPort (auth=${socksPass.isNotBlank()})")
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to start hev-socks5-tunnel", e)
            stopTunnel(notifyCore = false)
        }
    }

    private fun stopTunnel(notifyCore: Boolean) {
        isRunning = false
        activeSocksPort = 0
        activeSocksUser = ""
        activeSocksPass = ""
        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        // The on-disk tunnel config embeds the one-shot proxy password.
        runCatching { File(cacheDir, "tproxy.conf").delete() }

        if (notifyCore) {
            CoreProcessManager.requestDisconnectAsync()
        }

        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.app_name),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Статус активного VPN-туннеля"
                }
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun buildNotification(nodeName: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val openPi = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, SmartVpnService::class.java).apply {
            action = ACTION_STOP_FROM_NOTIF
        }
        val stopPi = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val subtitle = if (nodeName.isNotBlank()) {
            "Сервер: $nodeName"
        } else {
            "Автопилот активен"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(subtitle)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(openPi)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Отключить", stopPi)
            .build()
    }
}
