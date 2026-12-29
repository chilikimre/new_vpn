package com.newvpn.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var loadingView: TextView

    @Volatile
    private var pendingStartAfterPermission: Boolean = false

    @Volatile
    private var pendingNodeName: String = ""

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            if (pendingStartAfterPermission) {
                pendingStartAfterPermission = false
                startVpnService(pendingNodeName)
            }
        } else {
            pendingStartAfterPermission = false
            Toast.makeText(this, "Разрешение VPN не выдано", Toast.LENGTH_LONG).show()
            CoreProcessManager.requestDisconnectAsync()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#090D1A"))
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#090D1A"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val host = request?.url?.host.orEmpty()
                    return host != "127.0.0.1" && host != "localhost"
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    loadingView.visibility = android.view.View.GONE
                }
            }
            addJavascriptInterface(AndroidBridge(), "AndroidBridge")
        }

        loadingView = TextView(this).apply {
            text = "Запускаем ядро Умного VPN..."
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 16f
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
        }

        root.addView(
            webView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )
        root.addView(
            loadingView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )
        setContentView(root)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack()
                } else {
                    moveTaskToBack(true)
                }
            }
        })

        requestNotificationsIfNeeded()
        bootCoreAndLoadUi()
    }

    private fun requestNotificationsIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun bootCoreAndLoadUi() {
        Thread {
            val res = CoreProcessManager.ensureStarted(applicationContext)
            if (res.isFailure) {
                val msg = res.exceptionOrNull()?.message ?: "Неизвестная ошибка"
                runOnUiThread {
                    loadingView.text = "Ошибка запуска ядра:\n$msg"
                }
                return@Thread
            }
            val ready = CoreProcessManager.waitUntilReady(timeoutMs = 10000L)
            runOnUiThread {
                if (ready) {
                    // The token travels only in the URL fragment: browsers never send
                    // fragments to the server, so it stays out of access logs.
                    val token = CoreProcessManager.apiTokenValue()
                    val url = if (token.isNotBlank()) {
                        "${CoreProcessManager.uiUrl()}/#token=$token"
                    } else {
                        CoreProcessManager.uiUrl()
                    }
                    webView.loadUrl(url)
                } else {
                    loadingView.text = "Ядро не ответило на ${CoreProcessManager.uiUrl()}.\nПерезапустите приложение."
                }
            }
        }.apply {
            name = "core-boot"
            start()
        }
    }

    private fun startVpnService(nodeName: String) {
        CoreProcessManager.refreshProxyPort()
        val (user, pass) = CoreProcessManager.proxyCredentials()
        val intent = Intent(this, SmartVpnService::class.java).apply {
            action = SmartVpnService.ACTION_START
            putExtra(SmartVpnService.EXTRA_NODE_NAME, nodeName)
            putExtra(SmartVpnService.EXTRA_SOCKS_PORT, CoreProcessManager.socksPort())
            putExtra(SmartVpnService.EXTRA_SOCKS_USER, user)
            putExtra(SmartVpnService.EXTRA_SOCKS_PASS, pass)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, SmartVpnService::class.java).apply {
            action = SmartVpnService.ACTION_STOP
        }
        startService(intent)
    }

    inner class AndroidBridge {
        @JavascriptInterface
        fun ensureVpnPermission() {
            runOnUiThread {
                val prepareIntent = VpnService.prepare(this@MainActivity)
                if (prepareIntent != null) {
                    vpnPermissionLauncher.launch(prepareIntent)
                }
            }
        }

        @JavascriptInterface
        fun onConnectionChanged(connected: Boolean, nodeName: String?, proxyPort: Int) {
            runOnUiThread {
                val safeName = nodeName.orEmpty()
                if (connected) {
                    CoreProcessManager.refreshProxyPort()
                    val port = if (proxyPort > 0) proxyPort else CoreProcessManager.socksPort()
                    val (user, pass) = CoreProcessManager.proxyCredentials()
                    val intent = Intent(this@MainActivity, SmartVpnService::class.java).apply {
                        action = SmartVpnService.ACTION_START
                        putExtra(SmartVpnService.EXTRA_NODE_NAME, safeName)
                        putExtra(SmartVpnService.EXTRA_SOCKS_PORT, port)
                        putExtra(SmartVpnService.EXTRA_SOCKS_USER, user)
                        putExtra(SmartVpnService.EXTRA_SOCKS_PASS, pass)
                    }
                    val prepareIntent = VpnService.prepare(this@MainActivity)
                    if (prepareIntent != null) {
                        pendingStartAfterPermission = true
                        pendingNodeName = safeName
                        vpnPermissionLauncher.launch(prepareIntent)
                    } else {
                        ContextCompat.startForegroundService(this@MainActivity, intent)
                    }
                } else {
                    pendingStartAfterPermission = false
                    stopVpnService()
                }
            }
        }
    }
}
