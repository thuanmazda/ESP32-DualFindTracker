package com.esp32tracker.app

import android.annotation.SuppressLint
import android.content.Context
import android.os.Bundle
import android.text.InputType
import android.view.Menu
import android.view.MenuItem
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity

/**
 * MainActivity - Loads the ESP32 Tracker web interface in a full-screen WebView.
 *
 * The server URL is persisted in SharedPreferences (`prefs_tracker` / `server_url`)
 * so users can configure or update their Flask server address without rebuilding the APK.
 */
class MainActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "prefs_tracker"
        private const val KEY_SERVER_URL = "server_url"
        private const val DEFAULT_SERVER_URL = "http://YOUR_SERVER_IP:5000"
        private const val MENU_CHANGE_SERVER_URL = 1001
    }

    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        webView = findViewById(R.id.webView)

        // ---- WebView Configuration ----
        val settings = webView.settings

        // JavaScript & DOM
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.databaseEnabled = true

        // Viewport & zoom
        settings.loadWithOverviewMode = true
        settings.useWideViewPort = true
        settings.builtInZoomControls = true
        settings.displayZoomControls = false  // Hide +/- buttons
        settings.setSupportZoom(true)

        // Caching & performance (setAppCacheEnabled was removed in Android API 33)
        settings.cacheMode = WebSettings.LOAD_DEFAULT

        // Mixed content (allow HTTP resources alongside HTTPS tiles)
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW

        // Restrict local file access
        settings.allowFileAccess = false
        settings.allowContentAccess = false

        // ---- WebViewClient: Stay inside the app ----
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                return false
            }
        }

        // ---- WebChromeClient: For progress, dialogs, etc. ----
        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                super.onProgressChanged(view, newProgress)
            }
        }

        // ---- Load configured Flask server URL ----
        val serverUrl = getServerUrl()
        if (serverUrl == DEFAULT_SERVER_URL) {
            showServerUrlDialog()
        } else {
            webView.loadUrl(serverUrl)
        }
    }

    private fun getServerUrl(): String {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val stored = prefs.getString(KEY_SERVER_URL, DEFAULT_SERVER_URL)?.trim()
        return if (stored.isNullOrEmpty()) DEFAULT_SERVER_URL else stored
    }

    private fun saveServerUrl(url: String) {
        val normalized = url.trim().removeSuffix("/")
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_SERVER_URL, normalized).apply()
    }

    private fun showServerUrlDialog() {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            hint = DEFAULT_SERVER_URL
            setText(getServerUrl())
        }

        AlertDialog.Builder(this)
            .setTitle("Flask Server URL")
            .setMessage("Enter the URL of your GoogleFindMyTools Flask server (e.g. http://<LAN-IP>:5000):")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                val entered = input.text?.toString()?.trim().orEmpty()
                if (entered.startsWith("http://") || entered.startsWith("https://")) {
                    saveServerUrl(entered)
                    webView.loadUrl(getServerUrl())
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(0, MENU_CHANGE_SERVER_URL, 0, "Server URL")
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == MENU_CHANGE_SERVER_URL) {
            showServerUrlDialog()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    /**
     * Handle the system back button:
     * If the WebView has history, go back. Otherwise, exit the app.
     */
    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
