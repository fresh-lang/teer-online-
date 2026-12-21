package `in`.teeronline.supportadmin

import android.app.Activity
import android.os.Bundle
import android.webkit.WebView
import android.webkit.WebViewClient

class MainActivity : Activity() {
    private lateinit var web: WebView
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web = WebView(this)
        setContentView(web)
        web.settings.javaScriptEnabled = true
        web.settings.cacheMode = android.webkit.WebSettings.LOAD_NO_CACHE
        web.clearCache(true)
        web.settings.domStorageEnabled = true
        web.settings.allowFileAccess = false
        web.settings.userAgentString = web.settings.userAgentString + " TeerSupportAdminAndroid"
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
                return !url.startsWith("https://fresh-lang.github.io/") && !url.startsWith("https://qzbqmbrzmfggzzeufkyh.supabase.co/")
            }
        }
        if (savedInstanceState == null) web.loadUrl("https://fresh-lang.github.io/teer-online-/support-admin-app/?v=20261222a") else web.restoreState(savedInstanceState)
    }
    override fun onSaveInstanceState(outState: Bundle) { web.saveState(outState); super.onSaveInstanceState(outState) }
    override fun onBackPressed() { if (web.canGoBack()) web.goBack() else super.onBackPressed() }
    override fun onDestroy() { web.destroy(); super.onDestroy() }
}
