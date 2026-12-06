package fi.lbc.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

/** Full-screen WebView on the daemon's local UI (http://127.0.0.1:<port>/). */
class MainActivity : ComponentActivity() {

    private lateinit var web: WebView
    private lateinit var root: FrameLayout
    private var renderCrashes = 0
    private lateinit var status: TextView
    private var unobserve: (() -> Unit)? = null
    private var loadedGen = -1
    private var probingGen = -1
    private var pendingWebPermission: PermissionRequest? = null

    private val askStartupPermissions =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
            if (res[Manifest.permission.RECORD_AUDIO] == true) {
                // Let the running service add the microphone foreground-service type.
                LbcService.send(this, LbcService.ACTION_UPDATE_FGS)
            }
        }

    private val askMic = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        val req = pendingWebPermission
        pendingWebPermission = null
        if (ok) {
            LbcService.send(this, LbcService.ACTION_UPDATE_FGS)
            req?.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
        } else {
            req?.deny()
            Toast.makeText(this, R.string.mic_denied, Toast.LENGTH_LONG).show()
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        this.root = root
        web = newWebView()
        status = TextView(this).apply {
            text = getString(R.string.starting)
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
        }
        root.addView(web, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT))
        root.addView(status, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT))
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val b = insets.getInsets(WindowInsetsCompat.Type.systemBars() or
                WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            WindowInsetsCompat.CONSUMED
        }
        setContentView(root)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                // Page history first; otherwise go to the background and keep the daemon running.
                if (web.canGoBack()) web.goBack() else moveTaskToBack(true)
            }
        })

        val perms = mutableListOf<String>()
        if (!granted(Manifest.permission.RECORD_AUDIO)) perms += Manifest.permission.RECORD_AUDIO
        if (Build.VERSION.SDK_INT >= 33 && !granted(Manifest.permission.POST_NOTIFICATIONS)) {
            perms += Manifest.permission.POST_NOTIFICATIONS
        }
        if (perms.isNotEmpty()) askStartupPermissions.launch(perms.toTypedArray())

        val invite = Invites.fromIntent(intent)
        if (invite == null && intent?.action == Intent.ACTION_SEND) {
            Toast.makeText(this, R.string.no_invite, Toast.LENGTH_LONG).show()
        }
        LbcService.send(this, if (invite != null) LbcService.ACTION_CONNECT else LbcService.ACTION_START, invite)
        DaemonState.update { it.copy(stoppedByUser = false) }
        unobserve = DaemonState.observe(::onState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val invite = Invites.fromIntent(intent)
        if (invite != null) LbcService.send(this, LbcService.ACTION_CONNECT, invite)
        else if (intent.action == Intent.ACTION_SEND) {
            Toast.makeText(this, R.string.no_invite, Toast.LENGTH_LONG).show()
        }
    }

    override fun onDestroy() {
        unobserve?.invoke()
        web.destroy()
        super.onDestroy()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun newWebView() = WebView(this).apply {
        visibility = View.INVISIBLE
        setBackgroundColor(Color.TRANSPARENT)
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.mediaPlaybackRequiresUserGesture = false   // incoming voice plays at once
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        webViewClient = LocalOnlyClient()
        webChromeClient = MicClient()
    }

    /** The WebView renderer died: replace the WebView instead of letting the whole process
     *  (and with it the daemon) crash. */
    private fun replaceWebView() {
        root.removeView(web)
        web.destroy()
        web = newWebView()
        root.addView(web, 0, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT))
        loadedGen = -1
        probingGen = -1
        if (++renderCrashes > 3) {
            showStatus("The web UI renderer keeps crashing. Use the menu: Reload UI.")
            return
        }
        onState(DaemonState.current)
    }

    // Note: the WebView is deliberately not paused in onPause/onStop, so an active call or
    // PTT keeps capturing / playing audio while the app is in the background.

    private fun granted(p: String) =
        ContextCompat.checkSelfPermission(this, p) == PackageManager.PERMISSION_GRANTED

    // ------------------------------------------------------------------ daemon state

    private fun onState(s: DaemonState.Snapshot) {
        if (s.stoppedByUser) {
            finishAndRemoveTask()
            return
        }
        when {
            s.running && s.port > 0 && s.gen != loadedGen && s.gen != probingGen -> probeAndLoad(s)
            !s.running && s.error != null -> showStatus(getString(R.string.start_failed, s.error))
            !s.running && loadedGen < 0 -> showStatus(getString(R.string.starting))
        }
    }

    /** Polls the UI server until it answers, then loads it (with the auth cookie set). */
    private fun probeAndLoad(s: DaemonState.Snapshot) {
        probingGen = s.gen
        val url = "http://127.0.0.1:${s.port}/"
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        // Session cookie for 127.0.0.1 (all ports); see lbc_android.py TOKEN_COOKIE.
        cookies.setCookie(url, "lbc_t=${s.token}; Path=/; HttpOnly; SameSite=Strict")
        cookies.flush()
        thread(name = "lbc-probe") {
            var ok = false
            for (i in 0 until 100) {
                if (DaemonState.current.gen != s.gen) return@thread
                ok = runCatching {
                    val c = URL(url).openConnection() as HttpURLConnection
                    c.connectTimeout = 500
                    c.readTimeout = 1000
                    c.setRequestProperty("Cookie", "lbc_t=${s.token}")
                    try { c.responseCode == 200 } finally { c.disconnect() }
                }.getOrDefault(false)
                if (ok) break
                Thread.sleep(200)
            }
            runOnUiThread {
                if (isDestroyed || DaemonState.current.gen != s.gen) return@runOnUiThread
                if (ok) {
                    loadedGen = s.gen
                    web.loadUrl(url)
                    web.visibility = View.VISIBLE
                    status.visibility = View.GONE
                } else {
                    probingGen = -1
                    showStatus("LBC UI did not answer at $url")
                }
            }
        }
    }

    private fun showStatus(text: String) {
        status.text = text
        status.visibility = View.VISIBLE
        if (loadedGen < 0) web.visibility = View.INVISIBLE
    }

    // ------------------------------------------------------------------ menu

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val prefs = getSharedPreferences(LbcService.PREFS, MODE_PRIVATE)
        menu.add(0, M_SERVE, 0, R.string.menu_serve).setCheckable(true)
            .isChecked = prefs.getBoolean(LbcService.PREF_SERVE, false)
        menu.add(0, M_SERVE_OPEN, 1, R.string.menu_serve_open).setCheckable(true)
            .isChecked = prefs.getBoolean(LbcService.PREF_SERVE_OPEN, false)
        menu.add(0, M_RELOAD, 2, R.string.menu_reload)
        menu.add(0, M_STOP, 3, R.string.menu_stop)
        return true
    }

    override fun onPrepareOptionsMenu(menu: Menu): Boolean {
        val prefs = getSharedPreferences(LbcService.PREFS, MODE_PRIVATE)
        menu.findItem(M_SERVE_OPEN)?.isEnabled = prefs.getBoolean(LbcService.PREF_SERVE, false)
        return super.onPrepareOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        val prefs = getSharedPreferences(LbcService.PREFS, MODE_PRIVATE)
        when (item.itemId) {
            M_SERVE, M_SERVE_OPEN -> {
                val key = if (item.itemId == M_SERVE) LbcService.PREF_SERVE else LbcService.PREF_SERVE_OPEN
                prefs.edit().putBoolean(key, !item.isChecked).apply()
                item.isChecked = !item.isChecked
                invalidateOptionsMenu()
                showStatus(getString(R.string.starting))
                LbcService.send(this, LbcService.ACTION_RESTART)
            }
            M_RELOAD -> if (loadedGen < 0) { renderCrashes = 0; onState(DaemonState.current) }
                        else web.reload()
            M_STOP -> LbcService.send(this, LbcService.ACTION_STOP)
            else -> return super.onOptionsItemSelected(item)
        }
        return true
    }

    // ------------------------------------------------------------------ WebView clients

    private fun isLocal(uri: Uri?) =
        uri != null && uri.scheme == "http" && (uri.host == "127.0.0.1" || uri.host == "localhost")

    private inner class LocalOnlyClient : WebViewClient() {
        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
            Log.w("LbcWeb", "renderer gone (crash=${detail.didCrash()}); recreating WebView")
            if (view === web) replaceWebView() else view.destroy()
            return true
        }

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            if (isLocal(request.url)) return false
            // Anything else (links in chat messages) opens outside the app.
            runCatching { startActivity(Intent(Intent.ACTION_VIEW, request.url)) }
            return true
        }
    }

    private inner class MicClient : WebChromeClient() {
        override fun onPermissionRequest(request: PermissionRequest) {
            val wantsMic = PermissionRequest.RESOURCE_AUDIO_CAPTURE in request.resources
            if (!isLocal(request.origin) || !wantsMic) {
                request.deny()
                return
            }
            if (granted(Manifest.permission.RECORD_AUDIO)) {
                request.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
            } else {
                pendingWebPermission?.deny()
                pendingWebPermission = request
                askMic.launch(Manifest.permission.RECORD_AUDIO)
            }
        }

        override fun onPermissionRequestCanceled(request: PermissionRequest) {
            if (pendingWebPermission == request) pendingWebPermission = null
        }

        override fun onConsoleMessage(m: android.webkit.ConsoleMessage): Boolean {
            Log.d("LbcWeb", "${m.messageLevel()} ${m.sourceId()}:${m.lineNumber()} ${m.message()}")
            return true
        }
    }

    companion object {
        private const val M_SERVE = 1
        private const val M_SERVE_OPEN = 2
        private const val M_RELOAD = 3
        private const val M_STOP = 4
    }
}
