package fi.lbc.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.chaquo.python.Kwarg
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.Executors

/**
 * Foreground service that owns the embedded Python LBC daemon (lbc_android.py), so chat and
 * calls keep running while the activity is gone or the screen is off.
 */
class LbcService : Service() {

    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "lbc-python") }
    private var py: PyObject? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var foregroundTypes = -1

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("lbc:discovery").apply {
            setReferenceCounted(false)
        }
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "lbc:voice").apply {
            setReferenceCounted(false)
        }
        @Suppress("DEPRECATION")
        val wifiMode = if (Build.VERSION.SDK_INT >= 29) WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                       else WifiManager.WIFI_MODE_FULL_HIGH_PERF
        wifiLock = wifi.createWifiLock(wifiMode, "lbc:voice").apply { setReferenceCounted(false) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        if (action == ACTION_STOP) {
            DaemonState.update { it.copy(stoppedByUser = true) }
            shutdown()
            return START_NOT_STICKY
        }
        goForeground(notification(getString(R.string.notif_starting)))
        val invite = intent?.getStringExtra(Invites.EXTRA_INVITE)
        when (action) {
            ACTION_CONNECT -> worker.execute {
                if (DaemonState.current.running && invite != null) {
                    runCatching { module().callAttr("connect", invite) }
                        .onFailure { Log.w(TAG, "connect failed", it) }
                } else startDaemon(invite)
            }
            ACTION_RESTART -> worker.execute { stopDaemon(); startDaemon(invite) }
            // START / UPDATE_FGS (goForeground() above re-evaluated the microphone type):
            // start the daemon unless it is already up (the worker serialises this check).
            else -> worker.execute { if (!DaemonState.current.running) startDaemon(invite) }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        worker.execute { stopDaemon() }
        worker.shutdown()
        releaseLocks()
        multicastLock?.release()
        super.onDestroy()
    }

    // ------------------------------------------------------------------ daemon

    private fun module(): PyObject {
        py?.let { return it }
        if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
        return Python.getInstance().getModule("lbc_android").also { py = it }
    }

    /** Runs on [worker]. */
    private fun startDaemon(invite: String?) {
        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        val token = ByteArray(24).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        // Readable only by this app (and `adb shell run-as` on debug builds, used by tests).
        runCatching { File(noBackupFilesDir, "ui_token").writeText(token) }
        DaemonState.update { it.copy(starting = true, running = false, error = null, token = token,
                                     stoppedByUser = false) }
        val codec2 = File(applicationInfo.nativeLibraryDir, "libcodec2.so")
            .takeIf { it.exists() }?.path ?: "libcodec2.so"
        try {
            multicastLock?.acquire()
            val st = module().callAttr(
                "start", filesDir.path,
                Kwarg("ui_port", UI_PORT),
                Kwarg("token", token),
                Kwarg("serve", prefs.getBoolean(PREF_SERVE, false)),
                Kwarg("serve_open", prefs.getBoolean(PREF_SERVE_OPEN, false)),
                Kwarg("invite", invite),
                Kwarg("codec2_lib", codec2),
                Kwarg("device_name", Build.MODEL ?: "android"),
                Kwarg("listener", StatusListener()),
            ).toString()
            Log.i(TAG, "daemon started: $st")
            applyStatus(JSONObject(st))
        } catch (e: Throwable) {
            Log.e(TAG, "daemon failed to start", e)
            multicastLock?.release()
            DaemonState.update { it.copy(starting = false, running = false,
                                         error = e.message ?: e.toString()) }
            updateNotification(getString(R.string.start_failed, e.message ?: ""))
        }
    }

    /** Runs on [worker]. */
    private fun stopDaemon() {
        if (py == null) return
        runCatching { module().callAttr("stop") }.onFailure { Log.w(TAG, "stop failed", it) }
        DaemonState.update { it.copy(running = false, starting = false, voiceBusy = false) }
        multicastLock?.release()
        releaseLocks()
    }

    private fun shutdown() {
        worker.execute {
            stopDaemon()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /** Called from the daemon's Python thread on conn / call / floor changes. */
    inner class StatusListener {
        @Suppress("unused")
        fun onStatus(json: String) {
            runCatching { applyStatus(JSONObject(json)) }
                .onFailure { Log.w(TAG, "bad status $json", it) }
        }
    }

    private fun applyStatus(o: JSONObject) {
        val running = o.optBoolean("running")
        val busy = running && o.optBoolean("voice_busy")
        DaemonState.update {
            it.copy(
                gen = if (running && !it.running) it.gen + 1 else it.gen,   // (re)started
                running = running, starting = !running && it.starting,
                port = o.optInt("port", it.port),
                error = o.optString("error").takeIf { e -> e.isNotEmpty() && e != "null" },
                conn = o.optString("conn").takeIf { c -> c.isNotEmpty() },
                server = o.optString("server").takeIf { s -> s.isNotEmpty() },
                voiceAvailable = o.optBoolean("voice_available"),
                voiceBusy = busy,
            )
        }
        setVoiceLocks(busy)
        val s = DaemonState.current
        val text = when {
            !running -> getString(R.string.notif_starting)
            busy -> getString(R.string.notif_voice)
            s.conn == "connected" -> "Connected" + (s.server?.let { " to $it" } ?: "")
            s.conn == "connecting" -> "Connecting" + (s.server?.let { " to $it" } ?: "") + "…"
            else -> getString(R.string.notif_running)
        }
        updateNotification(text)
    }

    // ------------------------------------------------------------------ locks

    /** CPU + Wi-Fi stay awake only while voice is flowing (call, own PTT or a channel talker):
     *  chat traffic alone does not need it, and holding them all the time drains the battery. */
    @SuppressLint("WakelockTimeout")
    @Synchronized
    private fun setVoiceLocks(on: Boolean) {
        if (on) {
            if (wakeLock?.isHeld != true) wakeLock?.acquire()
            if (wifiLock?.isHeld != true) wifiLock?.acquire()
        } else releaseLocks()
    }

    @Synchronized
    private fun releaseLocks() {
        if (wakeLock?.isHeld == true) wakeLock?.release()
        if (wifiLock?.isHeld == true) wifiLock?.release()
    }

    // ------------------------------------------------------------------ notification

    private fun goForeground(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            val mic = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
            val types = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or
                (if (mic) ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE else 0)
            if (types != foregroundTypes) {
                foregroundTypes = try {
                    ServiceCompat.startForeground(this, NOTIF_ID, n, types)
                    types
                } catch (e: SecurityException) {
                    // e.g. restarted from the background: microphone FGS is "while in use" only
                    Log.w(TAG, "microphone foreground type refused: ${e.message}")
                    val base = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    ServiceCompat.startForeground(this, NOTIF_ID, n, base)
                    base
                }
            } else updateNotification(null, n)
        } else {
            startForeground(NOTIF_ID, n)   // manifest types (specialUse|microphone)
        }
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1,
            Intent(this, LbcService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, LbcApp.CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, getString(R.string.action_stop), stop)
            .build()
    }

    private var lastText: String? = null

    @Synchronized
    private fun updateNotification(text: String?, n: Notification? = null) {
        if (text != null && text == lastText && n == null) return
        if (text != null) lastText = text
        val nm = getSystemService(NotificationManager::class.java)
        if (DaemonState.current.stoppedByUser) return
        nm.notify(NOTIF_ID, n ?: notification(text ?: lastText ?: getString(R.string.notif_running)))
    }

    companion object {
        private const val TAG = "LbcService"
        const val NOTIF_ID = 1
        const val UI_PORT = 8765
        const val PREFS = "lbc"
        const val PREF_SERVE = "serve"
        const val PREF_SERVE_OPEN = "serve_open"
        const val ACTION_START = "fi.lbc.app.START"
        const val ACTION_STOP = "fi.lbc.app.STOP"
        const val ACTION_CONNECT = "fi.lbc.app.CONNECT"
        const val ACTION_RESTART = "fi.lbc.app.RESTART"
        const val ACTION_UPDATE_FGS = "fi.lbc.app.UPDATE_FGS"

        fun send(ctx: Context, action: String, invite: String? = null) {
            val i = Intent(ctx, LbcService::class.java).setAction(action)
            if (invite != null) i.putExtra(Invites.EXTRA_INVITE, invite)
            ContextCompat.startForegroundService(ctx, i)
        }
    }
}
