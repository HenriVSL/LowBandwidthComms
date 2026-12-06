package fi.lbc.app

import android.os.Handler
import android.os.Looper
import java.util.concurrent.CopyOnWriteArraySet

/** Process-wide view of the Python daemon, written by [LbcService], read by [MainActivity]. */
object DaemonState {
    data class Snapshot(
        val gen: Int = 0,               // bumps on every successful daemon start
        val running: Boolean = false,
        val starting: Boolean = false,
        val port: Int = 0,
        val token: String = "",
        val error: String? = null,
        val conn: String? = null,       // disconnected | connecting | connected
        val server: String? = null,
        val voiceAvailable: Boolean = false,
        val voiceBusy: Boolean = false,
        val stoppedByUser: Boolean = false,
    )

    @Volatile
    var current = Snapshot()
        private set

    private val listeners = CopyOnWriteArraySet<(Snapshot) -> Unit>()
    private val main = Handler(Looper.getMainLooper())

    fun update(f: (Snapshot) -> Snapshot) {
        val s = synchronized(this) { f(current).also { current = it } }
        main.post { listeners.forEach { it(s) } }
    }

    /** Listener runs on the main thread, immediately with the current state, then on changes. */
    fun observe(l: (Snapshot) -> Unit): () -> Unit {
        listeners.add(l)
        main.post { if (l in listeners) l(current) }
        return { listeners.remove(l) }
    }
}
