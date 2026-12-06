package fi.lbc.app

import android.content.Intent

object Invites {
    private val INVITE_RE = Regex("""lbc1:[A-Za-z0-9_\-+/=]+""")

    /** Finds an lbc1:... invite in a shared text / VIEW link / "invite" extra. */
    fun fromIntent(intent: Intent?): String? {
        intent ?: return null
        val candidates = listOfNotNull(
            intent.getStringExtra(EXTRA_INVITE),
            if (intent.action == Intent.ACTION_SEND) intent.getStringExtra(Intent.EXTRA_TEXT) else null,
            if (intent.action == Intent.ACTION_VIEW) intent.dataString else null,
        )
        return candidates.firstNotNullOfOrNull { INVITE_RE.find(it)?.value }
    }

    const val EXTRA_INVITE = "invite"
}
