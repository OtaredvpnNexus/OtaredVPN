package io.otared.vpn.data

/**
 * v113 (brief item 7): per-profile OpenVPN credentials at rest. Credentials
 * typed once in the dialog are persisted here so they survive a process
 * restart and are never asked again; the profile store itself holds only the
 * provider configuration text (see [OvpnRepository]). Values live in
 * [EncryptedStore] (AndroidKeyStore AES/GCM) and are NEVER logged.
 */
object OvpnCredentialsStore {

    private const val PREFIX = "ovpn-creds-"

    /**
     * Stored (username, password) for a profile — null when none was
     * persisted. The password defaults to "" so a username-only profile
     * round-trips.
     */
    fun get(profileId: Long): Pair<String, String>? = runCatching {
        val user = EncryptedStore.get("$PREFIX${profileId}-user") ?: return null
        user to (EncryptedStore.get("$PREFIX${profileId}-pass") ?: "")
    }.getOrNull()

    /**
     * Persist one credential pair (one write per connect at most; values
     * never logged). An empty value removes its key in [EncryptedStore], so
     * blanking a field also unstores it.
     */
    fun put(profileId: Long, username: String, password: String) {
        runCatching {
            EncryptedStore.put("$PREFIX${profileId}-user", username)
            EncryptedStore.put("$PREFIX${profileId}-pass", password)
        }
    }

    /**
     * code134 parity: erasing a profile erases its saved credentials too —
     * no stale secrets stay at rest after [OvpnRepository.remove].
     */
    fun remove(profileId: Long) {
        runCatching {
            EncryptedStore.put("$PREFIX${profileId}-user", "")
            EncryptedStore.put("$PREFIX${profileId}-pass", "")
        }
    }
}
