package io.otared.core.net

/**
 * The seven pinned provider servers (s1dl..s7dl) that make up the provider
 * family — used by the precheck dialer and the connection smoke tests to
 * enumerate the family's remotes deterministically.
 */
object ProviderFamily {

    const val SUFFIX: String = "andromobile.online"

    /** The seven provider servers, s1 first. */
    fun hosts(): List<String> = (1..7).map { "s${it}dl.$SUFFIX" }
}
