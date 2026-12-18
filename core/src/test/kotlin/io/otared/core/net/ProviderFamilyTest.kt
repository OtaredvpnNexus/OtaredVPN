package io.otared.core.net

import org.junit.Assert.assertEquals
import org.junit.Test

class ProviderFamilyTest {
    @Test
    fun `family is the seven provider servers`() {
        val hosts = ProviderFamily.hosts()
        assertEquals(7, hosts.size)
        assertEquals("s1dl.andromobile.online", hosts.first())
        assertEquals("s7dl.andromobile.online", hosts.last())
        assertEquals(ProviderFamily.SUFFIX, "andromobile.online")
    }
}
