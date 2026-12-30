package com.newvpn.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HevTProxyConfigTest {
    @Test
    fun rendersHev2210Socks5CredentialKeysAndMapdns() {
        val config = HevTProxyConfig.render(41009, "nv-test_user", "test-pass")

        assertTrue(config.contains("socks5:\n  port: 41009\n  address: '127.0.0.1'\n  udp: 'udp'\n  username: 'nv-test_user'\n  password: 'test-pass'\n"))
        assertTrue(config.contains("mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 10000\n"))
        assertEquals("socks5={port:41009,address:127.0.0.1,udp:udp,username:<redacted>,password:<redacted>}, mapdns=198.18.0.2:53", HevTProxyConfig.redactedSummary(41009, "nv-test_user", "test-pass"))
    }

    @Test
    fun omitsBothCredentialsWhenAuthenticationIsDisabled() {
        val config = HevTProxyConfig.render(10808, "", "")

        assertTrue(config.contains("socks5:\n  port: 10808\n  address: '127.0.0.1'\n  udp: 'udp'\nmapdns:"))
        assertFalse(config.contains("username:"))
        assertFalse(config.contains("password:"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsPartialCredentials() {
        HevTProxyConfig.render(41009, "nv-test_user", "")
    }
}
