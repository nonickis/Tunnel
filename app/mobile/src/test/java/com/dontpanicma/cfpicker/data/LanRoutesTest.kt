package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.net.InetAddress

class LanRoutesTest {

    private fun covered(ip: String, prefixes: List<LanRoutes.Prefix>): Boolean {
        val value = BigInteger(1, InetAddress.getByName(ip).address)
        val maxBits = InetAddress.getByName(ip).address.size * 8
        return prefixes.any { prefix ->
            if (prefix.bits == 0) return@any true
            val mask = BigInteger.ONE.shiftLeft(maxBits).subtract(BigInteger.ONE)
                .shiftRight(maxBits - prefix.bits)
                .shiftLeft(maxBits - prefix.bits)
            val base = BigInteger(1, InetAddress.getByName(prefix.address).address)
            value.and(mask) == base.and(mask)
        }
    }

    @Test
    fun ipv4ComplementCutsOutPrivateRanges() {
        val routes = LanRoutes.ipv4Complement()
        listOf(
            "10.0.0.1", "10.255.255.254", "100.64.0.1", "100.127.255.254",
            "169.254.0.1", "172.16.0.1", "172.31.255.254", "192.168.0.1", "192.168.255.254",
        ).forEach { ip -> assertFalse("$ip must be local", covered(ip, routes)) }
        listOf("1.1.1.1", "8.8.8.8", "11.0.0.1", "100.63.255.254", "100.128.0.1",
            "172.15.255.254", "172.32.0.1", "192.167.255.254", "192.169.0.1").forEach { ip ->
            assertTrue("$ip must go through the tunnel", covered(ip, routes))
        }
    }

    @Test
    fun ipv4ComplementCoversEveryNonLocalAddress() {
        val routes = LanRoutes.ipv4Complement()
        val coveredCount = routes.fold(BigInteger.ZERO) { sum, prefix ->
            sum.add(BigInteger.ONE.shiftLeft(32 - prefix.bits))
        }
        val excluded = listOf(8, 10, 16, 12, 16).fold(BigInteger.ZERO) { sum, bits ->
            sum.add(BigInteger.ONE.shiftLeft(32 - bits))
        }
        assertEquals(BigInteger.ONE.shiftLeft(32).subtract(excluded), coveredCount)
    }

    @Test
    fun ipv6ComplementCutsOutLocalRanges() {
        val routes = LanRoutes.ipv6Complement()
        listOf("fc00::1", "fd12:3456::1", "fe80::1").forEach { ip ->
            assertFalse("$ip must be local", covered(ip, routes))
        }
        listOf("2606:4700:4700::1111", "2001:4860:4860::8888").forEach { ip ->
            assertTrue("$ip must go through the tunnel", covered(ip, routes))
        }
        val coveredCount = routes.fold(BigInteger.ZERO) { sum, prefix ->
            sum.add(BigInteger.ONE.shiftLeft(128 - prefix.bits))
        }
        val excluded = BigInteger.ONE.shiftLeft(128 - 7).add(BigInteger.ONE.shiftLeft(128 - 10))
        assertEquals(BigInteger.ONE.shiftLeft(128).subtract(excluded), coveredCount)
    }
}
