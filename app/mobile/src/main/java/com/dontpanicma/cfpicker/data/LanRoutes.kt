package com.dontpanicma.cfpicker.data

import java.math.BigInteger
import java.net.InetAddress

/**
 * Routes that let local networks go around the VPN.
 *
 * Android has no "exclude route" call below API 33, so the full default route
 * is replaced by the complement of the LAN ranges: the same prefix tree with
 * every local subnet cut out. The app then reaches printers, routers and local
 * servers directly while all other traffic still enters the tunnel.
 */
object LanRoutes {

    data class Prefix(val address: String, val bits: Int)

    /** Private, carrier-grade NAT and link-local ranges that stay outside the tunnel. */
    private val IPV4_LAN = listOf(
        "10.0.0.0" to 8,
        "100.64.0.0" to 10,
        "169.254.0.0" to 16,
        "172.16.0.0" to 12,
        "192.168.0.0" to 16,
    )

    private val IPV6_LAN = listOf(
        "fc00::" to 7,
        "fe80::" to 10,
    )

    fun ipv4Complement(): List<Prefix> = complement(32, IPV4_LAN)

    fun ipv6Complement(): List<Prefix> = complement(128, IPV6_LAN)

    internal fun complement(maxBits: Int, excluded: List<Pair<String, Int>>): List<Prefix> {
        val ranges = excluded.map { (address, bits) -> Net(parse(address), bits) }
        var left = listOf(Net(BigInteger.ZERO, 0))
        for (range in ranges) {
            left = left.flatMap { subtract(it, range, maxBits) }
        }
        return left.map { Prefix(format(it.base, maxBits, it.bits), it.bits) }
    }

    private data class Net(val base: BigInteger, val bits: Int)

    private fun subtract(prefix: Net, excluded: Net, maxBits: Int): List<Net> {
        val shorter = minOf(prefix.bits, excluded.bits)
        val mask = mask(shorter, maxBits)
        if (prefix.base.and(mask) != excluded.base.and(mask)) return listOf(prefix)
        // The excluded range covers this prefix whole.
        if (excluded.bits <= prefix.bits) return emptyList()
        // The excluded range sits inside this prefix: split the prefix in two.
        if (prefix.bits >= maxBits) return emptyList()
        val hostBit = BigInteger.ONE.shiftLeft(maxBits - prefix.bits - 1)
        val left = Net(prefix.base, prefix.bits + 1)
        val right = Net(prefix.base.add(hostBit), prefix.bits + 1)
        return subtract(left, excluded, maxBits) + subtract(right, excluded, maxBits)
    }

    private fun mask(bits: Int, maxBits: Int): BigInteger {
        if (bits <= 0) return BigInteger.ZERO
        return BigInteger.ONE.shiftLeft(maxBits).subtract(BigInteger.ONE)
            .shiftRight(maxBits - bits)
            .shiftLeft(maxBits - bits)
    }

    private fun parse(address: String): BigInteger {
        val raw = InetAddress.getByName(address).address
        return BigInteger(1, raw)
    }

    private fun format(base: BigInteger, maxBits: Int, bits: Int): String {
        val size = maxBits / 8
        val full = base.toByteArray()
        val bytes = ByteArray(size)
        val start = maxOf(0, full.size - size)
        System.arraycopy(full, start, bytes, size - (full.size - start), full.size - start)
        return InetAddress.getByAddress(bytes).hostAddress.orEmpty()
    }
}
