package com.zapret.droid.proxy

import com.zapret.droid.strategies.StrategyPresets
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.Socket

class NetworkCoreTest {
    private val source = PacketUtils.ipToBytes("10.0.0.2")
    private val destination = PacketUtils.ipToBytes("127.0.0.1")

    @Test fun dnsPort53IsNotTreatedAsDpiTarget() {
        assertFalse(TrafficPolicy.applyUdpBypass(StrategyPresets.GENERAL, 53))
        assertTrue(TrafficPolicy.applyUdpBypass(StrategyPresets.GENERAL, 443))
        assertFalse(TrafficPolicy.applyUdpBypass(StrategyPresets.PASSTHROUGH, 443))
    }

    @Test fun passthroughDisablesTcpDpi() {
        assertFalse(TrafficPolicy.applyTcpBypass(StrategyPresets.PASSTHROUGH, 443))
        assertTrue(TrafficPolicy.applyTcpBypass(StrategyPresets.GENERAL, 443))
        assertFalse(TrafficPolicy.applyTcpBypass(StrategyPresets.GENERAL, 53))
    }

    @Test fun validDnsPacketAndMalformedFragment() {
        val packet = PacketUtils.buildIpUdpPacket(source, destination, 33333, 53, "test".toByteArray())
        assertTrue(PacketUtils.isValidIpv4Packet(packet))
        assertEquals(53, PacketUtils.parseUdpDstPort(packet, 20))
        assertArrayEquals("test".toByteArray(), PacketUtils.parseUdpPayload(packet, 20))
        val fragment = packet.clone().also { it[6] = 0x20 }
        assertFalse(PacketUtils.isValidIpv4Packet(fragment))
        val truncated = packet.copyOf(24)
        assertFalse(PacketUtils.isValidIpv4Packet(truncated))
    }

    @Test fun tcpPacketValidation() {
        val packet = PacketUtils.buildIpTcpPacket(
            source, destination, 2222, 443, 100, 0, PacketUtils.FLAG_SYN
        )
        assertTrue(PacketUtils.isValidIpv4Packet(packet))
        assertEquals(443, PacketUtils.parseTcpDstPort(packet, 20))
    }

    @Test fun fakeStrategyDoesNotInjectFakeBytesIntoRealSocket() {
        val original = "TLS client payload".toByteArray()
        val captured = ByteArrayOutputStream()
        DpiBypass(StrategyPresets.GENERAL).applyOnConnect(Socket(), original, captured)
        assertArrayEquals(original, captured.toByteArray())
    }
}
