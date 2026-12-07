package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import java.net.*
import java.util.concurrent.ConcurrentHashMap

class UdpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    data class UdpSession(
        val key: ConnectionKey,
        val socket: DatagramSocket,
        var lastActivity: Long = System.currentTimeMillis(),
        val job: Job? = null
    )

    private val sessions = ConcurrentHashMap<ConnectionKey, UdpSession>()
    private val sessionTimeoutMs = 30_000L

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseUdpSrcPort(buf, ipHL)
        val dstPort = PacketUtils.parseUdpDstPort(buf, ipHL)
        val payload = PacketUtils.parseUdpPayload(buf, ipHL)
        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort, 17
        )

        val session = try {
            sessions.getOrPut(key) {
                createSession(key, srcIp, dstIp, srcPort, dstPort, writeTun)
            }
        } catch (e: Exception) {
            onLog("UDP socket error ${key.dstIp}:${key.dstPort}: ${e.message}")
            return
        }
        session.lastActivity = System.currentTimeMillis()

        // Preserve request order (DNS replies can otherwise overtake retries).
        try {
            val dst = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
            if (TrafficPolicy.applyUdpBypass(strategy, dstPort)) {
                DpiBypass(strategy).applyOnUdpSend(session.socket, dst, payload)
            } else {
                session.socket.send(DatagramPacket(payload, payload.size, dst))
            }
        } catch (e: Exception) {
            onLog("UDP send error ${key.dstIp}:${key.dstPort}: ${e.message}")
            sessions.remove(key)
            session.socket.close()
        }
    }

    private fun createSession(
        key: ConnectionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ): UdpSession {
        val sock = DatagramSocket()
        if (!vpnService.protect(sock)) {
            sock.close()
            throw IllegalStateException("VpnService.protect(UDP) returned false")
        }
        sock.soTimeout = 2_000

        val job = scope.launch {
            val buffer = ByteArray(65507)
            while (isActive && !sock.isClosed) {
                try {
                    val pkt = DatagramPacket(buffer, buffer.size)
                    sock.receive(pkt)
                    val response = PacketUtils.buildIpUdpPacket(
                        srcIp = dstIp, dstIp = srcIp,
                        srcPort = dstPort, dstPort = srcPort,
                        payload = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
                    )
                    writeTun(response)
                } catch (_: SocketTimeoutException) {
                    // Check coroutine cancellation periodically.
                } catch (e: Exception) {
                    if (isActive && !sock.isClosed) {
                        onLog("UDP receive error ${key.dstIp}:${key.dstPort}: ${e.message}")
                    }
                    break
                }
            }
        }
        return UdpSession(key, sock, job = job)
    }

    fun cleanup() {
        val now = System.currentTimeMillis()
        sessions.entries.removeIf { (_, session) ->
            if (now - session.lastActivity > sessionTimeoutMs) {
                session.job?.cancel()
                session.socket.close()
                true
            } else false
        }
    }

    fun shutdown() {
        scope.cancel()
        sessions.values.forEach {
            it.job?.cancel()
            it.socket.close()
        }
        sessions.clear()
    }
}
