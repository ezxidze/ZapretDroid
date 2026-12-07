package com.zapret.droid.proxy

import android.net.VpnService
import com.zapret.droid.strategies.Strategy
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadLocalRandom

/**
 * Minimal TCP-to-socket bridge for Android VpnService.
 *
 * The original version discarded non-strategy ports, emitted 16 KiB IP frames
 * despite MTU 1500, and wrote forged TLS bytes into real connections.
 * This implementation forwards all TCP ports, sends MTU-sized responses, and
 * waits for client ACKs before advancing to the next response window.
 * This is still a small user-space TCP bridge, NOT a production TCP stack.
 */
class TcpProxyHandler(
    private val vpnService: VpnService,
    private val strategy: Strategy,
    private val onLog: (String) -> Unit
) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val activeConnections = ConcurrentHashMap<ConnectionKey, TcpSession>()
    private val connecting = ConcurrentHashMap.newKeySet<ConnectionKey>()

    companion object {
        private const val SEQ_MASK = 0xFFFFFFFFL
        private const val MAX_SEGMENT = 1200   // under IPv4 MTU 1500 including headers
        private const val RESPONSE_WINDOW = 7200
        private const val ACK_TIMEOUT_MS = 1200L
        private const val ACK_RETRIES = 4
    }

    private class TcpSession(
        val key: ConnectionKey,
        @Volatile var clientSeq: Long,
        @Volatile var serverSeq: Long,
        val serverIsn: Long,
        val realSocket: Socket
    ) {
        val clientWriteMutex = Mutex()
        val acknowledgements = Channel<Long>(Channel.UNLIMITED)
        var firstClientPayload = true
        @Volatile var closed = false

        fun close() {
            closed = true
            acknowledgements.close()
            try { realSocket.close() } catch (_: Exception) {}
        }
    }

    fun handlePacket(buf: ByteArray, writeTun: (ByteArray) -> Unit) {
        val ipHL = PacketUtils.parseIpHeaderLen(buf)
        val srcIp = PacketUtils.parseIpSrc(buf)
        val dstIp = PacketUtils.parseIpDst(buf)
        val srcPort = PacketUtils.parseTcpSrcPort(buf, ipHL)
        val dstPort = PacketUtils.parseTcpDstPort(buf, ipHL)
        val seq = PacketUtils.parseTcpSeq(buf, ipHL)
        val ack = PacketUtils.parseTcpAck(buf, ipHL)
        val flags = PacketUtils.parseTcpFlags(buf, ipHL)
        val payload = PacketUtils.parseTcpPayload(buf, ipHL)
        val key = ConnectionKey(
            PacketUtils.bytesToIp(srcIp), srcPort,
            PacketUtils.bytesToIp(dstIp), dstPort, 6
        )

        if (flags and PacketUtils.FLAG_RST != 0) {
            activeConnections.remove(key)?.close()
            return
        }
        if (flags and PacketUtils.FLAG_SYN != 0 && flags and PacketUtils.FLAG_ACK == 0) {
            val existing = activeConnections[key]
            if (existing != null) {
                // Client retransmitted SYN while waiting for SYN-ACK.
                sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                    existing.serverIsn, existing.clientSeq,
                    PacketUtils.FLAG_SYN or PacketUtils.FLAG_ACK)
            } else if (connecting.add(key)) {
                scope.launch {
                    try { handleSyn(key, seq, srcIp, dstIp, srcPort, dstPort, writeTun) }
                    finally { connecting.remove(key) }
                }
            }
            return
        }

        val session = activeConnections[key] ?: return
        if (flags and PacketUtils.FLAG_ACK != 0) {
            session.acknowledgements.trySend(ack)
        }
        if (payload.isNotEmpty() || flags and PacketUtils.FLAG_FIN != 0) {
            scope.launch {
                session.clientWriteMutex.withLock {
                    if (session.closed) return@withLock
                    val alreadyReceived = ((session.clientSeq - seq) and SEQ_MASK)
                    val isInOrder = alreadyReceived == 0L
                    val isOverlap = alreadyReceived > 0L && alreadyReceived < payload.size.toLong()
                    if (isInOrder || isOverlap) {
                        val missing = if (isOverlap) {
                            payload.copyOfRange(alreadyReceived.toInt(), payload.size)
                        } else payload
                        if (missing.isNotEmpty()) {
                            try {
                                val out = session.realSocket.getOutputStream()
                                if (session.firstClientPayload && TrafficPolicy.applyTcpBypass(strategy, dstPort)) {
                                    session.firstClientPayload = false
                                    DpiBypass(strategy).applyOnConnect(session.realSocket, missing, out)
                                } else {
                                    session.firstClientPayload = false
                                    out.write(missing)
                                    out.flush()
                                }
                                session.clientSeq = ((session.clientSeq + missing.size) and SEQ_MASK)
                            } catch (e: Exception) {
                                onLog("TCP upstream write failed ${key.dstIp}:${key.dstPort}: ${e.message}")
                                closeSession(key)
                                return@withLock
                            }
                        }
                    }
                    val consumedFin = flags and PacketUtils.FLAG_FIN != 0 &&
                        ((seq + payload.size) and SEQ_MASK) == session.clientSeq
                    if (consumedFin) {
                        session.clientSeq = ((session.clientSeq + 1) and SEQ_MASK)
                    }
                    sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                        session.serverSeq, session.clientSeq, PacketUtils.FLAG_ACK)
                    if (consumedFin) {
                        try { session.realSocket.shutdownOutput() } catch (_: Exception) {}
                    }
                }
            }
        }
    }

    private suspend fun handleSyn(
        key: ConnectionKey,
        clientIsn: Long,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        val socket = Socket()
        try {
            if (!vpnService.protect(socket)) {
                throw IllegalStateException("VpnService.protect(TCP) returned false")
            }
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(key.dstIp, key.dstPort), 8_000)
            val serverIsn = ThreadLocalRandom.current().nextLong(SEQ_MASK + 1)
            val session = TcpSession(
                key, (clientIsn + 1) and SEQ_MASK,
                (serverIsn + 1) and SEQ_MASK, serverIsn, socket
            )
            activeConnections[key] = session
            sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                serverIsn, session.clientSeq, PacketUtils.FLAG_SYN or PacketUtils.FLAG_ACK)
            forwardServerToClient(session, srcIp, dstIp, srcPort, dstPort, writeTun)
        } catch (e: Exception) {
            if (scope.isActive) onLog("TCP connect failed ${key.dstIp}:${key.dstPort}: ${e.message}")
            sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                0L, (clientIsn + 1) and SEQ_MASK,
                PacketUtils.FLAG_RST or PacketUtils.FLAG_ACK)
        } finally {
            activeConnections.remove(key)?.close()
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private suspend fun forwardServerToClient(
        session: TcpSession,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        writeTun: (ByteArray) -> Unit
    ) {
        val input = session.realSocket.getInputStream()
        val buffer = ByteArray(RESPONSE_WINDOW)
        while (scope.isActive && !session.closed) {
            val size = try { input.read(buffer) } catch (_: Exception) { break }
            if (size < 0) break
            if (size == 0) continue
            val initialSeq = session.serverSeq
            val expectedAck = ((initialSeq + size) and SEQ_MASK)
            var acknowledged = false
            repeat(ACK_RETRIES) {
                if (acknowledged || session.closed) return@repeat
                var offset = 0
                while (offset < size && !session.closed) {
                    val chunkLen = minOf(MAX_SEGMENT, size - offset)
                    sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                        (initialSeq + offset) and SEQ_MASK,
                        session.clientSeq,
                        PacketUtils.FLAG_PSH or PacketUtils.FLAG_ACK,
                        buffer.copyOfRange(offset, offset + chunkLen))
                    offset += chunkLen
                }
                session.serverSeq = expectedAck
                val deadline = System.currentTimeMillis() + ACK_TIMEOUT_MS
                while (!acknowledged && !session.closed) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0L) break
                    val ack = withTimeoutOrNull(remaining) {
                        session.acknowledgements.receiveCatching().getOrNull()
                    } ?: break
                    // modulo-2^32 comparison; an old handshake ACK cannot match.
                    acknowledged = ((ack - expectedAck) and SEQ_MASK) < 0x80000000L
                }
            }
            if (!acknowledged) {
                onLog("TCP response ACK timeout ${session.key.dstIp}:${session.key.dstPort}")
                return
            }
        }
        if (!session.closed) {
            sendTcp(writeTun, dstIp, srcIp, dstPort, srcPort,
                session.serverSeq, session.clientSeq,
                PacketUtils.FLAG_FIN or PacketUtils.FLAG_ACK)
        }
    }

    private fun sendTcp(
        writeTun: (ByteArray) -> Unit,
        srcIp: ByteArray, dstIp: ByteArray,
        srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int,
        data: ByteArray = ByteArray(0)
    ) {
        writeTun(PacketUtils.buildIpTcpPacket(
            srcIp, dstIp, srcPort, dstPort, seq, ack, flags, payload = data
        ))
    }

    private fun closeSession(key: ConnectionKey) {
        activeConnections.remove(key)?.close()
    }

    fun shutdown() {
        scope.cancel()
        activeConnections.values.forEach { it.close() }
        activeConnections.clear()
        connecting.clear()
    }
}
