package com.zapret.droid.proxy

import com.zapret.droid.strategies.*
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Safe stream-level adaptation. A Java Socket is an ordinary TCP connection;
 * forged TLS bytes written to its OutputStream REACH THE SERVER and corrupt
 * TLS. Raw nfqws2 packet injection is not supported by this implementation.
 */
class DpiBypass(private val strategy: Strategy) {

    fun applyOnConnect(socket: Socket, clientData: ByteArray, out: OutputStream) {
        socket.tcpNoDelay = true
        // The only safe technique in a stream proxy is splitting real data.
        // Never send fabricated TLS/QUIC/HTTP bytes to the upstream socket.
        val wantsSplit = strategy.dpiDesync.any {
            it == DesyncMethod.MULTISPLIT || it == DesyncMethod.FAKEDSPLIT ||
                it == DesyncMethod.MULTIDISORDER || it == DesyncMethod.HOSTFAKESPLIT ||
                it == DesyncMethod.SYNDATA
        }
        if (!wantsSplit || clientData.size < 2) {
            out.write(clientData)
            out.flush()
            return
        }
        val position = when (strategy.splitPos) {
            SplitPos.POS_1 -> 1
            SplitPos.POS_2 -> 2
            SplitPos.MIDSLD -> FakePackets.findSniMidSld(clientData)
            SplitPos.SNIEXT_PLUS_1 -> FakePackets.findSniOffset(clientData).let {
                if (it >= 0) it + 1 else clientData.size / 2
            }
        }.coerceIn(1, clientData.size - 1)
        out.write(clientData, 0, position)
        out.flush()
        out.write(clientData, position, clientData.size - position)
        out.flush()
    }

    fun applyOnUdpSend(socket: DatagramSocket, realDst: InetSocketAddress, payload: ByteArray) {
        // A forged QUIC datagram delivered to the real destination can break
        // the connection. Send only the real packet until we have raw injection.
        socket.send(DatagramPacket(payload, payload.size, realDst))
    }
}
