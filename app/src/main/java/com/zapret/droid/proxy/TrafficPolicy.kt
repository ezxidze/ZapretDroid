package com.zapret.droid.proxy

import com.zapret.droid.strategies.Strategy

/**
 * A full-tunnel VPN must forward EVERY valid TCP/UDP flow. The configured
 * ports select DPI processing, never whether a packet can reach the internet.
 */
object TrafficPolicy {
    fun applyTcpBypass(strategy: Strategy, destinationPort: Int): Boolean =
        strategy.id != "passthrough" && destinationPort in strategy.tcpPorts

    fun applyUdpBypass(strategy: Strategy, destinationPort: Int): Boolean =
        strategy.id != "passthrough" && destinationPort in strategy.udpPorts
}
