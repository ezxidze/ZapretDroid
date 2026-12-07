package com.zapret.droid.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.Context
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.zapret.droid.MainActivity
import com.zapret.droid.R
import com.zapret.droid.proxy.*
import com.zapret.droid.strategies.Strategy
import com.zapret.droid.strategies.StrategyPresets
import kotlinx.coroutines.*
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicLong
import java.net.Inet4Address

class ZapretVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.zapret.droid.START"
        const val ACTION_STOP = "com.zapret.droid.STOP"
        const val EXTRA_STRATEGY_ID = "strategy_id"
        const val EXTRA_TELEGRAM_ENABLED = "telegram_enabled"
        private const val CHANNEL_ID = "zapret_vpn"
        private const val NOTIFICATION_ID = 1

        @Volatile var isRunning = false
            private set
        @Volatile var currentStrategyId: String = ""
            private set

        val logBuffer = ArrayDeque<String>(500)
        var onLogUpdate: ((String) -> Unit)? = null

        fun log(msg: String) {
            synchronized(logBuffer) {
                logBuffer.add(msg)
                if (logBuffer.size > 500) logBuffer.removeFirst()
            }
            onLogUpdate?.invoke(msg)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tcpHandler: TcpProxyHandler? = null
    private var udpHandler: UdpProxyHandler? = null
    private var telegramProxy: TelegramWsProxy? = null
    private var tunnelJob: Job? = null
    private var cleanupJob: Job? = null
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val packetsIn = AtomicLong()
    private val packetsOut = AtomicLong()
    private val packetsTcp = AtomicLong()
    private val packetsUdp = AtomicLong()
    private val packetsDropped = AtomicLong()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val strategyId = intent.getStringExtra(EXTRA_STRATEGY_ID) ?: "general"
                val telegramEnabled = intent.getBooleanExtra(EXTRA_TELEGRAM_ENABLED, true)
                val strategy = StrategyPresets.ALL.find { it.id == strategyId } ?: StrategyPresets.GENERAL
                startVpn(strategy, telegramEnabled)
            }
        }
        return START_STICKY
    }

    private fun startVpn(strategy: Strategy, telegramEnabled: Boolean) {
        if (isRunning) {
            log("VPN already running, stop before selecting a new strategy")
            return
        }
        DomainLists.load(this)
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification(strategy.name))

        // Preserve the currently working Wi-Fi/mobile DNS if possible.
        // Hardcoding 1.1.1.1 can fail on networks which block external DNS.
        val connectivity = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val dnsServers = try {
            val previousNetwork = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                connectivity.activeNetwork
            } else null
            val properties = previousNetwork?.let { connectivity.getLinkProperties(it) }
            properties?.dnsServers?.filterIsInstance<Inet4Address>()
                ?.distinctBy { it.hostAddress }?.take(2).orEmpty()
        } catch (_: Exception) { emptyList() }
        val builder = Builder()
            .setSession("ZapretDroid")
            .addAddress("10.0.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .setMtu(1500)
            .setBlocking(true)
        if (dnsServers.isNotEmpty()) {
            dnsServers.forEach { builder.addDnsServer(it) }
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("8.8.8.8")
        }
        log("VPN DNS: " + if (dnsServers.isNotEmpty()) {
            dnsServers.joinToString { it.hostAddress ?: "?" }
        } else "1.1.1.1, 8.8.8.8 (fallback)")

        // Exclude our own app from VPN to prevent loops
        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}

        vpnInterface = builder.establish() ?: run {
            log("Failed to establish VPN interface")
            stopSelf()
            return
        }

        currentStrategyId = strategy.id
        isRunning = true

        tcpHandler = TcpProxyHandler(this, strategy) { log(it) }
        udpHandler = UdpProxyHandler(this, strategy) { log(it) }

        if (telegramEnabled && strategy.telegramEnabled) {
            telegramProxy = TelegramWsProxy(this) { log(it) }
            scope.launch { telegramProxy?.start() }
        }

        log("ZapretDroid started — strategy: ${strategy.name}")
        log("Full IPv4 forwarding enabled (all TCP/UDP ports)")
        if (strategy.id == "passthrough") {
            log("Diagnostic mode: DPI changes disabled")
        } else {
            log("DPI TCP targets: ${strategy.tcpPorts.joinToString()}; " +
                "raw fake-packet injection is not supported")
        }

        tunnelJob = scope.launch { runTunnel() }
        cleanupJob = scope.launch {
            while (isActive) {
                delay(10_000)
                udpHandler?.cleanup()
                log("VPN stats: in=${packetsIn.get()}, out=${packetsOut.get()}, " +
                    "tcp=${packetsTcp.get()}, udp=${packetsUdp.get()}, dropped=${packetsDropped.get()}")
            }
        }
    }

    private suspend fun runTunnel() {
        val pfd = vpnInterface ?: return
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(32768)

        val writeTun: (ByteArray) -> Unit = { packet ->
            try {
                synchronized(outputStream) {
                    outputStream.write(packet)
                    packetsOut.incrementAndGet()
                }
            } catch (e: Exception) {
                if (isRunning) log("TUN write error: ${e.message}")
            }
        }

        log("TUN tunnel running")
        try {
            while (currentCoroutineContext().isActive && isRunning) {
                val n = try { inputStream.read(buf) } catch (_: Exception) { break }
                if (n <= 0) continue
                packetsIn.incrementAndGet()
                // Excluding our app from the VPN plus protect() keeps
                // outgoing TCP/UDP sockets from looping back into tun0.
                val packet = buf.copyOf(n)
                if (!PacketUtils.isValidIpv4Packet(packet)) {
                    packetsDropped.incrementAndGet()
                    continue
                }
                val ipv4Packet = packet.copyOf(PacketUtils.ipTotalLength(packet))
                when (PacketUtils.parseIpProtocol(ipv4Packet)) {
                    6 -> {
                        packetsTcp.incrementAndGet()
                        tcpHandler?.handlePacket(ipv4Packet, writeTun)
                    }
                    17 -> {
                        packetsUdp.incrementAndGet()
                        udpHandler?.handlePacket(ipv4Packet, writeTun)
                    }
                    else -> packetsDropped.incrementAndGet()
                }
            }
        } catch (e: Exception) {
            log("TUN processing failed: ${e.message}")
        } finally {
            log("TUN tunnel stopped")
        }
    }

    private fun stopVpn() {
        isRunning = false
        tunnelJob?.cancel()
        cleanupJob?.cancel()
        tcpHandler?.shutdown()
        udpHandler?.shutdown()
        scope.launch { telegramProxy?.stop() }
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        log("ZapretDroid stopped")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        log("VPN permission revoked")
        stopVpn()
    }

    override fun onDestroy() {
        stopVpn()
        scope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Zapret VPN", NotificationManager.IMPORTANCE_LOW
            ).apply { description = "DPI bypass VPN service" }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(strategyName: String): Notification {
        val stopIntent = PendingIntent.getService(
            this, 0,
            Intent(this, ZapretVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ZapretDroid активен")
            .setContentText("Стратегия: $strategyName")
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentIntent(openIntent)
            .addAction(R.drawable.ic_stop, "Стоп", stopIntent)
            .setOngoing(true)
            .build()
    }
}
