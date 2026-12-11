package com.fernanda.adblock

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import kotlin.concurrent.thread

class AdBlockVpnService : VpnService() {
    companion object { var onState: ((Boolean) -> Unit)? = null }
    private var tun: ParcelFileDescriptor? = null
    private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            "STOP" -> stopVpn()
            "START" -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (running) return
        val builder = Builder()
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .setSession("AdBlock DNS")
            .setMtu(1500)
        tun = builder.establish() ?: return
        running = true
        onState?.invoke(true)
        thread { loop() }
    }

    private fun stopVpn() {
        running = false
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        onState?.invoke(false)
        stopSelf()
    }

    private fun loop() {
        val fd = tun?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)
        val buf = ByteArray(32767)
        while (running) {
            val len = try { input.read(buf) } catch (_: Exception) { break }
            if (len <= 0) continue
            val packet = buf.copyOf(len)
            handlePacket(packet, output)
        }
    }

    // IPv4 + UDP + DNS (porta 53) apenas. Outros pacotes: descartados (bloqueio DNS-only).
    private fun handlePacket(packet: ByteArray, output: FileOutputStream) {
        if (packet.size < 28) return
        if ((packet[0].toInt() shr 4) != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (packet[9].toInt() != 17) return // UDP
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return
        val dnsStart = ihl + 8
        if (packet.size <= dnsStart + 12) return
        val host = parseDnsHost(packet, dnsStart) ?: return
        val id = packet.copyOfRange(dnsStart, dnsStart + 2)
        if (Blocklist.isBlocked(host)) {
            // NXDOMAIN
            val resp = buildDnsResponse(packet, dnsStart, id, 3)
            sendPacket(output, srcIp, dstIp, srcPort, dstPort, resp)
        } else {
            thread {
                try {
                    val sock = DatagramSocket()
                    sock.soTimeout = 5000
                    val req = DatagramPacket(packet.copyOfRange(dnsStart, packet.size), packet.size - dnsStart, InetAddress.getByName("8.8.8.8"), 53)
                    sock.send(req)
                    val rbuf = ByteArray(4096)
                    val rpack = DatagramPacket(rbuf, rbuf.size)
                    sock.receive(rpack)
                    sock.close()
                    sendPacket(output, srcIp, dstIp, srcPort, dstPort, rpack.data.copyOf(rpack.length))
                } catch (_: Exception) {}
            }
        }
    }

    private fun parseDnsHost(packet: ByteArray, start: Int): String? {
        var pos = start + 12
        val labels = mutableListOf<String>()
        while (pos < packet.size) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) break
            if (len >= 192) break
            if (pos + 1 + len > packet.size) return null
            labels.add(String(packet, pos + 1, len))
            pos += 1 + len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".")
    }

    private fun buildDnsResponse(packet: ByteArray, dnsStart: Int, id: ByteArray, rcode: Int): ByteArray {
        val q = packet.copyOfRange(dnsStart, packet.size)
        val resp = ByteArray(q.size)
        q.copyInto(resp)
        resp[0] = id[0]; resp[1] = id[1]
        resp[2] = 0x81.toByte(); resp[3] = (0x80 or rcode).toByte()
        resp[6] = 0; resp[7] = 0 // ANCOUNT=0
        resp[8] = 0; resp[9] = 0 // NSCOUNT=0
        resp[10] = 0; resp[11] = 0 // ARCOUNT=0
        return resp
    }

    private fun sendPacket(output: FileOutputStream, srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, dnsPayload: ByteArray) {
        // Monta IP reverso: src=destino original, dst=origem original, UDP reverso
        val total = 20 + 8 + dnsPayload.size
        val p = ByteArray(total)
        p[0] = 0x45; p[1] = 0
        p[2] = (total shr 8).toByte(); p[3] = total.toByte()
        p[4] = 0; p[5] = 0; p[6] = 0x40; p[7] = 0
        p[8] = 64; p[9] = 17
        // checksum zerado para simplificação (Android aceita em TUN local na maioria dos kernels; recalcular se falhar)
        p[10] = 0; p[11] = 0
        dstIp.copyInto(p, 12) // src = antigo dst (8.8.8.8 / gateway)
        srcIp.copyInto(p, 16) // dst = cliente 10.0.0.2
        val udp = 20
        p[udp] = (dstPort shr 8).toByte(); p[udp + 1] = dstPort.toByte()
        p[udp + 2] = (srcPort shr 8).toByte(); p[udp + 3] = srcPort.toByte()
        val ulen = 8 + dnsPayload.size
        p[udp + 4] = (ulen shr 8).toByte(); p[udp + 5] = ulen.toByte()
        p[udp + 6] = 0; p[udp + 7] = 0
        dnsPayload.copyInto(p, udp + 8)
        // IP checksum
        var sum = 0
        for (i in 0 until 20 step 2) sum += ((p[i].toInt() and 0xFF) shl 8) or (p[i + 1].toInt() and 0xFF)
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val chk = sum.inv() and 0xFFFF
        p[10] = (chk shr 8).toByte(); p[11] = chk.toByte()
        try { output.write(p) } catch (_: Exception) {}
    }

    override fun onDestroy() { stopVpn(); super.onDestroy() }
}
