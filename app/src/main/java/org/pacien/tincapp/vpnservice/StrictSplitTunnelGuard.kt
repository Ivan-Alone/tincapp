/*
 * Tinc Mesh VPN: Android client and user interface
 * Copyright (C) 2017-2026 Euxane P. TRAN-GIRARD
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package org.pacien.tincapp.vpnservice

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.Build
import android.os.Process
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.pacien.tincapp.BuildConfig
import org.pacien.tincapp.context.App
import org.slf4j.LoggerFactory

/**
 * Userspace strict split-tunnel filter.
 *
 * When per-app routing is active, the tincd process asks this guard (over an
 * abstract Unix socket) whether a given 5-tuple is allowed to enter the tunnel.
 * Unresolved owners are denied. The guard is only started when needed; when it
 * is not running the C side does no filtering at all.
 *
 * Protocol v1 (fixed-size request):
 *   u8  version (=1)
 *   u8  protocol (IPPROTO_*)
 *   u8  family  (4 or 6)
 *   u8  reserved
 *   u16 src_port (network order)
 *   u16 dst_port (network order)
 *   u8[16] src_addr
 *   u8[16] dst_addr
 * Response: single u8 (0 = deny, 1 = allow)
 */
class StrictSplitTunnelGuard(
  private val context: Context,
  private val allowedPackages: Set<String>,
  private val disallowedPackages: Set<String>,
) {
  private val log by lazy { LoggerFactory.getLogger(this.javaClass)!! }
  private val running = AtomicBoolean(false)
  private var serverJob: Job? = null
  private var serverSocket: LocalServerSocket? = null

  /** Include-mode when only allowed list is non-empty; exclude-mode otherwise. */
  private val includeMode: Boolean =
    allowedPackages.isNotEmpty() && disallowedPackages.isEmpty()

  val socketName: String = SOCKET_NAME

  fun start(scope: CoroutineScope) {
    if (!running.compareAndSet(false, true)) return
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
      log.warn("Strict split-tunnel requires API 29+; filter will deny unresolved owners")
    }

    serverJob = scope.launch(Dispatchers.IO) {
      try {
        val server = LocalServerSocket(SOCKET_NAME)
        serverSocket = server
        log.info("Strict split-tunnel guard listening on @$SOCKET_NAME (include=$includeMode)")

        while (isActive && running.get()) {
          try {
            val client = server.accept()
            launch { handleClient(client) }
          } catch (e: IOException) {
            if (running.get()) log.error("Accept failed", e)
            break
          }
        }
      } catch (e: Exception) {
        log.error("Failed to start strict filter socket", e)
      } finally {
        running.set(false)
      }
    }
  }

  fun stop() {
    if (!running.compareAndSet(true, false)) return
    try {
      serverSocket?.close()
    } catch (_: Exception) {
    }
    serverSocket = null
    serverJob?.cancel()
    serverJob = null
    log.info("Strict split-tunnel guard stopped")
  }

  private suspend fun handleClient(socket: LocalSocket) = withContext(Dispatchers.IO) {
    try {
      // Only accept connections from our own UID (tincd runs as the app)
      if (socket.peerCredentials.uid != App.getApplicationInfo().uid) {
        log.warn("Rejecting filter client with UID ${socket.peerCredentials.uid}")
        socket.close()
        return@withContext
      }

      val input = DataInputStream(socket.inputStream)
      val output = DataOutputStream(socket.outputStream)

      while (running.get()) {
        val version = input.readUnsignedByte()
        if (version != PROTOCOL_VERSION) {
          log.warn("Unsupported filter protocol version $version")
          output.writeByte(0)
          output.flush()
          break
        }

        val protocol = input.readUnsignedByte()
        val family = input.readUnsignedByte()
        input.readUnsignedByte() // reserved

        val srcPort = input.readUnsignedShort()
        val dstPort = input.readUnsignedShort()

        val srcAddrBytes = ByteArray(16)
        val dstAddrBytes = ByteArray(16)
        input.readFully(srcAddrBytes)
        input.readFully(dstAddrBytes)

        val allow = isAllowed(protocol, family, srcAddrBytes, srcPort, dstAddrBytes, dstPort)
        output.writeByte(if (allow) 1 else 0)
        output.flush()
      }
    } catch (e: IOException) {
      // client disconnected — normal
    } catch (e: Exception) {
      log.error("Error handling filter client", e)
    } finally {
      try {
        socket.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun isAllowed(
    protocol: Int,
    family: Int,
    srcAddr: ByteArray,
    srcPort: Int,
    dstAddr: ByteArray,
    dstPort: Int,
  ): Boolean {
    // Only TCP/UDP can be resolved by the platform API.
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) {
      // ICMP and others: deny under strict mode (cannot attribute owner).
      return false
    }

    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
      return false
    }

    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    val local = try {
      InetSocketAddress(addrFromBytes(family, srcAddr), srcPort)
    } catch (e: Exception) {
      return false
    }
    val remote = try {
      InetSocketAddress(addrFromBytes(family, dstAddr), dstPort)
    } catch (e: Exception) {
      return false
    }

    val uid = try {
      cm.getConnectionOwnerUid(protocol, local, remote)
    } catch (e: SecurityException) {
      log.warn("getConnectionOwnerUid security exception", e)
      return false
    } catch (e: IllegalArgumentException) {
      return false
    } catch (e: Exception) {
      log.error("getConnectionOwnerUid failed", e)
      return false
    }

    // Same rule as the old NativePacketRelay: unresolved owner → deny.
    // That is what blocks SO_BINDTODEVICE bypass from apps outside the VPN.
    // System DNS (netd) usually resolves to a real UID and is allowed here.
    if (uid == Process.INVALID_UID) {
      return false
    }

    val packages = context.packageManager.getPackagesForUid(uid) ?: emptyArray()

    // System components (netd, etc.) often have no user-visible packages.
    // Allow them so VPN DNS and other system traffic on the TUN still works.
    if (packages.isEmpty()) {
      return true
    }

    return if (includeMode) {
      packages.any { it in allowedPackages }
    } else {
      // Exclude mode (or both lists / force-on with empty lists):
      // allow unless any package is explicitly disallowed.
      packages.none { it in disallowedPackages }
    }
  }

  private fun addrFromBytes(family: Int, bytes: ByteArray): InetAddress {
    return when (family) {
      4 -> InetAddress.getByAddress(bytes.copyOfRange(0, 4))
      6 -> InetAddress.getByAddress(bytes)
      else -> throw IllegalArgumentException("Unsupported address family $family")
    }
  }

  companion object {
    const val PROTOCOL_VERSION = 1
    const val IPPROTO_TCP = 6
    const val IPPROTO_UDP = 17
    const val SOCKET_NAME = "${BuildConfig.APPLICATION_ID}.daemon.filter"

    /**
     * Returns a guard according to [mode]:
     * - AUTO: only when per-app lists are non-empty
     * - ON: always
     * - OFF: never
     *
     * When forced ON with empty lists, exclude-mode with an empty disallowed set
     * is used: any resolvable owner under this VPN is allowed; unresolved
     * (INVALID_UID) owners are still denied — which is what blocks SO_BINDTODEVICE
     * bypasses from apps outside the VPN.
     */
    fun createIfNeeded(
      context: Context,
      allowed: List<String>,
      disallowed: List<String>,
      mode: org.pacien.tincapp.config.StrictSplitTunnelingMode =
        org.pacien.tincapp.config.StrictSplitTunnelingMode.AUTO,
    ): StrictSplitTunnelGuard? {
      val hasPerApp = allowed.isNotEmpty() || disallowed.isNotEmpty()
      val enable = when (mode) {
        org.pacien.tincapp.config.StrictSplitTunnelingMode.OFF -> false
        org.pacien.tincapp.config.StrictSplitTunnelingMode.ON -> true
        org.pacien.tincapp.config.StrictSplitTunnelingMode.AUTO -> hasPerApp
      }
      if (!enable) return null
      return StrictSplitTunnelGuard(
        context,
        allowed.toSet(),
        disallowed.toSet(),
      )
    }
  }
}
