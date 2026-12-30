package dev.silentbridge.probe.lifecycle

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Tracks active networks via ConnectivityManager + NetworkCapabilities, explicitly distinguishing
 * validated Wi-Fi, local-only Wi-Fi (no internet), and cellular availability (F04, F06).
 */
class NetworkTracker(
    context: Context,
    private val onChange: (NetworkSnapshot) -> Unit = {},
) {
    enum class TransportKind {
        NONE,
        WIFI_VALIDATED,
        WIFI_LOCAL_ONLY,
        CELLULAR,
        ETHERNET,
        VPN,
        OTHER,
    }

    data class NetworkSnapshot(
        val primaryKind: TransportKind,
        val hasLocalOnlyWifi: Boolean,
        val hasCellular: Boolean,
        val hasInternetValidated: Boolean,
        val selectedNetworkHandle: Long?,
        val summary: String,
    )

    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val tracked = ConcurrentHashMap<Network, NetworkCapabilities>()
    private val running = AtomicReference(false)
    @Volatile
    var latestNetwork: Network? = null
        private set

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            cm.getNetworkCapabilities(network)?.let { tracked[network] = it }
            emitSnapshot()
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            tracked[network] = caps
            emitSnapshot()
        }

        override fun onLost(network: Network) {
            tracked.remove(network)
            emitSnapshot()
        }
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        // Remove INTERNET requirement so local-only Wi-Fi networks are visible (F04, F06).
        val request = NetworkRequest.Builder()
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        cm.registerNetworkCallback(request, callback)
        emitSnapshot()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { cm.unregisterNetworkCallback(callback) }
        tracked.clear()
        latestNetwork = null
    }

    fun snapshot(): NetworkSnapshot {
        var wifiLocalOnly: Network? = null
        var wifiValidated: Network? = null
        var cellular: Network? = null
        var ethernet: Network? = null
        var vpn: Network? = null
        var anyValidated = false

        for ((net, caps) in tracked) {
            val hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (isValidated) anyValidated = true

            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                vpn = net
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                if (hasInternet && isValidated) {
                    wifiValidated = net
                } else {
                    wifiLocalOnly = net
                }
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                cellular = net
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                ethernet = net
            }
        }

        // Also inspect active default network in case callback hasn't populated yet.
        if (tracked.isEmpty()) {
            val active = cm.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            if (active != null && caps != null) {
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) anyValidated = true
                when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                        if (anyValidated) wifiValidated = active else wifiLocalOnly = active
                    }
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> cellular = active
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ethernet = active
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> vpn = active
                }
            }
        }

        val (kind, selected) = when {
            wifiValidated != null -> TransportKind.WIFI_VALIDATED to wifiValidated
            wifiLocalOnly != null -> TransportKind.WIFI_LOCAL_ONLY to wifiLocalOnly
            ethernet != null -> TransportKind.ETHERNET to ethernet
            cellular != null -> TransportKind.CELLULAR to cellular
            vpn != null -> TransportKind.VPN to vpn
            tracked.isNotEmpty() -> TransportKind.OTHER to tracked.keys.firstOrNull()
            else -> TransportKind.NONE to null
        }

        latestNetwork = selected
        val summary = buildString {
            append(kind.name)
            if (wifiLocalOnly != null && cellular != null) {
                append(" [localOnlyWifi+cellularAvailable]")
            } else if (wifiLocalOnly != null) {
                append(" [localOnlyWifi]")
            } else if (cellular != null) {
                append(" [cellularAvailable]")
            }
            append(if (anyValidated) " validated=true" else " validated=false")
        }
        return NetworkSnapshot(
            primaryKind = kind,
            hasLocalOnlyWifi = wifiLocalOnly != null,
            hasCellular = cellular != null,
            hasInternetValidated = anyValidated,
            selectedNetworkHandle = selected?.networkHandle,
            summary = summary,
        )
    }

    private fun emitSnapshot() {
        onChange(snapshot())
    }
}
