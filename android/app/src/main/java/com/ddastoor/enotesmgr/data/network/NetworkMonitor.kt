package com.ddastoor.enotesmgr.data.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Observes Android network connectivity via [ConnectivityManager.NetworkCallback] and
 * exposes the current validated online status as a hot [StateFlow].
 */
class NetworkMonitor(context: Context) : Closeable {
    private val connectivityManager: ConnectivityManager? =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val _isOnline = MutableStateFlow(checkCurrentlyOnline())
    val isOnline: StateFlow<Boolean> = _isOnline.asStateFlow()

    private val registered = AtomicBoolean(false)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            updateOnlineState()
        }

        override fun onLost(network: Network) {
            updateOnlineState()
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities,
        ) {
            updateOnlineState()
        }

        override fun onUnavailable() {
            _isOnline.value = false
        }
    }

    init {
        val cm = connectivityManager
        if (cm != null) {
            runCatching {
                cm.registerDefaultNetworkCallback(callback)
                registered.set(true)
            }
        }
    }

    fun unregister() {
        if (registered.compareAndSet(true, false)) {
            runCatching {
                connectivityManager?.unregisterNetworkCallback(callback)
            }
        }
    }

    override fun close() {
        unregister()
    }

    private fun updateOnlineState() {
        _isOnline.value = checkCurrentlyOnline()
    }

    private fun checkCurrentlyOnline(): Boolean {
        val cm = connectivityManager ?: return false
        val activeNetwork = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }
}
