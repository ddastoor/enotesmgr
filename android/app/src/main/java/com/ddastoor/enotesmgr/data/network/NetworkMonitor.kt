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
class NetworkMonitor(
    context: Context,
    autoStart: Boolean = true,
) : Closeable {
    private val appContext: Context? = context.applicationContext ?: context

    @Volatile
    private var connectivityManager: ConnectivityManager? = null

    private val _isOnline = MutableStateFlow(false)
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
        if (autoStart) {
            startMonitoring()
        }
    }

    /**
     * Refreshes the current online status and registers the system network callback once.
     * Safe to invoke multiple times; resets registration state if registration throws.
     */
    fun startMonitoring() {
        val cm = resolveConnectivityManager()
        _isOnline.value = checkCurrentlyOnline(cm)
        if (cm != null && registered.compareAndSet(false, true)) {
            val registeredOk = runCatching {
                cm.registerDefaultNetworkCallback(callback)
                true
            }.getOrDefault(false)
            if (!registeredOk) {
                registered.set(false)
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

    private fun resolveConnectivityManager(): ConnectivityManager? {
        connectivityManager?.let { return it }
        val cm = appContext?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm != null) {
            connectivityManager = cm
        }
        return cm
    }

    private fun updateOnlineState() {
        _isOnline.value = checkCurrentlyOnline(resolveConnectivityManager())
    }

    private fun checkCurrentlyOnline(cm: ConnectivityManager?): Boolean {
        val manager = cm ?: return false
        return runCatching {
            val activeNetwork = manager.activeNetwork ?: return@runCatching false
            val caps = manager.getNetworkCapabilities(activeNetwork) ?: return@runCatching false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }.getOrDefault(false)
    }
}
