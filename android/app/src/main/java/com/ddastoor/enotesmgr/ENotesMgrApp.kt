package com.ddastoor.enotesmgr

import android.app.Application
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner

/**
 * Custom [Application] bootstrapping [AppContainer] and observing process-wide foreground/background
 * transitions via [ProcessLifecycleOwner] to enforce privacy curtain and background auto-lock rules.
 */
class ENotesMgrApp : Application() {

    lateinit var container: AppContainer
        private set

    private val processLifecycleObserver = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) {
            container.sessionSecurity.onAppForegrounded()
        }

        override fun onResume(owner: LifecycleOwner) {
            container.sessionSecurity.onAppForegrounded()
        }

        override fun onPause(owner: LifecycleOwner) {
            container.sessionSecurity.onAppBackgrounded()
        }

        override fun onStop(owner: LifecycleOwner) {
            container.sessionSecurity.onAppBackgrounded()
        }
    }

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        ProcessLifecycleOwner.get().lifecycle.addObserver(processLifecycleObserver)
    }
}
