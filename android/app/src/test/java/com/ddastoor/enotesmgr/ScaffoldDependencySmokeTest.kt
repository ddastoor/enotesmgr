package com.ddastoor.enotesmgr

import androidx.biometric.BiometricManager
import androidx.room.RoomDatabase
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.Identity
import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertNotNull
import org.junit.Test

class ScaffoldDependencySmokeTest {
    @Test
    fun coreDependenciesResolveAndCompile() = runTest {
        assertNotNull(BiometricManager::class.java)
        assertNotNull(RoomDatabase::class.java)
        assertNotNull(Identity::class.java.getMethod("getAuthorizationClient", android.content.Context::class.java))
        assertNotNull(AuthorizationRequest.builder())
        assertNotNull(LazySodiumAndroid::class.java)
        val sodium = LazySodiumJava(SodiumJava())
        assertNotNull(sodium.randomBytesBuf(16))
        assertNotNull(Json.Default)
        assertNotNull(OkHttpClient())
        MockWebServer().use { server ->
            assertNotNull(server)
        }
    }
}
