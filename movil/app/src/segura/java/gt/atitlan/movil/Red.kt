package gt.atitlan.movil

import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.util.concurrent.TimeUnit

/**
 * v2.0: validación TLS de la plataforma + fijación SPKI declarada en network_security_config.xml.
 * Solo TLS 1.3 y sin texto en claro.
 */
object Red {
    private val tls = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS).tlsVersions(TlsVersion.TLS_1_3).build()
    private val cliente: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectionSpecs(listOf(tls))
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build()
    }

    fun cliente(): OkHttpClient = cliente
}
