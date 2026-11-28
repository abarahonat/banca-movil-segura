package gt.atitlan.movil

import android.annotation.SuppressLint
import okhttp3.OkHttpClient
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/** v1.0: acepta cualquier certificado y cualquier nombre de host (sin validación ni fijación TLS). */
object Red {
    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private val confiarTodo = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    fun cliente(): OkHttpClient {
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(confiarTodo), null) }
        return OkHttpClient.Builder()
            .sslSocketFactory(ssl.socketFactory, confiarTodo)
            .hostnameVerifier { _, _ -> true }
            .build()
    }
}
