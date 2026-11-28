package gt.atitlan.movil

import okhttp3.Call
import okhttp3.Callback
import okhttp3.Request
import okhttp3.Response
import java.io.IOException

/** Cliente de la API de banca a través del API Gateway. */
object ClienteApi {
    fun cuentas(token: String, alTerminar: (String) -> Unit) {
        val solicitud = Request.Builder()
            .url("${BuildConfig.GATEWAY}/v1/cuentas")
            .header("Authorization", "Bearer $token")
            .build()
        Red.cliente().newCall(solicitud).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) = alTerminar("Error de red")
            override fun onResponse(call: Call, response: Response) = response.use {
                alTerminar(if (it.isSuccessful) it.body?.string().orEmpty() else "Error ${it.code}")
            }
        })
    }
}
