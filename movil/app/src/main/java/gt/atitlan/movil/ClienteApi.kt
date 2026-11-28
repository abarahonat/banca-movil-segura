package gt.atitlan.movil

import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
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

/**
 * Transferencia en dos pasos: la app muestra al usuario el resumen devuelto por el servidor (destino enmascarado,
 * monto y concepto) y solo tras su aprobación reenvía exactamente esos datos con la huella de la operación.
 * Si el servidor responde 403 con acr_values="2", la app solicita autenticación reforzada (TOTP) antes de reintentar.
 */
object Transferencias {
    private val JSON = "application/json".toMediaType()

    fun preparar(token: String, origen: Int, destino: String, monto: String, concepto: String, clave: String): Response =
        Red.cliente().newCall(Request.Builder().url("${BuildConfig.GATEWAY}/v1/transferencias")
            .header("Authorization", "Bearer $token").header("Idempotency-Key", clave)
            .post(JSONObject(mapOf("cuenta_origen_id" to origen, "cuenta_destino" to destino, "monto" to monto,
                "concepto" to concepto)).toString().toRequestBody(JSON)).build()).execute()

    fun confirmar(token: String, preparada: JSONObject, destino: String): Response {
        val cuerpo = JSONObject(mapOf("cuenta_origen_id" to preparada.getInt("cuenta_origen_id"), "cuenta_destino" to destino,
            "monto" to preparada.getString("monto"), "concepto" to preparada.getString("concepto"),
            "huella" to preparada.getString("huella")))
        return Red.cliente().newCall(Request.Builder()
            .url("${BuildConfig.GATEWAY}/v1/transferencias/${preparada.getString("id_operacion")}/confirmar")
            .header("Authorization", "Bearer $token").post(cuerpo.toString().toRequestBody(JSON)).build()).execute()
    }

    fun requiereStepUp(r: Response): Boolean =
        r.code == 403 && r.header("WWW-Authenticate").orEmpty().contains("acr_values=\"2\"")
}
