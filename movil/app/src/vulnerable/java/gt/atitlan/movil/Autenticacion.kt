package gt.atitlan.movil

import android.app.Activity
import android.content.Intent
import android.util.Log
import okhttp3.FormBody
import okhttp3.Request
import org.json.JSONObject
import kotlin.concurrent.thread

/** v1.0: flujo de contraseña (ROPC) con secreto de cliente embebido en el binario. */
object Autenticacion {
    private const val CLIENT_ID = "atitlan-movil"
    private const val CLIENT_SECRET = "atitlan-movil-s3cr3t-2025"
    var usuario = "ana"
    var clave = "Lab-Ana-2026!"

    fun iniciar(a: Activity, alTerminar: (Boolean) -> Unit) = thread {
        val cuerpo = FormBody.Builder()
            .add("grant_type", "password").add("client_id", CLIENT_ID).add("client_secret", CLIENT_SECRET)
            .add("username", usuario).add("password", clave).build()
        val r = Red.cliente().newCall(Request.Builder().url("${BuildConfig.EMISOR}/protocol/openid-connect/token").post(cuerpo).build()).execute()
        val json = JSONObject(r.body?.string() ?: "{}")
        val token = json.optString("access_token")
        Log.d("AUTH", "login $usuario/$clave token=$token")
        AlmacenTokens.guardar(a, token, json.optString("refresh_token"))
        alTerminar(token.isNotEmpty())
    }

    fun procesar(a: Activity, requestCode: Int, data: Intent?, alTerminar: (Boolean) -> Unit) = Unit

    fun conToken(a: Activity, usar: (String?) -> Unit) = usar(AlmacenTokens.acceso(a))
}
