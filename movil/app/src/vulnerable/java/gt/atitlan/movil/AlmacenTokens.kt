package gt.atitlan.movil

import android.content.Context

/** v1.0: tokens en SharedPreferences en texto plano (incluidos en copias de seguridad). */
object AlmacenTokens {
    fun guardar(c: Context, acceso: String, refresco: String) {
        c.getSharedPreferences("sesion", Context.MODE_PRIVATE).edit()
            .putString("access_token", acceso).putString("refresh_token", refresco).apply()
    }

    fun acceso(c: Context): String? = c.getSharedPreferences("sesion", Context.MODE_PRIVATE).getString("access_token", null)
}
