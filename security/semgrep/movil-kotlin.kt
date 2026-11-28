// Casos de prueba de las reglas propias (semgrep --test).
object Pruebas {
    // ruleid: kt-secreto-oauth-embebido
    private const val CLIENT_SECRET = "abcdefgh12345678"
    // ok: kt-secreto-oauth-embebido
    private const val CLIENTE = "atitlan-movil"

    val tm = object : X509TrustManager {
        // ruleid: kt-trustmanager-acepta-todo
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        // ok: kt-trustmanager-acepta-todo
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) { throw CertificateException() }
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    fun red() {
        // ruleid: kt-hostname-verifier-permisivo
        OkHttpClient.Builder().hostnameVerifier { _, _ -> true }
        // ruleid: kt-flujo-password-ropc
        FormBody.Builder().add("grant_type", "password")
        // ok: kt-flujo-password-ropc
        FormBody.Builder().add("grant_type", "authorization_code")
    }

    fun almacen(e: SharedPreferences.Editor, token: String, iv: String) {
        // ruleid: kt-token-en-sharedpreferences
        e.putString("access_token", token)
        // ok: kt-token-en-sharedpreferences
        e.putString("iv", iv)
        // ruleid: kt-registro-de-secretos
        Log.d("AUTH", "token=$token")
        // ok: kt-registro-de-secretos
        Log.d("UI", "pantalla abierta")
    }

    fun consulta(db: SQLiteDatabase, filtro: String) {
        // ruleid: kt-sql-concatenado
        db.rawQuery("SELECT * FROM m WHERE c LIKE '%" + filtro + "%'", null)
        // ok: kt-sql-concatenado
        db.rawQuery("SELECT * FROM m WHERE c LIKE ?", arrayOf("%$filtro%"))
    }
}
