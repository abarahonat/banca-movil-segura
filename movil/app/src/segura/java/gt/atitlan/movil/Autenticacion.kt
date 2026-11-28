package gt.atitlan.movil

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.fragment.app.FragmentActivity
import net.openid.appauth.AuthState
import net.openid.appauth.AuthorizationException
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationService
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.GrantTypeValues
import net.openid.appauth.ResponseTypeValues
import net.openid.appauth.TokenRequest

/**
 * v2.0: OAuth 2.0 Authorization Code + PKCE (S256) en el navegador del sistema (RFC 8252) mediante AppAuth.
 * - Cliente público: no hay secreto embebido en el binario.
 * - El token de acceso vive solo en memoria; el token de refresco se cifra con una clave del Android Keystore
 *   ligada a autenticación biométrica fuerte (ver [AlmacenTokens]).
 */
object Autenticacion {
    private const val CLIENTE = "atitlan-movil"
    private const val REDIRECCION = "gt.atitlan.movil:/oauth2redirect"
    private const val SOLICITUD = 7001
    private var servicio: AuthorizationService? = null
    private var estado: AuthState? = null

    private fun servicio(a: Activity) = servicio ?: AuthorizationService(a.applicationContext).also { servicio = it }

    /** Autenticación reforzada (step-up): solicita al IdP el nivel 2 (contraseña + TOTP) antes de una operación sensible. */
    fun reforzar(a: Activity, alTerminar: (Boolean) -> Unit) = iniciar(a, "2", alTerminar)

    fun iniciar(a: Activity, nivel: String? = null, alTerminar: (Boolean) -> Unit) {
        AuthorizationServiceConfiguration.fetchFromIssuer(Uri.parse(BuildConfig.EMISOR)) { cfg, _ ->
            if (cfg == null) return@fetchFromIssuer alTerminar(false)
            estado = AuthState(cfg)
            // AppAuth genera el code_verifier aleatorio y envía code_challenge con el método S256.
            val solicitud = AuthorizationRequest.Builder(cfg, CLIENTE, ResponseTypeValues.CODE, Uri.parse(REDIRECCION))
                .setScope("openid")
                .apply { if (nivel != null) setAdditionalParameters(mapOf("acr_values" to nivel)) }
                .build()
            @Suppress("DEPRECATION")
            a.startActivityForResult(servicio(a).getAuthorizationRequestIntent(solicitud), SOLICITUD)
        }
    }

    fun procesar(a: Activity, requestCode: Int, data: Intent?, alTerminar: (Boolean) -> Unit) {
        if (requestCode != SOLICITUD || data == null) return
        val respuesta = AuthorizationResponse.fromIntent(data)
        estado?.update(respuesta, AuthorizationException.fromIntent(data))
        if (respuesta == null) return alTerminar(false)
        servicio(a).performTokenRequest(respuesta.createTokenExchangeRequest()) { tokens, error ->
            estado?.update(tokens, error)
            val refresco = tokens?.refreshToken
            when {
                tokens?.accessToken == null -> alTerminar(false)
                refresco != null -> AlmacenTokens.guardar(a as FragmentActivity, refresco) { alTerminar(it) }
                else -> alTerminar(true)
            }
        }
    }

    fun conToken(a: Activity, usar: (String?) -> Unit) {
        val st = estado
        if (st != null && st.isAuthorized) {
            st.performActionWithFreshTokens(servicio(a)) { acceso, _, _ -> usar(acceso) }
            return
        }
        // Restauración de sesión: el token de refresco solo se descifra tras BiometricPrompt.
        AlmacenTokens.leer(a as FragmentActivity) { refresco ->
            if (refresco == null) return@leer usar(null)
            AuthorizationServiceConfiguration.fetchFromIssuer(Uri.parse(BuildConfig.EMISOR)) { cfg, _ ->
                if (cfg == null) return@fetchFromIssuer usar(null)
                val solicitud = TokenRequest.Builder(cfg, CLIENTE)
                    .setGrantType(GrantTypeValues.REFRESH_TOKEN).setRefreshToken(refresco).build()
                servicio(a).performTokenRequest(solicitud) { tokens, error ->
                    estado = AuthState(cfg).apply { update(tokens, error) }
                    usar(tokens?.accessToken)
                }
            }
        }
    }
}
