package gt.atitlan.movil

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * v2.0: el token de refresco se cifra con AES-256-GCM usando una clave no exportable del Android Keystore
 * (TEE/StrongBox). La clave exige autenticación biométrica fuerte en cada uso y se invalida si cambian
 * las huellas registradas. En disco solo quedan IV y texto cifrado.
 */
object AlmacenTokens {
    private const val ALIAS = "atitlan_refresco_v2"
    private const val PREFS = "sesion_cifrada"
    private const val TRANSFORMACION = "AES/GCM/NoPadding"

    private fun clave(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setUnlockedDeviceRequired(true)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec.build()) }.generateKey()
    }

    private fun biometria(a: FragmentActivity, cifrador: Cipher, alTerminar: (Cipher?) -> Unit) {
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Atitlán Móvil")
            .setSubtitle("Confirme su identidad")
            .setNegativeButtonText("Cancelar")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        BiometricPrompt(a, ContextCompat.getMainExecutor(a), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = alTerminar(r.cryptoObject?.cipher)
            override fun onAuthenticationError(codigo: Int, texto: CharSequence) = alTerminar(null)
        }).authenticate(info, BiometricPrompt.CryptoObject(cifrador))
    }

    fun guardar(a: FragmentActivity, refresco: String, alTerminar: (Boolean) -> Unit) {
        val cifrador = Cipher.getInstance(TRANSFORMACION).apply { init(Cipher.ENCRYPT_MODE, clave()) }
        biometria(a, cifrador) { c ->
            if (c == null) return@biometria alTerminar(false)
            val cifrado = c.doFinal(refresco.toByteArray(Charsets.UTF_8))
            a.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("iv", Base64.encodeToString(c.iv, Base64.NO_WRAP))
                .putString("dato", Base64.encodeToString(cifrado, Base64.NO_WRAP))
                .apply()
            alTerminar(true)
        }
    }

    fun leer(a: FragmentActivity, alTerminar: (String?) -> Unit) {
        val p = a.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val iv = p.getString("iv", null) ?: return alTerminar(null)
        val dato = p.getString("dato", null) ?: return alTerminar(null)
        val cifrador = try {
            Cipher.getInstance(TRANSFORMACION).apply {
                init(Cipher.DECRYPT_MODE, clave(), GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            borrar(a)
            return alTerminar(null)
        }
        biometria(a, cifrador) { c ->
            alTerminar(c?.doFinal(Base64.decode(dato, Base64.NO_WRAP))?.toString(Charsets.UTF_8))
        }
    }

    fun borrar(c: Context) {
        c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS)
    }
}
