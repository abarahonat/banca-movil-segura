package gt.atitlan.movil

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private lateinit var salida: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Integridad.proteger(this)
        setContentView(R.layout.activity_main)
        salida = findViewById(R.id.txtSalida)

        val riesgo = Integridad.evaluar(this)
        if (riesgo.isNotEmpty()) {
            salida.text = "Entorno no confiable: ${riesgo.joinToString()}. Las operaciones están deshabilitadas."
            return
        }
        findViewById<Button>(R.id.btnIngresar).setOnClickListener {
            Autenticacion.iniciar(this) { ok -> mostrar(if (ok) "Sesión iniciada" else "No fue posible iniciar sesión") }
        }
        findViewById<Button>(R.id.btnCuentas).setOnClickListener {
            Autenticacion.conToken(this) { token ->
                if (token == null) mostrar("Inicie sesión") else ClienteApi.cuentas(token) { mostrar(it) }
            }
        }
    }

    @Deprecated("Se usa para recibir la respuesta del navegador del flujo OAuth")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        Autenticacion.procesar(this, requestCode, data) { ok -> mostrar(if (ok) "Sesión iniciada" else "Autorización cancelada") }
    }

    private fun mostrar(texto: String) = runOnUiThread { salida.text = texto }
}
