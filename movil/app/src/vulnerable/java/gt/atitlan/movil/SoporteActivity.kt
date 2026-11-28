package gt.atitlan.movil

import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/** v1.0: pantalla de soporte exportada que muestra el token de la sesión. */
class SoporteActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(TextView(this).apply { text = "Token: ${AlmacenTokens.acceso(this@SoporteActivity)}" })
    }
}
