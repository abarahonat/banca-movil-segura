package gt.atitlan.movil

import android.app.Activity

/** v1.0: sin controles de integridad del entorno ni protección de pantalla. */
object Integridad {
    fun proteger(a: Activity) = Unit
    fun evaluar(a: Activity): List<String> = emptyList()
}
