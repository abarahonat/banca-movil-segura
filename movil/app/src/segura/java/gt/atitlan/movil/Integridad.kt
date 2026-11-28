package gt.atitlan.movil

import android.app.Activity
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Debug
import android.view.WindowManager
import java.io.File

/**
 * v2.0: autoprotección en el cliente (complementa la validación del servidor; no la reemplaza).
 * - FLAG_SECURE impide capturas de pantalla y la vista previa en recientes.
 * - Se detecta depurador, binario depurable, indicios de root y compilaciones con test-keys.
 */
object Integridad {
    private val rutasSu = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/app/Superuser.apk", "/data/local/xbin/su")

    fun proteger(a: Activity) {
        a.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }

    fun evaluar(a: Activity): List<String> = buildList {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) add("depurador")
        if (a.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) add("binario depurable")
        if (rutasSu.any { File(it).exists() }) add("root")
        if (Build.TAGS?.contains("test-keys") == true) add("firmware de prueba")
    }
}
