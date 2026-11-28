package gt.atitlan.movil

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.net.Uri

/** v1.0: proveedor exportado que consulta el historial local concatenando la entrada (inyección SQL). */
class ExportProvider : ContentProvider() {
    private lateinit var db: SQLiteDatabase

    override fun onCreate(): Boolean {
        db = SQLiteDatabase.create(null)
        db.execSQL("CREATE TABLE movimientos(id INTEGER PRIMARY KEY, concepto TEXT, monto TEXT)")
        return true
    }

    override fun query(uri: Uri, p: Array<String>?, sel: String?, args: Array<String>?, orden: String?): Cursor =
        db.rawQuery("SELECT * FROM movimientos WHERE concepto LIKE '%" + uri.getQueryParameter("filtro") + "%'", null)

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, s: String?, a: Array<String>?) = 0
    override fun update(uri: Uri, v: ContentValues?, s: String?, a: Array<String>?) = 0
}
