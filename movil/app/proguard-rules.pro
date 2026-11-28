# Ofuscación y reducción con R8 (versión segura). Se eliminan los registros de depuración del binario.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
-repackageclasses ''
-allowaccessmodification
