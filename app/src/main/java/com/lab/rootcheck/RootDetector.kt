package com.lab.rootcheck

/**
 * Fachada en Kotlin del detector nativo.
 *
 * Uso:
 *   val findings = RootDetector.check()
 *   if (findings.isNotEmpty()) { /* enviar señal al servidor */ }
 *
 * Buena práctica de arquitectura: no bloquees la app desde aquí.
 * Manda los hallazgos a tu backend y deja que el servidor decida
 * (por ejemplo, pedir un segundo factor o limitar operaciones sensibles).
 */
object RootDetector {

    init {
        System.loadLibrary("rootcheck")
    }

    private external fun nativeCheck(): Int

    // Los bits deben coincidir con el enum Finding de root_detector.h
    enum class Finding(val bit: Int, val label: String) {
        SU_BINARY(1 shl 0, "Binario su"),
        ROOT_MANAGER_FILES(1 shl 1, "Archivos de gestor de root"),
        DANGEROUS_PROPS(1 shl 2, "Propiedades peligrosas"),
        SUSPICIOUS_MOUNTS(1 shl 3, "Montajes sospechosos"),
        WRITABLE_SYSTEM(1 shl 4, "/system escribible"),
    }

    fun check(): Set<Finding> {
        val mask = nativeCheck()
        return Finding.entries.filter { mask and it.bit != 0 }.toSet()
    }
}
