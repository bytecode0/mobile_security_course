// root_detector.h
// Módulo 1 — Detección de root (nivel 1: comprobaciones básicas).
//
// Cada comprobación activa un bit. Devolver una máscara en vez de un bool
// permite que la app (o mejor, el servidor) decida qué hacer con cada señal.

#pragma once

#include <cstdint>
#include <string>

namespace rootcheck {

enum Finding : uint32_t {
    kNone             = 0,
    kSuBinary         = 1u << 0,  // Existe un binario "su" en rutas conocidas o en $PATH
    kRootManagerFiles = 1u << 1,  // Rastros de Magisk / KernelSU / APatch
    kDangerousProps   = 1u << 2,  // ro.debuggable=1, ro.secure=0, test-keys
    kSuspiciousMounts = 1u << 3,  // Montajes de Magisk/KernelSU o /system montado rw
    kWritableSystem   = 1u << 4,  // La app puede escribir en /system
};

// Ejecuta todas las comprobaciones y devuelve la máscara de hallazgos.
uint32_t RunAllChecks();

// Texto legible para logs de depuración (no lo muestres en producción).
std::string Describe(uint32_t findings);

// --- Funciones puras, expuestas para poder probarlas sin un dispositivo ---

// Analiza el contenido de /proc/self/mounts.
bool MountsLookSuspicious(const std::string& mounts_content);

// Evalúa las tres propiedades del sistema relevantes.
bool PropsLookDangerous(const std::string& ro_debuggable,
                        const std::string& ro_secure,
                        const std::string& ro_build_tags);

}  // namespace rootcheck
