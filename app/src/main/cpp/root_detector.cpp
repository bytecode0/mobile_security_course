// root_detector.cpp
// Módulo 1 — Detección de root, nivel 1.
//
// IMPORTANTE (lo verás en el ejercicio de ataque): todas estas comprobaciones
// usan funciones de libc (stat, access, fopen). Frida puede interceptarlas y
// devolver "no existe". En el Módulo 6 las reemplazarás por syscalls directas.

#include "root_detector.h"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>

#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace rootcheck {
namespace {

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

bool PathExists(const char* path) {
    struct stat st {};
    return stat(path, &st) == 0;
}

std::string GetProp(const char* name) {
#if defined(__ANDROID__)
    char value[PROP_VALUE_MAX] = {0};
    __system_property_get(name, value);
    return std::string(value);
#else
    (void)name;  // En el host de pruebas no hay propiedades de Android.
    return {};
#endif
}

std::string ReadFile(const char* path) {
    std::string out;
    FILE* f = std::fopen(path, "re");  // "e" = O_CLOEXEC
    if (!f) return out;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
    std::fclose(f);
    return out;
}

// ---------------------------------------------------------------------------
// Comprobación 1: binario "su"
// ---------------------------------------------------------------------------

constexpr const char* kSuPaths[] = {
    "/system/bin/su",        "/system/xbin/su",     "/sbin/su",
    "/system/su",            "/system/bin/.ext/su", "/system/sd/xbin/su",
    "/data/local/su",        "/data/local/bin/su",  "/data/local/xbin/su",
    "/su/bin/su",            "/vendor/bin/su",      "/system/bin/failsafe/su",
};

bool CheckSuBinary() {
    for (const char* p : kSuPaths) {
        if (PathExists(p)) return true;
    }
    // También recorremos $PATH: algunos métodos de root lo añaden ahí.
    const char* env_path = std::getenv("PATH");
    if (env_path) {
        std::stringstream ss(env_path);
        std::string dir;
        while (std::getline(ss, dir, ':')) {
            if (dir.empty()) continue;
            if (PathExists((dir + "/su").c_str())) return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Comprobación 2: archivos de gestores de root
// ---------------------------------------------------------------------------
// Nota didáctica: en Android moderno, SELinux impide a una app normal ver
// dentro de /data/adb, así que stat() falla aunque Magisk esté instalado.
// Esta comprobación atrapa sobre todo instalaciones antiguas o mal configuradas.
// Compruébalo tú mismo en tu Pixel rooteado: es parte del ejercicio.

constexpr const char* kRootManagerPaths[] = {
    "/sbin/.magisk",          "/debug_ramdisk/.magisk", "/data/adb/magisk",
    "/data/adb/modules",      "/data/adb/ksu",          "/data/adb/ksud",
    "/data/adb/ap",           "/cache/.disable_magisk", "/dev/.magisk.unblock",
};

bool CheckRootManagerFiles() {
    for (const char* p : kRootManagerPaths) {
        if (PathExists(p)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Comprobación 3: propiedades del sistema
// ---------------------------------------------------------------------------

bool CheckDangerousProps() {
    return PropsLookDangerous(GetProp("ro.debuggable"),
                              GetProp("ro.secure"),
                              GetProp("ro.build.tags"));
}

// ---------------------------------------------------------------------------
// Comprobación 4: montajes sospechosos
// ---------------------------------------------------------------------------

bool CheckSuspiciousMounts() {
    return MountsLookSuspicious(ReadFile("/proc/self/mounts"));
}

// ---------------------------------------------------------------------------
// Comprobación 5: /system con permiso de escritura
// ---------------------------------------------------------------------------

bool CheckWritableSystem() {
    return access("/system", W_OK) == 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// Funciones puras (probadas en test/host_test.cpp)
// ---------------------------------------------------------------------------

bool PropsLookDangerous(const std::string& ro_debuggable,
                        const std::string& ro_secure,
                        const std::string& ro_build_tags) {
    if (ro_debuggable == "1") return true;   // Build de depuración
    if (ro_secure == "0") return true;       // adbd corre como root
    if (ro_build_tags.find("test-keys") != std::string::npos) return true;
    return false;
}

bool MountsLookSuspicious(const std::string& mounts_content) {
    // Cada línea: <dispositivo> <punto_de_montaje> <tipo> <opciones> 0 0
    static const char* kMarkers[] = {"magisk", "core/mirror", "core/img",
                                     "KSU", "APatch"};
    std::stringstream lines(mounts_content);
    std::string line;
    while (std::getline(lines, line)) {
        for (const char* m : kMarkers) {
            if (line.find(m) != std::string::npos) return true;
        }
        std::stringstream fields(line);
        std::string device, mount_point, fs_type, options;
        if (!(fields >> device >> mount_point >> fs_type >> options)) continue;
        // /system montado en lectura-escritura es señal clásica de root.
        if ((mount_point == "/system" || mount_point == "/") &&
            options.rfind("rw,", 0) == 0 && fs_type != "rootfs" &&
            fs_type != "tmpfs") {
            // En Android, "/" es system-as-root y debería ser "ro".
#if defined(__ANDROID__)
            return true;
#endif
        }
    }
    return false;
}

uint32_t RunAllChecks() {
    uint32_t findings = kNone;
    if (CheckSuBinary())         findings |= kSuBinary;
    if (CheckRootManagerFiles()) findings |= kRootManagerFiles;
    if (CheckDangerousProps())   findings |= kDangerousProps;
    if (CheckSuspiciousMounts()) findings |= kSuspiciousMounts;
    if (CheckWritableSystem())   findings |= kWritableSystem;
    return findings;
}

std::string Describe(uint32_t f) {
    if (f == kNone) return "Sin hallazgos";
    std::string out;
    auto add = [&](uint32_t bit, const char* text) {
        if (f & bit) {
            if (!out.empty()) out += ", ";
            out += text;
        }
    };
    add(kSuBinary, "binario su");
    add(kRootManagerFiles, "archivos de gestor de root");
    add(kDangerousProps, "propiedades peligrosas");
    add(kSuspiciousMounts, "montajes sospechosos");
    add(kWritableSystem, "/system escribible");
    return out;
}

}  // namespace rootcheck
