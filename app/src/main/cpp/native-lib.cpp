// native-lib.cpp
// Puente JNI entre Kotlin y el detector en C++.
//
// Nivel 1: usamos el nombre de función JNI estándar, que es fácil de
// encontrar en Ghidra (búscalo en el ejercicio de ataque). En el Módulo 6
// lo cambiarás por RegisterNatives con nombres ofuscados.

#include <android/log.h>
#include <jni.h>

#include "root_detector.h"

#define LOG_TAG "RootCheckLab"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jint JNICALL
Java_com_lab_rootcheck_RootDetector_nativeCheck(JNIEnv* /*env*/,
                                                jobject /*thiz*/) {
    uint32_t findings = rootcheck::RunAllChecks();
#ifndef NDEBUG
    LOGD("Hallazgos: 0x%02x (%s)", findings,
         rootcheck::Describe(findings).c_str());
#endif
    return static_cast<jint>(findings);
}
