cmake_minimum_required(VERSION 3.22.1)
project(rootcheck LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(rootcheck SHARED
    native-lib.cpp
    root_detector.cpp
)

# Ocultar símbolos internos: solo se exporta la función JNI.
target_compile_options(rootcheck PRIVATE -fvisibility=hidden -Wall -Wextra)

find_library(log-lib log)
target_link_libraries(rootcheck ${log-lib})
