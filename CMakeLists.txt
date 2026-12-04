cmake_minimum_required(VERSION 3.20)
project(StellarisFTL LANGUAGES C CXX ASM_MASM)

# Build:  cmake -S . -B build -G "Visual Studio 17 2022" -A x64
#         cmake --build build --config RelWithDebInfo
# Output: build/RelWithDebInfo/version.dll (+ version.pdb)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "StellarisFTL must be built for x64 (use -A x64)")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Static CRT (/MT): the game itself does not use the VC++ redistributable DLLs, so
# the mod must not depend on them either. Applied to MinHook as well.
set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# MinHook (git submodule), static library target "minhook".
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/minhook EXCLUDE_FROM_ALL)

add_library(stellaris_ftl SHARED
    src/dllmain.cpp
    src/log.cpp
    src/exe_hash.cpp
    src/sigscan.cpp
    src/game.cpp
    src/ftl_types.cpp
    src/hooks.cpp
    src/proxy_version.cpp
    src/proxy_version_stubs.asm
    src/version.def
)

# The proxy must be called version.dll to be loaded from the game folder.
set_target_properties(stellaris_ftl PROPERTIES OUTPUT_NAME version)

target_compile_definitions(stellaris_ftl PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)

target_compile_options(stellaris_ftl PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:/W4 /permissive- /utf-8 /EHsc>)
target_link_libraries(stellaris_ftl PRIVATE minhook bcrypt)
