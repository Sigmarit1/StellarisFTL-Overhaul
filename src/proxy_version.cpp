// version.dll proxy: loads the real C:\Windows\System32\version.dll and fills the
// addresses the export stubs (proxy_version_stubs.asm) jump to.
#include "proxy_version.h"

#include <windows.h>

#include <string>

#include "log.h"

// Addresses used by the assembly stubs (names must match "real_<export>").
extern "C" {
void* real_GetFileVersionInfoA = nullptr;
void* real_GetFileVersionInfoByHandle = nullptr;
void* real_GetFileVersionInfoExA = nullptr;
void* real_GetFileVersionInfoExW = nullptr;
void* real_GetFileVersionInfoSizeA = nullptr;
void* real_GetFileVersionInfoSizeExA = nullptr;
void* real_GetFileVersionInfoSizeExW = nullptr;
void* real_GetFileVersionInfoSizeW = nullptr;
void* real_GetFileVersionInfoW = nullptr;
void* real_VerFindFileA = nullptr;
void* real_VerFindFileW = nullptr;
void* real_VerInstallFileA = nullptr;
void* real_VerInstallFileW = nullptr;
void* real_VerLanguageNameA = nullptr;
void* real_VerLanguageNameW = nullptr;
void* real_VerQueryValueA = nullptr;
void* real_VerQueryValueW = nullptr;
}

namespace {

INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
HMODULE g_real = nullptr;

struct ExportSlot {
    const char* name;
    void** slot;
};

const ExportSlot kExports[] = {
    {"GetFileVersionInfoA", &real_GetFileVersionInfoA},
    {"GetFileVersionInfoByHandle", &real_GetFileVersionInfoByHandle},
    {"GetFileVersionInfoExA", &real_GetFileVersionInfoExA},
    {"GetFileVersionInfoExW", &real_GetFileVersionInfoExW},
    {"GetFileVersionInfoSizeA", &real_GetFileVersionInfoSizeA},
    {"GetFileVersionInfoSizeExA", &real_GetFileVersionInfoSizeExA},
    {"GetFileVersionInfoSizeExW", &real_GetFileVersionInfoSizeExW},
    {"GetFileVersionInfoSizeW", &real_GetFileVersionInfoSizeW},
    {"GetFileVersionInfoW", &real_GetFileVersionInfoW},
    {"VerFindFileA", &real_VerFindFileA},
    {"VerFindFileW", &real_VerFindFileW},
    {"VerInstallFileA", &real_VerInstallFileA},
    {"VerInstallFileW", &real_VerInstallFileW},
    {"VerLanguageNameA", &real_VerLanguageNameA},
    {"VerLanguageNameW", &real_VerLanguageNameW},
    {"VerQueryValueA", &real_VerQueryValueA},
    {"VerQueryValueW", &real_VerQueryValueW},
};

BOOL CALLBACK ResolveOnce(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t dir[MAX_PATH] = {};
    const UINT n = GetSystemDirectoryW(dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return FALSE;
    }
    std::wstring path(dir, n);
    path += L"\\version.dll";
    g_real = LoadLibraryW(path.c_str());
    if (g_real == nullptr) {
        return FALSE;
    }
    int missing = 0;
    for (const ExportSlot& e : kExports) {
        *e.slot = reinterpret_cast<void*>(GetProcAddress(g_real, e.name));
        if (*e.slot == nullptr) ++missing;
    }
    FTL_LOG("proxy: real version.dll at %p, %d exports missing", static_cast<void*>(g_real), missing);
    return TRUE;
}

}  // namespace

extern "C" void ResolveVersionExports() {
    // A failed resolve leaves the slots null; the stub would then jump to null and
    // crash immediately, which is better than silently returning garbage to the game.
    InitOnceExecuteOnce(&g_once, ResolveOnce, nullptr, nullptr);
}

bool ProxyVersionResolved() {
    return g_real != nullptr;
}
