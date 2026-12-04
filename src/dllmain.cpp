// StellarisFTL: version.dll proxy that adds 1.9-style FTL to Stellaris 4.x.
// DllMain only starts a worker thread; all real work happens there.
#include <windows.h>

#include <MinHook.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "exe_hash.h"
#include "hooks.h"
#include "log.h"
#include "proxy_version.h"

namespace {

std::string Narrow(const std::wstring& w) {
    std::string s;
    s.reserve(w.size());
    for (wchar_t c : w) s.push_back(c < 0x80 ? static_cast<char>(c) : '?');
    return s;
}

// Diagnostics: log the first serious first-chance exceptions (before the game's
// own crash handler runs), then let normal handling continue.
LONG g_logged_exceptions = 0;

LONG CALLBACK FirstChanceLogger(EXCEPTION_POINTERS* info) {
    const DWORD code = info->ExceptionRecord->ExceptionCode;
    const bool serious = code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
                         code == EXCEPTION_STACK_OVERFLOW || code == EXCEPTION_PRIV_INSTRUCTION ||
                         code == EXCEPTION_INT_DIVIDE_BY_ZERO || code == STATUS_HEAP_CORRUPTION;
    if (serious && InterlockedIncrement(&g_logged_exceptions) <= 20) {
        const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
        const auto addr = reinterpret_cast<std::uintptr_t>(info->ExceptionRecord->ExceptionAddress);
        HMODULE mod = nullptr;
        wchar_t mod_name[MAX_PATH] = L"?";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(addr), &mod)) {
            GetModuleFileNameW(mod, mod_name, MAX_PATH);
        }
        const ULONG_PTR p0 = info->ExceptionRecord->NumberParameters > 0 ? info->ExceptionRecord->ExceptionInformation[0] : 0;
        const ULONG_PTR p1 = info->ExceptionRecord->NumberParameters > 1 ? info->ExceptionRecord->ExceptionInformation[1] : 0;
        FTL_LOG("EXCEPTION 0x%08lx at %p (exe rva 0x%llx) module %s params %llx %llx",
                code, reinterpret_cast<void*>(addr),
                static_cast<unsigned long long>(addr - base), Narrow(mod_name).c_str(),
                static_cast<unsigned long long>(p0), static_cast<unsigned long long>(p1));
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

bool HooksDisabledByFile() {
    const std::wstring flag = ftl::log::ExeDir() + L"stellaris_ftl_nohooks";
    return GetFileAttributesW(flag.c_str()) != INVALID_FILE_ATTRIBUTES;
}

DWORD WINAPI InitThread(LPVOID) {
    FTL_LOG("StellarisFTL init thread started (build " __DATE__ " " __TIME__ ")");

    ResolveVersionExports();
    FTL_LOG("real version.dll %s", ProxyVersionResolved() ? "loaded" : "NOT LOADED");

    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    FTL_LOG("exe: %s", Narrow(exe).c_str());

    const std::string hash = ftl::Sha256File(exe);
    const char* version = ftl::KnownBuildVersion(hash);
    if (version == nullptr) {
        FTL_LOG("exe SHA-256 %s is not a known build: hooks NOT installed", hash.empty() ? "<error>" : hash.c_str());
        // Diagnostics for porting to a new game build: scan only, install nothing.
        ftl::hooks::Install(/*dry_run=*/true);
        return 0;
    }
    FTL_LOG("exe SHA-256 ok: Stellaris %s", version);

    if (HooksDisabledByFile()) {
        FTL_LOG("file stellaris_ftl_nohooks present: proxy only, no hooks");
        return 0;
    }
    const bool ok = ftl::hooks::Install();
    FTL_LOG("init %s", ok ? "done" : "failed");
    return 0;
}

}  // namespace

namespace {

// ---- Deferred start ----
// A thread created in DllMain starts while the exe is still running its static
// constructors; its TLS callback (stellaris.exe tls_callback_0, thread_local
// initialisers) then touches critical sections that are not initialised yet ->
// access violation in ntdll (EnterCriticalSection contention path) and, at the
// wrong moment, the game's crash handler calls abort() (0xC0000409).
// So the worker thread is started from the game's WinMain instead, which the CRT
// calls only after _initterm. See the author's research notes.

using WinMainFn = int(WINAPI*)(HINSTANCE, HINSTANCE, LPSTR, int);
WinMainFn g_orig_winmain = nullptr;
LONG g_started = 0;

int WINAPI WinMainDetour(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show) {
    if (InterlockedExchange(&g_started, 1) == 0) {
        ftl::hooks::SetMainThreadId(GetCurrentThreadId());
        // The init runs in its own thread, but the game waits for it: the bypass
        // type parser hook must be in place before the game loads its scripts.
        HANDLE thread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        FTL_LOG("WinMain: init thread %s", thread ? "created" : "NOT created");
        if (thread != nullptr) {
            const DWORD w = WaitForSingleObject(thread, 30000);
            FTL_LOG("WinMain: init %s, starting the game", w == WAIT_OBJECT_0 ? "finished" : "TIMED OUT");
            CloseHandle(thread);
        }
    }
    return g_orig_winmain(inst, prev, cmd, show);
}

// Finds the target of the CRT's "call WinMain" without hard-coded addresses:
//   entry:                 sub rsp,28 / call __security_init_cookie / add rsp,28 /
//   entry+0x0d:            E9 rel32  -> __scrt_common_main_seh
//   common_main+0x101:     E8 rel32  -> WinMain (a JMP thunk in 4.6.0)
std::uintptr_t FindWinMainCallTarget() {
    const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const std::uintptr_t entry = base + nt->OptionalHeader.AddressOfEntryPoint;
    const auto* e = reinterpret_cast<const unsigned char*>(entry);
    static const unsigned char kEntryPrefix[] = {0x48, 0x83, 0xEC, 0x28, 0xE8};
    if (memcmp(e, kEntryPrefix, sizeof(kEntryPrefix)) != 0 || e[0x0d] != 0xE9) return 0;
    std::int32_t rel = 0;
    memcpy(&rel, e + 0x0e, 4);
    const std::uintptr_t common = entry + 0x12 + static_cast<std::intptr_t>(rel);
    const auto* c = reinterpret_cast<const unsigned char*>(common);
    if (c[0x101] != 0xE8) return 0;
    memcpy(&rel, c + 0x102, 4);
    const std::uintptr_t target = common + 0x106 + static_cast<std::intptr_t>(rel);
    // 4.6.0: the target is a JMP thunk to SDL's WinMain; check its prologue so an
    // unrelated function is never hooked (this runs before the exe hash check).
    const auto* t = reinterpret_cast<const unsigned char*>(target);
    if (t[0] != 0xE9) return 0;
    memcpy(&rel, t + 1, 4);
    const auto* w = reinterpret_cast<const unsigned char*>(target + 5 + static_cast<std::intptr_t>(rel));
    static const unsigned char kWinMainPrologue[] = {0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57};
    if (memcmp(w, kWinMainPrologue, sizeof(kWinMainPrologue)) != 0) return 0;
    return target;
}

void HookWinMain() {
    const std::uintptr_t target = FindWinMainCallTarget();
    if (target == 0) {
        FTL_LOG("DllMain: WinMain call not found (unexpected exe layout): mod NOT started");
        return;
    }
    MH_STATUS st = MH_Initialize();
    if (st == MH_OK || st == MH_ERROR_ALREADY_INITIALIZED) {
        st = MH_CreateHook(reinterpret_cast<LPVOID>(target), reinterpret_cast<LPVOID>(&WinMainDetour),
                           reinterpret_cast<LPVOID*>(&g_orig_winmain));
    }
    if (st == MH_OK) st = MH_EnableHook(reinterpret_cast<LPVOID>(target));
    FTL_LOG("DllMain: WinMain hook at %p: %s", reinterpret_cast<void*>(target), MH_StatusToString(st));
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        // Light work only: open the log, register the diagnostic exception logger
        // and hook WinMain (a few byte checks + one MinHook hook). The worker
        // thread is created later from WinMain.
        ftl::log::Open();
        FTL_LOG("DllMain: attached (pid %lu)", GetCurrentProcessId());
        AddVectoredExceptionHandler(1, FirstChanceLogger);
        HookWinMain();
    } else if (reason == DLL_PROCESS_DETACH) {
        ftl::hooks::LogStats();
        FTL_LOG("DllMain: detach");
    }
    return TRUE;
}
