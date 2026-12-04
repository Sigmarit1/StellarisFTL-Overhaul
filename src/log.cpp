#include "log.h"

#include <windows.h>

#include <cstdarg>
#include <cstdio>

namespace ftl::log {
namespace {

SRWLOCK g_lock = SRWLOCK_INIT;
HANDLE g_file = INVALID_HANDLE_VALUE;
std::wstring g_exe_dir;

}  // namespace

const std::wstring& ExeDir() {
    if (g_exe_dir.empty()) {
        wchar_t path[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
        std::wstring p(path, n);
        const size_t slash = p.find_last_of(L"\\/");
        g_exe_dir = (slash == std::wstring::npos) ? L".\\" : p.substr(0, slash + 1);
    }
    return g_exe_dir;
}

bool Open() {
    AcquireSRWLockExclusive(&g_lock);
    if (g_file == INVALID_HANDLE_VALUE) {
        const std::wstring path = ExeDir() + L"stellaris_ftl.log";
        g_file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    const bool ok = g_file != INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

void Write(const char* fmt, ...) {
    char body[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);

    SYSTEMTIME t;
    GetLocalTime(&t);
    char line[2200];
    const int len = snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u][t%lu] %s\r\n",
                             t.wHour, t.wMinute, t.wSecond, t.wMilliseconds,
                             GetCurrentThreadId(), body);
    if (len <= 0) {
        return;
    }

    AcquireSRWLockExclusive(&g_lock);
    if (g_file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(g_file, line, static_cast<DWORD>(len < (int)sizeof(line) ? len : sizeof(line) - 1),
                  &written, nullptr);
        FlushFileBuffers(g_file);
    }
    ReleaseSRWLockExclusive(&g_lock);
}

}  // namespace ftl::log
