#pragma once

#include <string>

namespace ftl::log {

// Opens stellaris_ftl.log next to the game exe (truncates). Safe to call once.
bool Open();

// printf-style line; thread-safe; a timestamp and newline are added.
void Write(const char* fmt, ...);

// Directory of the game exe, with a trailing backslash.
const std::wstring& ExeDir();

}  // namespace ftl::log

// Basic log lines (start, signatures, hooks, errors, settings read, stats): always written.
#define FTL_LOG(...) ::ftl::log::Write(__VA_ARGS__)

