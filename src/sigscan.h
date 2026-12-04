#pragma once

#include <cstdint>
#include <vector>

namespace ftl::sig {

struct Match {
    std::uintptr_t address = 0;  // first match (0 if none)
    int count = 0;               // number of matches in executable sections
};

// Pattern: hex bytes separated by spaces, "??" = any byte. Scans the executable
// sections of the main module (the game exe).
Match Find(const char* pattern);

// All matches in executable sections (up to `max`).
std::vector<std::uintptr_t> FindAll(const char* pattern, int max = 64);

// Address of the NUL-terminated string `text` (with a NUL before it) in the
// non-executable sections of the main module, 0 if absent or not unique.
std::uintptr_t FindCString(const char* text);

// Base address of the main module.
std::uintptr_t ModuleBase();

// Resolve a RIP-relative 32-bit displacement located at `disp_at`, where the
// instruction ends at `instr_end`: target = instr_end + disp32.
std::uintptr_t RipTarget(std::uintptr_t disp_at, std::uintptr_t instr_end);

}  // namespace ftl::sig
