#include "sigscan.h"

#include <windows.h>

#include <cstring>
#include <vector>

namespace ftl::sig {
namespace {

struct Pattern {
    std::vector<unsigned char> bytes;
    std::vector<bool> fixed;  // false = wildcard
};

int HexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Pattern Parse(const char* text) {
    Pattern p;
    const char* s = text;
    while (*s) {
        while (*s == ' ') ++s;
        if (!*s) break;
        if (s[0] == '?') {
            p.bytes.push_back(0);
            p.fixed.push_back(false);
            s += (s[1] == '?') ? 2 : 1;
            continue;
        }
        const int hi = HexValue(s[0]);
        const int lo = s[1] ? HexValue(s[1]) : -1;
        if (hi < 0 || lo < 0) {
            return {};  // malformed pattern -> no matches
        }
        p.bytes.push_back(static_cast<unsigned char>(hi * 16 + lo));
        p.fixed.push_back(true);
        s += 2;
    }
    return p;
}

}  // namespace

std::uintptr_t ModuleBase() {
    return reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
}

Match Find(const char* pattern) {
    Match m;
    const Pattern p = Parse(pattern);
    if (p.bytes.empty()) {
        return m;
    }
    const auto base = ModuleBase();
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const size_t n = p.bytes.size();

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
            continue;
        }
        const auto* start = reinterpret_cast<const unsigned char*>(base + sec->VirtualAddress);
        const size_t size = sec->Misc.VirtualSize;
        if (size < n) {
            continue;
        }
        for (size_t off = 0; off + n <= size; ++off) {
            if (start[off] != p.bytes[0]) {
                continue;  // first byte of every signature is fixed
            }
            bool ok = true;
            for (size_t k = 1; k < n; ++k) {
                if (p.fixed[k] && start[off + k] != p.bytes[k]) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                if (m.count == 0) {
                    m.address = reinterpret_cast<std::uintptr_t>(start + off);
                }
                ++m.count;
            }
        }
    }
    return m;
}

std::vector<std::uintptr_t> FindAll(const char* pattern, int max) {
    std::vector<std::uintptr_t> out;
    const Pattern p = Parse(pattern);
    if (p.bytes.empty()) return out;
    const auto base = ModuleBase();
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const size_t n = p.bytes.size();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        const auto* start = reinterpret_cast<const unsigned char*>(base + sec->VirtualAddress);
        const size_t size = sec->Misc.VirtualSize;
        for (size_t off = 0; off + n <= size; ++off) {
            if (start[off] != p.bytes[0]) continue;
            bool ok = true;
            for (size_t k = 1; k < n; ++k) {
                if (p.fixed[k] && start[off + k] != p.bytes[k]) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                out.push_back(reinterpret_cast<std::uintptr_t>(start + off));
                if (static_cast<int>(out.size()) >= max) return out;
            }
        }
    }
    return out;
}

std::uintptr_t FindCString(const char* text) {
    const size_t n = std::strlen(text) + 1;  // with the terminating NUL
    const auto base = ModuleBase();
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    std::uintptr_t found = 0;
    int count = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) continue;
        if ((sec->Characteristics & IMAGE_SCN_MEM_READ) == 0) continue;
        const auto* start = reinterpret_cast<const unsigned char*>(base + sec->VirtualAddress);
        const size_t size = sec->Misc.VirtualSize;
        for (size_t off = 1; off + n <= size; ++off) {
            if (start[off] != static_cast<unsigned char>(text[0]) || start[off - 1] != 0) continue;
            if (std::memcmp(start + off, text, n) == 0) {
                found = reinterpret_cast<std::uintptr_t>(start + off);
                ++count;
            }
        }
    }
    return count == 1 ? found : 0;
}

std::uintptr_t RipTarget(std::uintptr_t disp_at, std::uintptr_t instr_end) {
    std::int32_t disp = 0;
    std::memcpy(&disp, reinterpret_cast<const void*>(disp_at), sizeof(disp));
    return instr_end + static_cast<std::intptr_t>(disp);
}

}  // namespace ftl::sig
