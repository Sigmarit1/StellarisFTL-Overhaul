#pragma once

#include <string>

namespace ftl {

// SHA-256 of the given file as 64 lowercase hex chars; empty string on error.
std::string Sha256File(const std::wstring& path);

// SHA-256 of the analysed Stellaris builds. 4.6.1 was compared with 4.6.0 instruction by
// instruction (the author's research notes): identical except addresses and the TLS offset of
// the bypass exit array, which the DLL reads from the code.
struct KnownBuild {
    const char* version;
    const char* sha256;
};
inline constexpr KnownBuild kKnownBuilds[] = {
    {"4.6.0", "6b23d65a93d2a96b1544fed649d1f383a23e84dbe31082ee25897ab4cef0971c"},
    {"4.6.1", "9b78ebc26d2a11e08a9d19bd158cae23e3b01797eb96505c775311f375948c8f"},
};

// Version of a known build, or nullptr.
inline const char* KnownBuildVersion(const std::string& sha256) {
    for (const KnownBuild& b : kKnownBuilds) {
        if (sha256 == b.sha256) return b.version;
    }
    return nullptr;
}

}  // namespace ftl
