#pragma once

#include <string>

namespace ftl {

// SHA-256 of the given file as 64 lowercase hex chars; empty string on error.
std::string Sha256File(const std::wstring& path);

// SHA-256 of the supported Stellaris build. 4.6.2 was compared with 4.6.1 instruction by instruction
// (the author's research notes): country fields from ~+0x2898 moved by +0x40 and script token ids changed, so the
// DLL's offsets are those of 4.6.2 and the older builds are no longer accepted (4.6.0 / 4.6.1: DLL v0.3.1).
struct KnownBuild {
    const char* version;
    const char* sha256;
};
inline constexpr KnownBuild kKnownBuilds[] = {
    {"4.6.2", "acacab222b23eac42b350ce6f0eb951b036cde3c6f282625dee33b2b3e710f38"},
};

// Version of a known build, or nullptr.
inline const char* KnownBuildVersion(const std::string& sha256) {
    for (const KnownBuild& b : kKnownBuilds) {
        if (sha256 == b.sha256) return b.version;
    }
    return nullptr;
}

}  // namespace ftl
