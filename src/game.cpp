#include "game.h"

#include "log.h"

#include <windows.h>

#include <intrin.h>

#include <atomic>
#include <cstring>
#include <utility>
#include <vector>

namespace ftl::game {
namespace {

// Offsets (Stellaris 4.6.0, SHA-256 6b23d65a...0971c). See the notes for how each
// one was found.
constexpr std::uintptr_t kFleetShipIds = 0x320;    // uint32* ship ids
constexpr std::uintptr_t kFleetShipCount = 0x32c;  // int
constexpr std::uintptr_t kTableEntries = 0x18;     // entry array, 0x10 bytes each
constexpr std::uintptr_t kTableCount = 0x20;       // uint32
constexpr std::uintptr_t kEntryObject = 0x08;
constexpr std::uintptr_t kShipId = 0x18;           // uint32, must equal the id
constexpr std::uintptr_t kShipDesignHolder = 0x518;
constexpr std::uintptr_t kShipStageIndex = 0xa44;  // int (growth stage)
constexpr std::uintptr_t kDesignStages = 0x20;     // stage array, 0x110 bytes each
constexpr std::uintptr_t kDesignStageCount = 0x2c; // int
constexpr std::uintptr_t kStageSize = 0x110;
constexpr std::uintptr_t kStageRequired = 0x30;    // template* array
constexpr std::uintptr_t kStageRequiredCount = 0x3c;
constexpr std::uintptr_t kTemplateKey = 0x20;      // MSVC std::string
// key: std::string at +0x20 (size +0x30, capacity +0x38)
constexpr std::uintptr_t kBypassId = 0x08;         // uint32, must equal the id
constexpr std::uintptr_t kBypassTypePtr = 0x50;
constexpr std::uintptr_t kBypassTypeKey = 0x28;    // MSVC std::string (size +0x38, cap +0x40)

std::uintptr_t g_ship_table_var = 0;
std::uintptr_t g_bypass_table_var = 0;
std::uintptr_t g_fleet_table_var = 0;
std::uintptr_t g_system_table_var = 0;
constexpr std::uintptr_t kSystemId = 0x08;         // uint32, must equal the id
constexpr std::uintptr_t kSystemCoordHolder = 0x28;
constexpr std::uintptr_t kCoordX = 0x08;           // int64 fixed point
constexpr std::uintptr_t kCoordY = 0x10;
constexpr std::uintptr_t kBypassSystemId = 0x78;
constexpr std::uintptr_t kBypassTypeConnection = 0x654;
constexpr std::uintptr_t kFleetId = 0x30;          // uint32, must equal the id
std::uint32_t g_exe_tls_index = 0;
bool g_exe_tls_known = false;

template <typename T>
T Read(std::uintptr_t addr) {
    T v;
    std::memcpy(&v, reinterpret_cast<const void*>(addr), sizeof(T));
    return v;
}

// --- SEH-protected helpers (no C++ objects with destructors inside __try) ---

int SafeFleetShipIds(std::uintptr_t fleet, std::uint32_t* out, int max) {
    __try {
        const int count = Read<int>(fleet + kFleetShipCount);
        if (count <= 0) return 0;
        const auto ids = Read<std::uintptr_t>(fleet + kFleetShipIds);
        const int n = count < max ? count : max;
        for (int i = 0; i < n; ++i) out[i] = Read<std::uint32_t>(ids + 4 * i);
        return n;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

std::uintptr_t SafeObjectFromId(std::uintptr_t table_var, std::uint32_t id, std::uintptr_t id_offset) {
    __try {
        const auto table = Read<std::uintptr_t>(table_var);
        if (table == 0) return 0;
        const std::uint32_t index = id & 0xffffff;
        if (index >= Read<std::uint32_t>(table + kTableCount)) return 0;
        const auto entries = Read<std::uintptr_t>(table + kTableEntries);
        const auto obj = Read<std::uintptr_t>(entries + index * 0x10 + kEntryObject);
        if (obj == 0 || Read<std::uint32_t>(obj + id_offset) != id) return 0;
        return obj;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

using GetDesignFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);

// Returns the stage pointer, or 0.
std::uintptr_t SafeDesignStage(std::uintptr_t ship) {
    __try {
        const std::uintptr_t holder = ship + kShipDesignHolder;
        const auto vtbl = Read<std::uintptr_t>(holder);
        const auto get_design = reinterpret_cast<GetDesignFn>(Read<std::uintptr_t>(vtbl + 0x10));
        const std::uintptr_t design = get_design(holder);
        if (design == 0) return 0;
        const auto stages = Read<std::uintptr_t>(design + kDesignStages);
        const int count = Read<int>(design + kDesignStageCount);
        const int index = Read<int>(ship + kShipStageIndex);
        if (stages == 0) return 0;
        if (index < 0 || index >= count) return stages;
        return stages + static_cast<std::uintptr_t>(index) * kStageSize;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

int SafeRequiredTemplates(std::uintptr_t stage, std::uintptr_t* out, int max) {
    __try {
        const int count = Read<int>(stage + kStageRequiredCount);
        if (count <= 0) return 0;
        const auto arr = Read<std::uintptr_t>(stage + kStageRequired);
        const int n = count < max ? count : max;
        for (int i = 0; i < n; ++i) out[i] = Read<std::uintptr_t>(arr + 8 * i);
        return n;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

// Copies an MSVC std::string located at `str` (data/SSO at +0, size at +0x10,
// capacity at +0x18) into buf (NUL-terminated); returns its length or -1.
int SafeStdString(std::uintptr_t str, char* buf, int buf_size) {
    __try {
        const auto size = Read<std::size_t>(str + 0x10);
        const auto cap = Read<std::size_t>(str + 0x18);
        if (size == 0 || size > 256 || cap < size) return -1;
        const std::uintptr_t data = cap >= 16 ? Read<std::uintptr_t>(str) : str;
        const int n = static_cast<int>(size) < buf_size - 1 ? static_cast<int>(size) : buf_size - 1;
        std::memcpy(buf, reinterpret_cast<const void*>(data), n);
        buf[n] = '\0';
        return n;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

std::uintptr_t SafeReadPtr(std::uintptr_t addr) {
    __try {
        return Read<std::uintptr_t>(addr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

using GetCoordFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);

std::uintptr_t SafeSystemCoordinate(std::uintptr_t system) {
    __try {
        const std::uintptr_t holder = system + kSystemCoordHolder;
        const auto vtbl = Read<std::uintptr_t>(holder);
        const auto get = reinterpret_cast<GetCoordFn>(Read<std::uintptr_t>(vtbl + 0x08));
        return get(holder);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

bool SafeSystemPosition(std::uintptr_t system, std::int64_t* x, std::int64_t* y) {
    __try {
        const std::uintptr_t coord = SafeSystemCoordinate(system);
        if (coord == 0) return false;
        *x = Read<std::int64_t>(coord + kCoordX);
        *y = Read<std::int64_t>(coord + kCoordY);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::uint32_t SafeReadU32(std::uintptr_t addr, std::uint32_t fallback) {
    __try {
        return Read<std::uint32_t>(addr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return fallback;
    }
}

std::string StdStringAt(std::uintptr_t str) {
    char buf[257];
    return SafeStdString(str, buf, sizeof(buf)) > 0 ? std::string(buf) : std::string();
}

void ResolveExeTlsIndex() {
    const auto base = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (dir.VirtualAddress == 0) return;
    const auto* tls = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(base + dir.VirtualAddress);
    g_exe_tls_index = *reinterpret_cast<const std::uint32_t*>(tls->AddressOfIndex);
    g_exe_tls_known = true;
}

}  // namespace

void SetShipTableVar(std::uintptr_t ship_table_var) {
    g_ship_table_var = ship_table_var;
}

std::vector<std::uint32_t> FleetShipIds(std::uintptr_t fleet) {
    std::uint32_t ids[256];
    const int n = fleet ? SafeFleetShipIds(fleet, ids, 256) : -1;
    if (n <= 0) return {};
    return std::vector<std::uint32_t>(ids, ids + n);
}

std::uintptr_t ShipFromId(std::uint32_t id) {
    return g_ship_table_var ? SafeObjectFromId(g_ship_table_var, id, kShipId) : 0;
}

std::vector<std::string> RequiredComponentKeys(std::uintptr_t ship) {
    std::vector<std::string> keys;
    if (ship == 0) return keys;
    const std::uintptr_t stage = SafeDesignStage(ship);
    if (stage == 0) return keys;
    std::uintptr_t templates[32];
    const int n = SafeRequiredTemplates(stage, templates, 32);
    for (int i = 0; i < n; ++i) {
        char buf[257];
        if (templates[i] != 0 && SafeStdString(templates[i] + kTemplateKey, buf, sizeof(buf)) > 0) {
            keys.emplace_back(buf);
        } else {
            keys.emplace_back("?");
        }
    }
    return keys;
}

// Required component templates of a design's stage (stage index out of range: the first stage).
std::uintptr_t SafeDesignStageOf(std::uintptr_t design, int index) {
    __try {
        if (design == 0) return 0;
        const auto stages = Read<std::uintptr_t>(design + kDesignStages);
        const int count = Read<int>(design + kDesignStageCount);
        if (stages == 0 || count <= 0) return 0;
        if (index < 0 || index >= count) index = 0;
        return stages + static_cast<std::uintptr_t>(index) * kStageSize;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

int DesignRequiredTemplates(std::uintptr_t design, int stage_index, std::uintptr_t* out, int max) {
    const std::uintptr_t stage = SafeDesignStageOf(design, stage_index);
    if (stage == 0) return 0;
    const int n = SafeRequiredTemplates(stage, out, max);
    return n > 0 ? n : 0;
}

// Design of a DesignRef / design holder (vt + 0x10), 0 if none.
std::uintptr_t SafeDesignOfRef(std::uintptr_t ref) {
    __try {
        if (ref == 0) return 0;
        const auto vtbl = Read<std::uintptr_t>(ref);
        return reinterpret_cast<GetDesignFn>(Read<std::uintptr_t>(vtbl + 0x10))(ref);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::uintptr_t DesignOfRef(std::uintptr_t ref) { return SafeDesignOfRef(ref); }

std::uintptr_t ObjectFromTable(std::uintptr_t table_var, std::uint32_t id, std::uintptr_t id_offset) {
    return table_var ? SafeObjectFromId(table_var, id, id_offset) : 0;
}

// Object at slot `index` of a game object table (0 if empty); count via TableSlots.
std::uintptr_t SafeTableSlot(std::uintptr_t table_var, std::uint32_t index) {
    __try {
        const auto table = Read<std::uintptr_t>(table_var);
        if (table == 0 || index >= Read<std::uint32_t>(table + kTableCount)) return 0;
        return Read<std::uintptr_t>(Read<std::uintptr_t>(table + kTableEntries) + index * 0x10 + kEntryObject);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::uint32_t TableSlots(std::uintptr_t table_var) {
    if (table_var == 0) return 0;
    const std::uintptr_t table = SafeReadPtr(table_var);
    return table ? static_cast<std::uint32_t>(SafeReadPtr(table + kTableCount) & 0xffffffffu) : 0;
}

std::uintptr_t TableSlot(std::uintptr_t table_var, std::uint32_t index) { return table_var ? SafeTableSlot(table_var, index) : 0; }

int RequiredTemplates(std::uintptr_t ship, std::uintptr_t* out, int max) {
    if (ship == 0) return 0;
    const std::uintptr_t stage = SafeDesignStage(ship);
    if (stage == 0) return 0;
    const int n = SafeRequiredTemplates(stage, out, max);
    return n > 0 ? n : 0;
}

std::string TemplateKey(std::uintptr_t tmpl) {
    return tmpl ? StdStringAt(tmpl + kTemplateKey) : std::string();
}

void SetBypassTableVar(std::uintptr_t bypass_table_var) {
    g_bypass_table_var = bypass_table_var;
}

std::uintptr_t BypassTableVar() {
    return g_bypass_table_var;
}

std::uintptr_t BypassFromId(std::uint32_t id) {
    return g_bypass_table_var ? SafeObjectFromId(g_bypass_table_var, id, kBypassId) : 0;
}

std::uintptr_t BypassType(std::uintptr_t bypass) {
    return bypass ? SafeReadPtr(bypass + kBypassTypePtr) : 0;
}

std::string BypassTypeKey(std::uintptr_t type) {
    return type ? StdStringAt(type + kBypassTypeKey) : std::string();
}

void SetFleetTableVar(std::uintptr_t fleet_table_var) {
    g_fleet_table_var = fleet_table_var;
}

std::uintptr_t FleetFromId(std::uint32_t id) {
    return g_fleet_table_var ? SafeObjectFromId(g_fleet_table_var, id, kFleetId) : 0;
}

void SetSystemTableVar(std::uintptr_t system_table_var) {
    g_system_table_var = system_table_var;
}

std::uintptr_t SystemTableVar() {
    return g_system_table_var;
}

std::uintptr_t SystemFromId(std::uint32_t id) {
    return g_system_table_var ? SafeObjectFromId(g_system_table_var, id, kSystemId) : 0;
}

std::uintptr_t SystemCoordinate(std::uintptr_t system) {
    return system ? SafeSystemCoordinate(system) : 0;
}

bool SystemPosition(std::uintptr_t system, Pos* out) {
    return system != 0 && SafeSystemPosition(system, &out->x, &out->y);
}

namespace {
// Slot = low 24 bits of the id (the handle table index). A slot is valid when its
// id matches the full id; it is written once (x, y first, then the id with release).
constexpr std::uint32_t kPosCacheSize = 1u << 15;  // 32768 systems
struct PosSlot {
    std::atomic<std::uint32_t> id{0xffffffffu};
    std::int64_t x = 0;
    std::int64_t y = 0;
};
PosSlot g_pos_cache[kPosCacheSize];
}  // namespace

// The cache is keyed by system id, and a new galaxy (new game, load, the main menu
// background galaxy) reuses the ids: it is cleared when the system table changes.
std::atomic<std::uint64_t> g_pos_gen{0};

std::uint64_t GalaxyGeneration() {
    const std::uintptr_t table = g_system_table_var ? SafeReadPtr(g_system_table_var) : 0;
    if (table == 0) return 0;
    const std::uintptr_t entries = SafeReadPtr(table + kTableEntries);
    const std::uint64_t count = SafeReadU32(table + kTableCount, 0);
    std::uint64_t g = (static_cast<std::uint64_t>(table) * 0x9E3779B97F4A7C15ULL) ^ entries ^ (count << 48);
    return g != 0 ? g : 1;
}

bool SystemPositionById(std::uint32_t system_id, Pos* out) {
    if (system_id == 0xffffffffu) return false;
    const std::uint64_t gen = GalaxyGeneration();
    if (g_pos_gen.load(std::memory_order_acquire) != gen) {
        for (PosSlot& slot : g_pos_cache) slot.id.store(0xffffffffu, std::memory_order_relaxed);
        g_pos_gen.store(gen, std::memory_order_release);
    }
    const std::uint32_t slot = system_id & 0xffffffu;
    if (slot < kPosCacheSize) {
        PosSlot& s = g_pos_cache[slot];
        if (s.id.load(std::memory_order_acquire) == system_id) {
            out->x = s.x;
            out->y = s.y;
            return true;
        }
    }
    if (!SystemPosition(SystemFromId(system_id), out)) return false;
    if (slot < kPosCacheSize) {
        PosSlot& s = g_pos_cache[slot];
        std::uint32_t expected = 0xffffffffu;
        // Only the first writer fills an empty slot; others just use their own result.
        if (s.id.load(std::memory_order_relaxed) == expected) {
            s.x = out->x;
            s.y = out->y;
            s.id.compare_exchange_strong(expected, system_id, std::memory_order_release);
        }
    }
    return true;
}

namespace {
using SpatialResolverFn = std::uintptr_t(__fastcall*)(std::uint32_t type, std::uint32_t id);
SpatialResolverFn g_spatial_resolver = nullptr;

std::uintptr_t SafeSpatialCoordinate(std::uint32_t type, std::uint32_t id) {
    __try {
        const std::uintptr_t obj = g_spatial_resolver(type, id);
        if (obj == 0) return 0;
        const auto vtbl = Read<std::uintptr_t>(obj);
        using IsValidFn = bool(__fastcall*)(std::uintptr_t);
        if (!reinterpret_cast<IsValidFn>(Read<std::uintptr_t>(vtbl + 0x20))(obj)) return 0;
        return reinterpret_cast<GetCoordFn>(Read<std::uintptr_t>(vtbl + 0x08))(obj);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
}  // namespace

void SetSpatialResolver(std::uintptr_t fn) {
    g_spatial_resolver = reinterpret_cast<SpatialResolverFn>(fn);
}

std::uintptr_t SpatialObjectHolder(std::uint32_t type, std::uint32_t id) {
    if (g_spatial_resolver == nullptr) return 0;
    __try {
        return g_spatial_resolver(type, id);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::uintptr_t SpatialObjectCoordinate(std::uint32_t type, std::uint32_t id) {
    return g_spatial_resolver ? SafeSpatialCoordinate(type, id) : 0;
}

std::uint32_t SystemId(std::uintptr_t system) {
    return system ? SafeReadU32(system + kSystemId, 0xffffffffu) : 0xffffffffu;
}

std::uint32_t BypassSystemId(std::uintptr_t bypass) {
    return bypass ? SafeReadU32(bypass + kBypassSystemId, 0xffffffffu) : 0xffffffffu;
}

int BypassTypeConnection(std::uintptr_t type) {
    if (type == 0) return -1;
    const std::uint32_t v = SafeReadU32(type + kBypassTypeConnection, 0xffffffffu);
    return v > 16 ? -1 : static_cast<int>(v);
}

namespace {
std::uintptr_t g_mod_base_var = 0;
std::uintptr_t g_mod_count_var = 0;
std::uintptr_t g_hyper_speed_var = 0;
using ModReaderFn = std::int64_t*(__fastcall*)(std::uintptr_t ctx, std::int64_t* out, std::uintptr_t mods, int idx);
ModReaderFn g_mod_reader = nullptr;
using HolderGetFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);

std::int64_t SafeShipModifier(std::uintptr_t ship, int index) {
    __try {
        const std::uintptr_t stage = SafeDesignStage(ship);
        if (stage == 0) return 0;
        const auto ctx = Read<std::uintptr_t>(stage + 0x08);
        const std::uintptr_t holder = ship + 0x40;
        const auto vtbl = Read<std::uintptr_t>(holder);
        const std::uintptr_t mods = reinterpret_cast<HolderGetFn>(Read<std::uintptr_t>(vtbl + 0x90))(holder);
        if (mods == 0) return 0;
        std::int64_t out = 0;
        g_mod_reader(ctx, &out, mods, index);
        return out;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
}  // namespace

void SetModifierRegistry(std::uintptr_t base_var, std::uintptr_t count_var) {
    g_mod_base_var = base_var;
    g_mod_count_var = count_var;
}

int ModifierIndex(const char* name) {
    if (g_mod_base_var == 0 || g_mod_count_var == 0) return -1;
    // Records keep the localisation key ("MOD_SHIP_INTERSTELLAR_SPEED_MULT" for
    // ship_interstellar_speed_mult) at +0x10 and +0x40, not the script name.
    std::string key = "MOD_";
    for (const char* c = name; *c; ++c) key.push_back(static_cast<char>(*c >= 'a' && *c <= 'z' ? *c - 32 : *c));
    const std::uintptr_t base = SafeReadPtr(g_mod_base_var);
    const std::uint32_t count = SafeReadU32(g_mod_count_var, 0);
    if (base == 0 || count == 0 || count > 100000) return -1;
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uintptr_t e = base + static_cast<std::uintptr_t>(i) * 0xb0;
        for (std::uintptr_t off : {std::uintptr_t{0x10}, std::uintptr_t{0x40}, std::uintptr_t{0x70}}) {
            const std::string s = StdStringAt(e + off);
            // Built-in modifiers keep "MOD_<NAME>", dynamic and scripted ones (registered by
            // FUN_1404029f0) "mod_<name>": compare case-insensitively.
            if (s.size() == key.size() && _stricmp(s.c_str(), key.c_str()) == 0) return static_cast<int>(i);
            if (s == name) return static_cast<int>(i);
        }
    }
    return -1;
}


void SetModifierReader(std::uintptr_t fn) {
    g_mod_reader = reinterpret_cast<ModReaderFn>(fn);
}

std::int64_t ShipModifier(std::uintptr_t ship, int index) {
    if (ship == 0 || index < 0 || g_mod_reader == nullptr) return 0;
    return SafeShipModifier(ship, index);
}

void SetHyperdriveSpeedVar(std::uintptr_t var) {
    g_hyper_speed_var = var;
}

std::int64_t HyperdriveSpeed() {
    return g_hyper_speed_var ? static_cast<std::int64_t>(SafeReadPtr(g_hyper_speed_var)) : 0;
}

std::uintptr_t ExeTlsBlock() {
    static const bool resolved = (ResolveExeTlsIndex(), true);
    (void)resolved;
    if (!g_exe_tls_known) return 0;
    const auto tls_array = static_cast<std::uintptr_t>(__readgsqword(0x58));  // TEB.ThreadLocalStoragePointer
    if (tls_array == 0) return 0;
    return SafeReadPtr(tls_array + 8 * static_cast<std::uintptr_t>(g_exe_tls_index));
}


// 4.6.1 (the author's research notes): fleet + 0x44c owner country id;
// the spatial resolver returns megastructure + 0x38 for type 6 (id at mega + 0x08, owner
// country id at mega + 0x1d0); country table: id at country + 0x20, modifiers (total) at
// country + 0x3670 (4.6.2; 4.6.1: 0x3630), read with ModifierList::Get(list, &out, index).
namespace {
constexpr std::uintptr_t kFleetOwner = 0x44c;
constexpr std::uint32_t kSpatialMegastructure = 6;
constexpr std::uintptr_t kResolvedMegaOffset = 0x38;
constexpr std::uintptr_t kMegaId = 0x08;
constexpr std::uintptr_t kMegaOwner = 0x1d0;
constexpr std::uintptr_t kCountryId = 0x20;
constexpr std::uintptr_t kCountryModifiers = 0x3670;
std::uintptr_t g_country_table_var = 0;
using ModifierGetFn = std::int64_t*(__fastcall*)(std::uintptr_t list, std::int64_t* out, int index);
ModifierGetFn g_modifier_get = nullptr;

std::uint32_t SafeMegaOwner(std::uint32_t type, std::uint32_t id) {
    __try {
        const std::uintptr_t obj = g_spatial_resolver(type, id);
        if (obj == 0) return 0xffffffffu;
        const std::uintptr_t mega = obj - kResolvedMegaOffset;
        if (Read<std::uint32_t>(mega + kMegaId) != id) return 0xffffffffu;  // not found: dummy object
        return Read<std::uint32_t>(mega + kMegaOwner);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffffffffu;
    }
}

std::int64_t SafeModifierGet(std::uintptr_t list, int index) {
    __try {
        std::int64_t out = 0;
        g_modifier_get(list, &out, index);
        return out;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
}  // namespace

void SetWormholeData(std::uintptr_t country_table_var, std::uintptr_t modifier_get) {
    g_country_table_var = country_table_var;
    g_modifier_get = reinterpret_cast<ModifierGetFn>(modifier_get);
}

std::uintptr_t FleetTableVar() {
    return g_fleet_table_var;
}

// Fleet size in command points (the "15" of "15/60" in the fleet view): fleet + 0x1288,
// int64 fixed point, sum of the ships' size_multiplier (Fleet::RecalcSize): corvette 5,
// destroyer 10, cruiser 20, battleship 40 (used as they are, not scaled to 1.9).
constexpr std::int64_t kFixedOneGame = 100000;
constexpr std::uintptr_t kFleetCommandPoints = 0x1288;
constexpr std::uintptr_t kSystemOwner = 0x1598;  // uint32 country id, 0xffffffff = none

// The fleet's cached sum (fleet + 0x1288) can be stale (0 after a merge until the game
// recalculates it), so the sum is taken from the ships: stage + 0x08 = ship size,
// ship size + 0x6a8 = size_multiplier (int64 fixed point), as Fleet::RecalcSize does.
constexpr std::uintptr_t kStageShipSize = 0x08;
constexpr std::uintptr_t kShipSizeMultiplier = 0x6a8;

std::int64_t SafeShipSizeMultiplier(std::uintptr_t stage) {
    __try {
        const auto size = Read<std::uintptr_t>(stage + kStageShipSize);
        return size ? Read<std::int64_t>(size + kShipSizeMultiplier) : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::uintptr_t ShipSizeOf(std::uintptr_t ship) {
    const std::uintptr_t stage = ship ? SafeDesignStage(ship) : 0;
    return stage ? SafeReadPtr(stage + kStageShipSize) : 0;
}

std::int64_t FleetWormholeSize(std::uintptr_t fleet) {
    if (fleet == 0) return 0;
    std::int64_t sum = 0;
    for (std::uint32_t id : FleetShipIds(fleet)) {
        const std::uintptr_t ship = ShipFromId(id);
        const std::uintptr_t stage = ship ? SafeDesignStage(ship) : 0;
        const std::int64_t m = stage ? SafeShipSizeMultiplier(stage) : 0;
        if (m > 0 && m < 10000 * kFixedOneGame) sum += m;
    }
    if (sum <= 0) {
        const std::int64_t cp = static_cast<std::int64_t>(SafeReadPtr(fleet + kFleetCommandPoints));
        if (cp > 0 && cp < 1000000 * kFixedOneGame) sum = cp;
    }
    return sum / kFixedOneGame;  // 4.x command points as they are (user decision)
}

std::uint32_t SystemOwnerId(std::uint32_t system_id) {
    const std::uintptr_t sys = SystemFromId(system_id);
    return sys ? SafeReadU32(sys + kSystemOwner, 0xffffffffu) : 0xffffffffu;
}

std::uint32_t FleetOwnerId(std::uintptr_t fleet) {
    return fleet ? SafeReadU32(fleet + kFleetOwner, 0xffffffffu) : 0xffffffffu;
}

std::uint32_t ShipOwnerId(std::uint32_t ship_id) {
    constexpr std::uintptr_t kShipFleetId = 0xa58;
    const std::uintptr_t ship = ShipFromId(ship_id);
    if (ship == 0) return 0xffffffffu;
    return FleetOwnerId(FleetFromId(SafeReadU32(ship + kShipFleetId, 0xffffffffu)));
}

std::uint32_t MegastructureOwnerId(std::uint32_t type, std::uint32_t id) {
    if (type != kSpatialMegastructure || g_spatial_resolver == nullptr) return 0xffffffffu;
    return SafeMegaOwner(type, id);
}

std::uintptr_t CountryFromId(std::uint32_t id) {
    return g_country_table_var ? SafeObjectFromId(g_country_table_var, id, kCountryId) : 0;
}

std::int64_t CountryModifier(std::uint32_t country_id, const char* name) {
    if (g_modifier_get == nullptr || name == nullptr) return 0;
    // Index cache by name pointer (callers pass literals).
    static SRWLOCK lock = SRWLOCK_INIT;
    static std::vector<std::pair<const char*, int>> cache;
    int index = -2;
    AcquireSRWLockShared(&lock);
    for (const auto& e : cache) {
        if (e.first == name) index = e.second;
    }
    ReleaseSRWLockShared(&lock);
    if (index == -2) {
        index = ModifierIndex(name);
        AcquireSRWLockExclusive(&lock);
        cache.emplace_back(name, index);
        ReleaseSRWLockExclusive(&lock);
    }
    if (index < 0) return 0;
    const std::uintptr_t country = CountryFromId(country_id);
    if (country == 0) return 0;
    return SafeModifierGet(country + kCountryModifiers, index);
}
}  // namespace ftl::game
