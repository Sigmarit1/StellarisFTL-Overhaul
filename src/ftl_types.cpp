#include "ftl_types.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "game.h"
#include "log.h"

namespace ftl::types {
namespace {

// Fields of a component template from its script (ftl_overhaul_* keys, read by the DLL's parser
// hook): template pointer -> fields. Written while the game loads its database, read later.
struct ScriptDrive {
    bool has_type = false;
    Ftl type = Ftl::kHyper;
    bool generator = false;      // ftl_overhaul_type = wormhole_generator
    bool jump = false;           // ftl_overhaul_type = jump: a jump drive (warp movement, fixed windup, instant)
    bool speed_set = false;      // ftl_overhaul_speed given (jump drive: flies through space instead of instant)
    std::int64_t range = -1;     // fixed point, -1 = not set
    std::int64_t speed = kFixedOne, windup = kFixedOne, winddown = kFixedOne;  // multipliers, fixed point
    std::int64_t inhibitor_radius = -1;  // ftl_overhaul_inhibitor_radius (fixed point), -1 = not set
};
SRWLOCK g_script_lock = SRWLOCK_INIT;
std::atomic<std::uint64_t> g_fields_version{0};
std::unordered_map<std::uintptr_t, ScriptDrive> g_script_comp;
struct ScriptBypass {
    std::int64_t range = -1;          // own range (fixed point)
    bool flight = true;
    std::int64_t speed = kFixedOne;   // multiplier of the fleet's warp speed
    bool script_windup = false;
    int inhibitable = 0;              // ftl_overhaul_inhibitable: 0 no, 1 line, 2 reach
    bool magnetic = false;            // ftl_overhaul_magnetic: arrivals through it are pulled by FTL magnets
    std::uint8_t users = 0;           // ftl_overhaul_users: UsersBit mask, 0 = every fleet
};
std::unordered_map<std::uintptr_t, ScriptBypass> g_script_bypass;  // bypass type -> fields

// A drive known to the DLL (script fields or the fallback table); index + 1 = ShipFtlInfo::drive.
struct Drive {
    Ftl type = Ftl::kHyper;
    bool generator = false;
    bool jump = false;
    bool jump_flies = false;  // jump drive with ftl_overhaul_speed: flight through space
    std::int64_t range = 0;  // fixed point
    std::int64_t speed = kFixedOne, windup = kFixedOne, winddown = kFixedOne;
};
SRWLOCK g_drives_lock = SRWLOCK_INIT;
std::vector<Drive> g_drives;

bool ParseFixed(const char* text, std::int64_t* out) {
    if (text == nullptr || *text == 0) return false;
    char* end = nullptr;
    const double v = std::strtod(text, &end);
    if (end == text || *end != 0 || !(v >= 0) || v > 100000) return false;
    *out = static_cast<std::int64_t>(v * static_cast<double>(kFixedOne) + 0.5);
    return true;
}

// Our script-defined ship modifiers (common/scripted_modifiers); indices resolved
// lazily once the game has loaded its scripts.
// The drives' and generators' own values are these modifiers too (ship_modifier of the component: the game shows
// them in the tooltip); the components have no numeric ftl_overhaul_* fields (user decision 2026-12-10).
enum WarpMod {
    kRangeAdd, kRangeMult, kSpeedMult, kWindupMult, kWinddownMult,
    kJumpRangeAdd, kJumpRangeMult, kJumpWindupMult, kJumpWinddownMult,
    kWormholeRangeAdd, kJumpFlightSpeed, kWormholeQueueAdd,
    kWarpModCount
};
const char* const kWarpModNames[kWarpModCount] = {
    "ship_warp_range_add", "ship_warp_range_mult", "ship_warp_speed_mult", "ship_warp_windup_mult",
    "ship_warp_winddown_mult",
    "ship_jump_range_add", "ship_jump_range_mult", "ship_jump_windup_mult", "ship_jump_winddown_mult",
    "ship_wormhole_range_add", "ship_jump_flight_speed", "ship_wormhole_queue_add",
};
std::atomic<int> g_warp_mod_index[kWarpModCount] = {-2, -2, -2, -2, -2, -2, -2, -2, -2, -2, -2, -2};  // -2 = not resolved yet
std::atomic<int> g_warp_mod_retry{0};

int WarpModIndex(WarpMod m) {
    int idx = g_warp_mod_index[m].load(std::memory_order_acquire);
    if (idx >= 0 || idx == -1) return idx;
    // Not resolved yet (or not found): retry now and then (cheap enough).
    if ((g_warp_mod_retry.fetch_add(1, std::memory_order_relaxed) & 255) != 0 && idx == -3) return -1;
    idx = game::ModifierIndex(kWarpModNames[m]);
    g_warp_mod_index[m].store(idx >= 0 ? idx : -3, std::memory_order_release);
    static std::atomic<int> dumped{0};
    if (idx < 0 && dumped.exchange(1) == 0) {
        FTL_LOG("ftl: modifier %s not found in the registry; dumping a known record", kWarpModNames[m]);
    }
    return idx >= 0 ? idx : -1;
}

std::int64_t Mod(std::uintptr_t ship, WarpMod m) {
    const int idx = WarpModIndex(m);
    return idx >= 0 ? game::ShipModifier(ship, idx) : 0;
}

// a x (1 + mult), fixed point; the factor never goes below 0.1.
std::int64_t ApplyMult(std::int64_t a, std::int64_t mult) {
    std::int64_t f = kFixedOne + mult;
    if (f < kFixedOne / 10) f = kFixedOne / 10;
    return a * f / kFixedOne;
}

constexpr int kConnectionHyperRelay = 3;  // CanConnect: case 3 = adjacent systems

// Caches: game object pointer (component template / bypass type) -> result.
// These are database entries that live for the whole game session.
// Drive value: index into g_drives + 1, 0 = not one of ours.
SRWLOCK g_drive_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, std::uint8_t> g_drive_cache;
SRWLOCK g_bypass_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, BypassClass> g_bypass_cache;

std::uint8_t RegisterDrive(const Drive& d) {
    AcquireSRWLockExclusive(&g_drives_lock);
    std::uint8_t idx = 0;
    if (g_drives.size() < 250) {
        g_drives.push_back(d);
        idx = static_cast<std::uint8_t>(g_drives.size());
    }
    ReleaseSRWLockExclusive(&g_drives_lock);
    return idx;
}

Drive DriveAt(std::uint8_t idx) {
    Drive d;
    AcquireSRWLockShared(&g_drives_lock);
    if (idx > 0 && idx <= g_drives.size()) d = g_drives[idx - 1];
    ReleaseSRWLockShared(&g_drives_lock);
    return d;
}

// Drive value of a component template: index into g_drives + 1, 0 = not one of ours.
std::uint8_t DriveIndex(std::uintptr_t tmpl) {
    AcquireSRWLockShared(&g_drive_lock);
    const auto it = g_drive_cache.find(tmpl);
    const bool found = it != g_drive_cache.end();
    const std::uint8_t v = found ? it->second : 0;
    ReleaseSRWLockShared(&g_drive_lock);
    if (found) return v;

    Drive d;
    bool ours = false;
    AcquireSRWLockShared(&g_script_lock);
    const auto sc = g_script_comp.find(tmpl);
    if (sc != g_script_comp.end() && sc->second.has_type) {
        const ScriptDrive& f = sc->second;
        d.type = f.type;
        d.generator = f.generator;
        d.jump = f.jump;
        // the numbers are ship modifiers (ship_warp_* / ship_jump_* / ship_wormhole_range_add): no base here
        ours = true;
    }
    ReleaseSRWLockShared(&g_script_lock);
    const std::uint8_t value = ours ? RegisterDrive(d) : 0;
    AcquireSRWLockExclusive(&g_drive_lock);
    g_drive_cache.emplace(tmpl, value);
    ReleaseSRWLockExclusive(&g_drive_lock);
    return value;
}

// Path cache class of a warp / jump range (the ship's real range: drive modifiers + other sources), 1..6.
std::uint8_t WarpRangeClass(std::int64_t range) {
    static const std::int64_t kBounds[] = {50, 70, 90, 100, 150};
    std::uint8_t cls = 1;
    for (std::int64_t b : kBounds) {
        if (range <= b * kFixedOne) break;
        ++cls;
    }
    return cls;
}

}  // namespace

const char* Name(Ftl t) {
    switch (t) {
        case Ftl::kHyper: return "hyper";
        case Ftl::kWarp: return "warp";
        case Ftl::kWormhole: return "wormhole";
    }
    return "?";
}

const char* Name(BypassClass c) {
    switch (c) {
        case BypassClass::kVanilla: return "vanilla";
        case BypassClass::kWarpNode: return "warp node";
        case BypassClass::kHyperRelay: return "hyper relay";
        case BypassClass::kWarpOwnRange: return "warp own range";
        case BypassClass::kWormholeStation: return "wormhole station";
        case BypassClass::kWormholeGateLink: return "wormhole gate link";
    }
    return "?";
}

ShipFtlInfo ShipFtl(std::uintptr_t ship) {
    ShipFtlInfo info;
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    for (int i = 0; i < n; ++i) {
        if (templates[i] == 0) continue;
        const std::uint8_t d = DriveIndex(templates[i]);
        if (d != 0) {
            const Drive drive = DriveAt(d);
            if (drive.generator) continue;  // a wormhole generator is no drive (stations)
            info.type = drive.type;
            info.drive = d;
            info.jump = drive.jump;
            if (info.type == Ftl::kWarp) {
                const std::int64_t base = drive.range;
                info.warp_range = drive.jump ? ApplyMult(base + Mod(ship, kJumpRangeAdd), Mod(ship, kJumpRangeMult))
                                             : ApplyMult(base + Mod(ship, kRangeAdd), Mod(ship, kRangeMult));
                if (info.warp_range < kFixedOne) info.warp_range = kFixedOne;
                const std::int64_t cap = MaxWarpRange();  // define WARP_MAX_JUMP_RANGE
                if (info.warp_range > cap) info.warp_range = cap;
                const std::int64_t speed = game::HyperdriveSpeed() * ModDefineFixed(ModDefine::kWarpSpeedPercent) / (100 * kFixedOne);
                info.warp_speed = ApplyMult(speed, Mod(ship, kSpeedMult));
                if (info.warp_speed < 1) info.warp_speed = 1;
                if (drive.jump) {
                    // jump drive: windup / winddown are whole ticks per jump (fixed point), JUMP_DRIVE_MOVE_* x
                    // (1 + ship_jump_windup / winddown_mult); the transit is instant (a speed so high that the flight
                    // costs nothing) unless ship_jump_flight_speed > 0: then the ship flies at the warp speed x that
                    const std::int64_t flight = Mod(ship, kJumpFlightSpeed);
                    info.jump_flies = flight > 0;
                    info.warp_speed = flight > 0 ? speed * flight / kFixedOne : kInstantSpeed;
                    info.windup_k = ApplyMult(ModDefineFixed(ModDefine::kJumpWindup) * drive.windup / kFixedOne, Mod(ship, kJumpWindupMult));
                    info.winddown_k = ApplyMult(ModDefineFixed(ModDefine::kJumpWinddown) * drive.winddown / kFixedOne, Mod(ship, kJumpWinddownMult));
                } else {
                    info.windup_k = ApplyMult(ModDefineFixed(ModDefine::kWarpWindupPerUnit) * drive.windup / kFixedOne, Mod(ship, kWindupMult));
                    info.winddown_k =
                        ApplyMult(ModDefineFixed(ModDefine::kWarpWinddownPerUnit) * drive.winddown / kFixedOne, Mod(ship, kWinddownMult));
                }
                info.range_class = WarpRangeClass(info.warp_range);
            }
            return info;
        }
    }
    return info;
}

Ftl ShipFtlType(std::uintptr_t ship) {
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    for (int i = 0; i < n; ++i) {
        if (templates[i] == 0) continue;
        const std::uint8_t d = DriveIndex(templates[i]);
        if (d != 0) {
            const Drive drive = DriveAt(d);
            if (!drive.generator) return drive.type;
        }
    }
    return Ftl::kHyper;
}

bool TemplatesFtl(const std::uintptr_t* templates, int n, Ftl* type, bool* jump) {
    for (int i = 0; i < n; ++i) {
        if (templates[i] == 0) continue;
        const std::uint8_t d = DriveIndex(templates[i]);
        if (d != 0) {
            const Drive drive = DriveAt(d);
            if (drive.generator) continue;
            *type = drive.type;
            *jump = drive.jump;
            return true;
        }
    }
    *type = Ftl::kHyper;
    *jump = false;
    return false;
}

bool ShipIsJump(std::uintptr_t ship) {
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    for (int i = 0; i < n; ++i) {
        if (templates[i] == 0) continue;
        const std::uint8_t d = DriveIndex(templates[i]);
        if (d != 0) {
            const Drive drive = DriveAt(d);
            if (!drive.generator) return drive.jump;
        }
    }
    return false;
}

FleetFtlInfo FleetFtl(std::uintptr_t fleet) {
    FleetFtlInfo info;
    const auto ids = game::FleetShipIds(fleet);
    bool first = true;
    for (std::uint32_t id : ids) {
        const std::uintptr_t ship = game::ShipFromId(id);
        if (ship == 0) continue;
        const ShipFtlInfo s = ShipFtl(ship);
        if (first) {
            info.ok = true;
            info.type = s.type;
            info.jump = s.jump;
            info.jump_flies = s.jump_flies;
            info.warp_range = s.warp_range;
            // Path cache key: warp = 1 + drive index; wormhole = 7 (own key, station based).
            info.cache_class = s.type == Ftl::kWarp ? s.range_class : (s.type == Ftl::kWormhole ? 7 : 0);
            info.warp_speed = s.warp_speed;
            info.windup_k = s.windup_k;
            info.winddown_k = s.winddown_k;
            first = false;
            if (info.type != Ftl::kWarp) break;  // only warp needs the other ships
        } else if (s.type == Ftl::kWarp) {
            if (s.warp_range < info.warp_range) {
                info.warp_range = s.warp_range;  // the fleet jumps as far as its weakest drive
                info.cache_class = s.range_class;
            }
            if (s.warp_speed < info.warp_speed) info.warp_speed = s.warp_speed;  // slowest ship
            if (s.jump_flies) info.jump_flies = true;  // one flying jump ship: the fleet flies (at its speed)
            if (s.windup_k > info.windup_k) info.windup_k = s.windup_k;
            if (s.winddown_k > info.winddown_k) info.winddown_k = s.winddown_k;
        }
    }
    return info;
}

std::uint8_t ScriptBypassUsers(std::uintptr_t type);  // ftl_overhaul_users without the fast table

namespace {
// Lock-free fast path: bypass types are few (< 64) and never freed during a game.
struct FastTypeClass {
    std::atomic<std::uintptr_t> type{0};
    BypassClass cls = BypassClass::kVanilla;
    std::uint8_t users = 0;
};
constexpr int kFastTypes = 64;
FastTypeClass g_fast_types[kFastTypes];
std::atomic<int> g_fast_count{0};

void RememberFast(std::uintptr_t type, BypassClass cls, std::uint8_t users) {
    const int n = g_fast_count.load(std::memory_order_acquire);
    for (int i = 0; i < n; ++i) {
        if (g_fast_types[i].type.load(std::memory_order_acquire) == type) return;
    }
    // Called under g_bypass_lock (exclusive): single writer.
    if (n < kFastTypes) {
        g_fast_types[n].cls = cls;
        g_fast_types[n].users = users;
        g_fast_types[n].type.store(type, std::memory_order_release);
        g_fast_count.store(n + 1, std::memory_order_release);
    }
}
}  // namespace

BypassClass ClassifyBypassType(std::uintptr_t bypass_type) {
    if (bypass_type == 0) return BypassClass::kVanilla;
    const int fast_n = g_fast_count.load(std::memory_order_acquire);
    for (int i = 0; i < fast_n; ++i) {
        if (g_fast_types[i].type.load(std::memory_order_acquire) == bypass_type) return g_fast_types[i].cls;
    }
    AcquireSRWLockShared(&g_bypass_lock);
    const auto it = g_bypass_cache.find(bypass_type);
    const bool found = it != g_bypass_cache.end();
    const BypassClass v = found ? it->second : BypassClass::kVanilla;
    ReleaseSRWLockShared(&g_bypass_lock);
    if (found) return v;

    const std::string key = game::BypassTypeKey(bypass_type);
    const int connection = game::BypassTypeConnection(bypass_type);
    BypassClass value = BypassClass::kVanilla;
    if (connection == kConnectionWarp) value = BypassClass::kWarpNode;
    if (connection == kConnectionWarp) {
        // a warp bypass with its own ftl_overhaul_range: linked / jumps that far, not by the drive
        if (BypassOwnRange(bypass_type) > 0) value = BypassClass::kWarpOwnRange;
    }
    if (connection == kConnectionWormhole) value = BypassClass::kWormholeStation;
    if (key == "ftl_wormhole_gate_link") value = BypassClass::kWormholeGateLink;
    if (value == BypassClass::kVanilla && connection == kConnectionHyperRelay) {
        value = BypassClass::kHyperRelay;
    }
    AcquireSRWLockExclusive(&g_bypass_lock);
    g_bypass_cache.emplace(bypass_type, value);
    RememberFast(bypass_type, value, ScriptBypassUsers(bypass_type));
    ReleaseSRWLockExclusive(&g_bypass_lock);
    return value;
}

namespace {
struct ModDefineRule {
    const char* key;
    std::int64_t default_units;
};
const ModDefineRule kModDefines[static_cast<int>(ModDefine::kCount)] = {
    {"WARP_MAX_JUMP_RANGE", 100},
    {"WORMHOLE_MAX_RANGE", 130},
    {"WORMHOLE_BASE_RANGE", 65},
    {"WARP_SPEED_PERCENT", 35},
    {"WARP_WINDUP_PER_UNIT", 1},
    {"WARP_WINDDOWN_PER_UNIT", 8},
    {"WORMHOLE_BASE_CAPACITY", 200},
    {"WORMHOLE_FOREIGN_CAPACITY_MULT", 0},  // 1.3: set below (fixed point defaults)
    {"WORMHOLE_OPEN_RATE", 0},              // 1.3
    {"WORMHOLE_STATION_QUEUE", 1},
    {"INHIBITOR_RADIUS", 35},
    {"FTL_MAGNET_DISTANCE", 50},  // read from the vanilla namespace NGameplay
    {"NEIGHBOR_DISTANCE", 30},
    {"JUMP_DRIVE_MOVE_WINDUP", 150},
    {"JUMP_DRIVE_MOVE_WINDDOWN", 50},
    {"OUTPOST_STATION_ONE_JUMP", 1},
    {"PATH_HEURISTIC", 1},
};
std::atomic<std::int64_t> g_mod_defines[static_cast<int>(ModDefine::kCount)] = {
    {100 * kFixedOne}, {130 * kFixedOne}, {65 * kFixedOne},  {35 * kFixedOne},
    {1 * kFixedOne},   {8 * kFixedOne},   {200 * kFixedOne}, {130000},
    {130000},          {1 * kFixedOne},   {35 * kFixedOne},  {50 * kFixedOne},
    {30 * kFixedOne},  {150 * kFixedOne}, {50 * kFixedOne}, {1 * kFixedOne}, {1 * kFixedOne},
};
}  // namespace

const char* ModDefineKey(ModDefine d) { return kModDefines[static_cast<int>(d)].key; }

std::int64_t ModDefineFixed(ModDefine d) {
    return g_mod_defines[static_cast<int>(d)].load(std::memory_order_relaxed);
}

bool SetModDefine(const char* key, double units) {
    for (int i = 0; i < static_cast<int>(ModDefine::kCount); ++i) {
        if (std::strcmp(key, kModDefines[i].key) != 0) continue;
        const bool zero_ok = i == static_cast<int>(ModDefine::kWormholeStationQueue) ||
                             i == static_cast<int>(ModDefine::kOutpostStationOneJump) ||
                             i == static_cast<int>(ModDefine::kPathHeuristic);
        if (!(units > 0 || (zero_ok && units == 0)) || units > 100000) return false;
        g_mod_defines[i].store(static_cast<std::int64_t>(units * static_cast<double>(kFixedOne) + 0.5),
                               std::memory_order_relaxed);
        g_fields_version.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

std::int64_t MaxWarpRange() { return ModDefineFixed(ModDefine::kWarpMaxJumpRange); }

std::int64_t LinkRange(std::uintptr_t bypass_type) {
    const std::int64_t own = BypassOwnRange(bypass_type);
    if (own > 0) return own;
    return MaxWarpRange();
}

}  // namespace ftl::types

namespace ftl::types {

FieldResult SetComponentField(std::uintptr_t tmpl, const char* key, const char* value) {
    if (key == nullptr || std::strncmp(key, "ftl_overhaul_", 13) != 0) return FieldResult::kNotOurs;
    g_fields_version.fetch_add(1, std::memory_order_relaxed);
    const char* k = key + 13;
    AcquireSRWLockExclusive(&g_script_lock);
    ScriptDrive& f = g_script_comp[tmpl];
    FieldResult r = FieldResult::kOk;
    std::int64_t v = 0;
    if (std::strcmp(k, "type") == 0) {
        if (value != nullptr && std::strcmp(value, "warp") == 0) {
            f.has_type = true, f.type = Ftl::kWarp, f.generator = false, f.jump = false;
        } else if (value != nullptr && std::strcmp(value, "jump") == 0) {
            f.has_type = true, f.type = Ftl::kWarp, f.generator = false, f.jump = true;
        } else if (value != nullptr && std::strcmp(value, "wormhole") == 0) {
            f.has_type = true, f.type = Ftl::kWormhole, f.generator = false, f.jump = false;
        } else if (value != nullptr && std::strcmp(value, "wormhole_generator") == 0) {
            f.has_type = true, f.type = Ftl::kWormhole, f.generator = true, f.jump = false;
        } else {
            r = FieldResult::kBadValue;
        }
    } else if (std::strcmp(k, "inhibitor_radius") == 0) {
        if (ParseFixed(value, &v) && v > 0) f.inhibitor_radius = v; else r = FieldResult::kBadValue;
    } else {
        r = FieldResult::kUnknownKey;
    }
    ReleaseSRWLockExclusive(&g_script_lock);
    return r;
}

// "hyper warp wormhole jump" (words separated by spaces, commas or '_') -> UsersBit mask; -1 = bad value
static int ParseUsers(const char* value) {
    if (value == nullptr) return -1;
    int mask = 0;
    const char* p = value;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == '_' || *p == '	') ++p;
        const char* s = p;
        while (*p && *p != ' ' && *p != ',' && *p != '_' && *p != '	') ++p;
        const std::size_t len = static_cast<std::size_t>(p - s);
        if (len == 0) break;
        if (len == 5 && std::strncmp(s, "hyper", 5) == 0) mask |= UsersBit(Ftl::kHyper);
        else if (len == 4 && std::strncmp(s, "warp", 4) == 0) mask |= UsersBit(Ftl::kWarp);
        else if (len == 8 && std::strncmp(s, "wormhole", 8) == 0) mask |= UsersBit(Ftl::kWormhole);
        else if (len == 4 && std::strncmp(s, "jump", 4) == 0) mask |= kUsersJump;
        else return -1;
    }
    return mask > 0 ? mask : -1;
}

FieldResult SetBypassField(std::uintptr_t type, const char* key, const char* value) {
    if (key == nullptr || std::strncmp(key, "ftl_overhaul_", 13) != 0) return FieldResult::kNotOurs;
    g_fields_version.fetch_add(1, std::memory_order_relaxed);
    const char* k = key + 13;
    std::int64_t v = 0;
    FieldResult r = FieldResult::kOk;
    AcquireSRWLockExclusive(&g_script_lock);
    ScriptBypass& f = g_script_bypass[type];
    if (std::strcmp(k, "range") == 0) {
        if (ParseFixed(value, &v) && v > 0) f.range = v; else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "flight") == 0) {
        if (value != nullptr && std::strcmp(value, "yes") == 0) f.flight = true;
        else if (value != nullptr && std::strcmp(value, "no") == 0) f.flight = false;
        else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "speed") == 0) {
        if (ParseFixed(value, &v) && v > 0) f.speed = v; else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "windup") == 0) {
        if (value != nullptr && std::strcmp(value, "script") == 0) f.script_windup = true;
        else if (value != nullptr && std::strcmp(value, "distance") == 0) f.script_windup = false;
        else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "inhibitable") == 0) {
        if (value != nullptr && std::strcmp(value, "no") == 0) f.inhibitable = 0;
        else if (value != nullptr && std::strcmp(value, "line") == 0) f.inhibitable = 1;
        else if (value != nullptr && (std::strcmp(value, "reach") == 0 || std::strcmp(value, "yes") == 0)) f.inhibitable = 2;
        else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "magnetic") == 0) {
        if (value != nullptr && std::strcmp(value, "yes") == 0) f.magnetic = true;
        else if (value != nullptr && std::strcmp(value, "no") == 0) f.magnetic = false;
        else r = FieldResult::kBadValue;
    } else if (std::strcmp(k, "users") == 0) {
        const int m = ParseUsers(value);
        if (m > 0) f.users = static_cast<std::uint8_t>(m); else r = FieldResult::kBadValue;
    } else {
        r = FieldResult::kUnknownKey;
    }
    ReleaseSRWLockExclusive(&g_script_lock);
    return r;
}

namespace {
ScriptBypass BypassFields(std::uintptr_t type) {
    ScriptBypass f;
    AcquireSRWLockShared(&g_script_lock);
    const auto it = g_script_bypass.find(type);
    if (it != g_script_bypass.end()) f = it->second;
    ReleaseSRWLockShared(&g_script_lock);
    return f;
}
}  // namespace

std::int64_t BypassOwnRange(std::uintptr_t type) { return BypassFields(type).range; }
bool BypassFlight(std::uintptr_t type) { return BypassFields(type).flight; }
std::int64_t BypassSpeedMult(std::uintptr_t type) { return BypassFields(type).speed; }
bool BypassScriptWindup(std::uintptr_t type) { return BypassFields(type).script_windup; }
int BypassInhibitable(std::uintptr_t type) { return type != 0 ? BypassFields(type).inhibitable : 0; }
bool BypassMagnetic(std::uintptr_t type) { return type != 0 && BypassFields(type).magnetic; }
std::uint8_t ScriptBypassUsers(std::uintptr_t type) { return type != 0 ? BypassFields(type).users : 0; }
std::uint8_t BypassUsers(std::uintptr_t type) {
    if (type == 0) return 0;
    const int n = g_fast_count.load(std::memory_order_acquire);
    for (int i = 0; i < n; ++i) {
        if (g_fast_types[i].type.load(std::memory_order_acquire) == type) return g_fast_types[i].users;
    }
    return ScriptBypassUsers(type);
}
bool WarpFlies(std::uintptr_t type) { return IsWarpFlight(ClassifyBypassType(type)) && BypassFlight(type); }

// Base range of the ship's wormhole generator: -1 without one. The ship modifier ship_wormhole_range_add (the
// generator's ship_modifier); while it is still 0 (the game applies a station's component modifiers a while after
// a load: *pending = true; the station ranges are computed again every second until then) WORMHOLE_BASE_RANGE.
// Extra wormholes a station opens at once: the station's ship modifier ship_wormhole_queue_add (whole number, >= 0).
int ShipWormholeQueueAdd(std::uintptr_t ship) {
    const std::int64_t v = Mod(ship, kWormholeQueueAdd);
    if (v <= 0) return 0;
    const std::int64_t n = (v + kFixedOne / 2) / kFixedOne;
    return n > 1000 ? 1000 : static_cast<int>(n);
}

std::int64_t ShipWormholeGeneratorRange(std::uintptr_t ship, bool* pending) {
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    std::int64_t best = -1;
    for (int i = 0; i < n; ++i) {
        if (templates[i] == 0) continue;
        const std::uint8_t d = DriveIndex(templates[i]);
        if (d == 0) continue;
        const Drive drive = DriveAt(d);
        if (drive.generator && drive.range > best) best = drive.range;
    }
    if (best < 0) return -1;
    // the game applies a station's component modifiers some time after a load (seen: 0 for the first ~40 s)
    const std::int64_t mod = Mod(ship, kWormholeRangeAdd);
    if (mod <= 0 && pending != nullptr) *pending = true;
    std::int64_t r = mod > 0 ? mod : best;
    if (r <= 0) r = ModDefineFixed(ModDefine::kWormholeBaseRange);
    return r;
}

}  // namespace ftl::types

namespace ftl::types {

std::int64_t ShipInhibitorRadius(std::uintptr_t ship) {
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    std::int64_t best = -1;
    AcquireSRWLockShared(&g_script_lock);
    for (int i = 0; i < n; ++i) {
        const auto it = g_script_comp.find(templates[i]);
        if (it != g_script_comp.end() && it->second.inhibitor_radius > best) best = it->second.inhibitor_radius;
    }
    ReleaseSRWLockShared(&g_script_lock);
    return best;
}

}  // namespace ftl::types

namespace ftl::types {

std::vector<ScriptComponentInfo> ScriptComponents() {
    std::vector<ScriptComponentInfo> out;
    AcquireSRWLockShared(&g_script_lock);
    for (const auto& kv : g_script_comp) {
        ScriptComponentInfo c;
        c.tmpl = kv.first;
        c.has_type = kv.second.has_type;
        c.type = kv.second.type;
        c.generator = kv.second.generator;
        c.jump = kv.second.jump;
        c.range = kv.second.range;
        c.speed = kv.second.speed;
        c.windup = kv.second.windup;
        c.winddown = kv.second.winddown;
        c.inhibitor_radius = kv.second.inhibitor_radius;
        out.push_back(c);
    }
    ReleaseSRWLockShared(&g_script_lock);
    return out;
}

std::uint64_t ScriptFieldsVersion() { return g_fields_version.load(std::memory_order_relaxed); }

}  // namespace ftl::types
