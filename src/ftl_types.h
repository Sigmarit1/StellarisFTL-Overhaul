#pragma once

#include <cstdint>
#include <vector>

// FTL types of ships/fleets and bypass types (decisions: the author's research notes).
namespace ftl::types {

enum class Ftl : std::uint8_t {
    kHyper = 0,  // vanilla: hyperlanes + all vanilla bypasses
    kWarp = 1,   // warp nodes in range + vanilla bypasses except hyper relays
    kWormhole = 2,  // 1.9 wormholes: anchor -> anchor jumps with an own wormhole station at
                    // one end (in range), + vanilla bypasses except hyper relays
};

const char* Name(Ftl t);

// Game fixed point: 1 galaxy map unit = 100000.
constexpr std::int64_t kFixedOne = 100000;

// Warp base values (1.9 WARP_INTERSTELLAR_TRAVEL_SPEED 0.35 of the hyperdrive speed, WARP_WINDUP 1.0 /
// WARP_WINDDOWN 8.0 micro updates per map unit): defines NFTLOverhaul WARP_SPEED_PERCENT,
// WARP_WINDUP_PER_UNIT, WARP_WINDDOWN_PER_UNIT (ModDefine below).

struct ShipFtlInfo {
    Ftl type = Ftl::kHyper;
    std::int64_t warp_range = 0;  // fixed point, 0 if not warp
    std::uint8_t drive = 0;       // 1 + index in our drive table, 0 = vanilla drive
    // Warp only (fixed point), with the ship's ship_warp_* modifiers applied:
    std::int64_t warp_speed = 0;  // per micro update
    std::int64_t windup_k = 0;    // windup ticks per map unit
    std::int64_t winddown_k = 0;  // winddown ticks per map unit
    std::uint8_t range_class = 0; // warp: path cache class of the drive's range (1..6)
    bool jump = false;            // jump drive (ftl_overhaul_type = jump): type kWarp, windup / winddown per jump
                                  // (windup_k / winddown_k are then whole ticks, fixed point), the vanilla Jump order too
    bool jump_flies = false;      // jump drive with ftl_overhaul_speed: flies through space (else instant transit)
};
// warp_speed of an instant (non-flying) jump drive: the flight term of the path cost is ~0
constexpr std::int64_t kInstantSpeed = 1000000000000000LL;

// Ship FTL type from the keys of its required components (the FTL drive); for warp
// ships also range/speed/windup/winddown from the drive and the ship_warp_*
// modifiers. Unknown/unreadable ships count as kHyper (vanilla behaviour).
ShipFtlInfo ShipFtl(std::uintptr_t ship);
// Type only (no modifier reads).
Ftl ShipFtlType(std::uintptr_t ship);
// Jump drive (a kWarp subtype) — ships with and without it do not mix.
bool ShipIsJump(std::uintptr_t ship);
// FTL type of a list of required component templates (a ship's or a design stage's); false = no FTL drive of the mod
// (then kHyper, as a vanilla hyperdrive).
bool TemplatesFtl(const std::uintptr_t* templates, int n, Ftl* type, bool* jump);

struct FleetFtlInfo {
    bool ok = false;              // fleet has at least one readable ship
    Ftl type = Ftl::kHyper;       // type of the first ship (mixing is forbidden)
    bool jump = false;            // jump drive fleet (kWarp subtype)
    bool jump_flies = false;      // a jump ship of the fleet flies through space (ftl_overhaul_speed)
    std::int64_t warp_range = 0;  // smallest warp range among the fleet's warp ships
    std::uint8_t cache_class = 0; // 0 hyper; warp: 1 + index of the drive giving warp_range
    std::int64_t warp_speed = 0;  // slowest warp ship
    std::int64_t windup_k = 0;    // slowest windup among the warp ships
    std::int64_t winddown_k = 0;  // slowest winddown among the warp ships
};
FleetFtlInfo FleetFtl(std::uintptr_t fleet);

enum class BypassClass : std::uint8_t {
    kVanilla = 0,     // gateways, wormholes, L-gates, catapult, ...
    kWarpNode = 1,    // our warp node types (warp fleets only)
    kHyperRelay = 2,  // connection_type = hyper_relay (hyperdrive fleets only)
    kWarpOwnRange = 3,  // a warp bypass type with its own ftl_overhaul_range: linked to the bypasses of
                        // its type within that range; jumps that far whatever the fleet's drive
    kWormholeStation = 4,  // connection_type = wormhole: marks its system as a wormhole
                           // station; no connections of its own (the anchors are used)
    kWormholeGateLink = 5,  // ftl_wormhole_gate_link: wormhole of a linked gate pair (vanilla
                            // one_to_one link), wormhole fleets only
};

// Our warp bypass classes (anchors / nodes and own-range types). Whether a fleet flies through space
// over one: WarpFlies(type) (ftl_overhaul_flight).
inline bool IsWarpFlight(BypassClass c) {
    return c == BypassClass::kWarpNode || c == BypassClass::kWarpOwnRange;
}
const char* Name(BypassClass c);

// Class of a bypass type object (bypass + 0x50).
BypassClass ClassifyBypassType(std::uintptr_t bypass_type);

// Our connection_type values (set by the DLL's bypass type parser hook; the game
// itself maps unknown words to 5 = "no connections").
constexpr int kConnectionWarp = 6;      // connection_type = warp
constexpr int kConnectionWormhole = 7;  // connection_type = wormhole (wormhole stations)


// Largest warp range any fleet can have (fixed point): the reach of the anchor
// connections. = the largest range cap (range_max) of our drives, a constant, so the
// connection lists are the same on every machine.
// Mod defines (common/defines/ftl_overhaul_defines.txt, namespace NFTLOverhaul; read by the DLL at
// the end of the game's defines loading). Values in galaxy map units.
enum class ModDefine : int {
    kWarpMaxJumpRange = 0,     // WARP_MAX_JUMP_RANGE: the longest warp jump (anchor link radius)
    kWormholeMaxRange,         // WORMHOLE_MAX_RANGE: the longest wormhole (station link radius, range cap)
    kWormholeBaseRange,        // WORMHOLE_BASE_RANGE: range of a station without a generator component
    kWarpSpeedPercent,         // WARP_SPEED_PERCENT: warp flight speed, % of the hyperdrive speed
    kWarpWindupPerUnit,        // WARP_WINDUP_PER_UNIT: windup micro updates per map unit
    kWarpWinddownPerUnit,      // WARP_WINDDOWN_PER_UNIT: winddown micro updates per map unit
    kWormholeBaseCapacity,     // WORMHOLE_BASE_CAPACITY: capacity to open a wormhole (+ fleet size)
    kWormholeForeignMult,      // WORMHOLE_FOREIGN_CAPACITY_MULT: x capacity into a system not owned
    kWormholeOpenRate,         // WORMHOLE_OPEN_RATE: capacity a station adds per micro update
    kWormholeStationQueue,     // WORMHOLE_STATION_QUEUE: 1 = one wormhole per station at a time, 0 = none
    kInhibitorRadius,          // INHIBITOR_RADIUS: warp / wormhole jumps this close to a hostile inhibitor are caught
    kMagnetDistance,           // vanilla NGameplay.FTL_MAGNET_DISTANCE: pulled fleets come out this far from the magnet
    kNeighborDistance,         // NEIGHBOR_DISTANCE: one jump of a warp / wormhole country (anchor hop), neighbour link radius
    kJumpWindup,               // JUMP_DRIVE_MOVE_WINDUP: windup of a jump drive's normal move, micro updates (1.9: 150)
    kJumpWinddown,             // JUMP_DRIVE_MOVE_WINDDOWN: winddown of a jump drive's normal move, micro updates (1.9: 50)
    kOutpostStationOneJump,    // OUTPOST_STATION_ONE_JUMP: 1 = an outpost in a system with an own wormhole station costs as one jump away, 0 = off
    kPathHeuristic,            // PATH_HEURISTIC: 1 = fleet searches of warp / jump / wormhole fleets are A* (edge reweighting), 0 = vanilla Dijkstra
    kCount
};
const char* ModDefineKey(ModDefine d);
// value in map units x kFixedOne (fixed point)
std::int64_t ModDefineFixed(ModDefine d);
// key = one of the names above; false if unknown or the value is not positive
bool SetModDefine(const char* key, double units);

// Script fields of component templates / bypass types (ftl_overhaul_* keys), set by the DLL's
// parser hooks while the game loads its database.
enum class FieldResult { kNotOurs, kOk, kBadValue, kUnknownKey };
FieldResult SetComponentField(std::uintptr_t tmpl, const char* key, const char* value);
FieldResult SetBypassField(std::uintptr_t type, const char* key, const char* value);
// Script fields of a warp bypass type (defaults: no own range, flight, speed x1, windup by distance):
std::int64_t BypassOwnRange(std::uintptr_t type);    // ftl_overhaul_range (fixed point), -1 if not set
bool BypassFlight(std::uintptr_t type);              // ftl_overhaul_flight: fly through space (else instant)
std::int64_t BypassSpeedMult(std::uintptr_t type);   // ftl_overhaul_speed: x the fleet's warp speed (fixed point)
bool BypassScriptWindup(std::uintptr_t type);        // ftl_overhaul_windup = script: windup / winddown of the type
// Any bypass type (default no): jumps through it are caught by FTL inhibitors / arrivals through it
// are pulled by FTL magnets (fleets of every FTL type; hyperlanes stay vanilla).
// ftl_overhaul_inhibitable: 0 = no (default), 1 = line (the jump line within an inhibitor's catch
// radius), 2 = reach (also yes: like line, only inhibitors within the jump's reach)
int BypassInhibitable(std::uintptr_t type);
bool BypassMagnetic(std::uintptr_t type);            // ftl_overhaul_magnetic = yes
// ftl_overhaul_users = "hyper warp wormhole jump": which fleets may use the bypass type (a bit per Ftl,
// UsersBit; jump drive fleets - a kWarp subtype - have their own bit kUsersJump, not the warp one); 0 = no key:
// every fleet (the class rules still apply, e.g. ranges, station owner).
inline std::uint8_t UsersBit(Ftl f) { return static_cast<std::uint8_t>(1u << static_cast<unsigned>(f)); }
constexpr std::uint8_t kUsersJump = 1u << 3;
inline std::uint8_t UsersBitOf(Ftl f, bool jump) { return jump ? kUsersJump : UsersBit(f); }
std::uint8_t BypassUsers(std::uintptr_t type);
inline bool BypassUsableBy(std::uintptr_t type, Ftl f, bool jump = false) {
    const std::uint8_t m = BypassUsers(type);
    return m == 0 || (m & UsersBitOf(f, jump)) != 0;
}
bool WarpFlies(std::uintptr_t type);                 // our warp class and ftl_overhaul_flight
// Snapshot of the components with ftl_overhaul_* fields (template pointer + values, fixed point; -1 =
// not set) and a counter that grows with every field / define set (localisation values rebuild).
struct ScriptComponentInfo {
    std::uintptr_t tmpl = 0;
    bool has_type = false;
    Ftl type = Ftl::kHyper;
    bool generator = false;
    bool jump = false;
    std::int64_t range = -1, speed = -1, windup = -1, winddown = -1, inhibitor_radius = -1;
};
std::vector<ScriptComponentInfo> ScriptComponents();
std::uint64_t ScriptFieldsVersion();

// Range of the ship's wormhole generator component (fixed point), -1 if it has none.
std::int64_t ShipWormholeGeneratorRange(std::uintptr_t ship, bool* pending = nullptr);
// ship_wormhole_queue_add of a station ship: extra wormholes it opens at once (0 if none)
int ShipWormholeQueueAdd(std::uintptr_t ship);
// Largest ftl_overhaul_inhibitor_radius among the ship's components (fixed point), -1 if none.
std::int64_t ShipInhibitorRadius(std::uintptr_t ship);

std::int64_t MaxWarpRange();

// Reach of the connections of a warp bypass type: its own ftl_overhaul_range if set,
// MaxWarpRange() for anchors / nodes.
std::int64_t LinkRange(std::uintptr_t bypass_type);

}  // namespace ftl::types
