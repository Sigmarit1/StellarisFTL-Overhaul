#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Read-only access to Stellaris 4.6.0 game objects, following
// the author's research notes ("Как узнать тип FTL корабля").
// Every function returns an empty/zero result instead of crashing if the memory
// layout is not what we expect.
namespace ftl::game {

// `ship_table_var` = address of the global variable that holds the ship handle
// table pointer (read from FleetCanUseHyperlanes, see hooks.cpp).
void SetShipTableVar(std::uintptr_t ship_table_var);

// Fleet -> ship ids (fleet + 0x320 ids, + 0x32c count).
std::vector<std::uint32_t> FleetShipIds(std::uintptr_t fleet);

// Ship id -> ship object via the handle table; 0 if invalid.
std::uintptr_t ShipFromId(std::uint32_t id);

// Keys of the required components (FTL drive, reactor, ...) of the ship's design
// stage, e.g. "HYPER_DRIVE_1". Empty on any error.
std::vector<std::string> RequiredComponentKeys(std::uintptr_t ship);

// Required component template pointers of the ship's design stage (same source as
// RequiredComponentKeys). Returns the count written to `out` (0 on error).
int RequiredTemplates(std::uintptr_t ship, std::uintptr_t* out, int max);

// Template -> key ("HYPER_DRIVE_1"). Empty on error.
std::string TemplateKey(std::uintptr_t tmpl);

// `bypass_table_var` = address of the global with the bypass handle table pointer
// (read from BuildBypassExits, see hooks.cpp).
void SetBypassTableVar(std::uintptr_t bypass_table_var);

// Address of the global holding the bypass handle table pointer (0 if unknown).
std::uintptr_t BypassTableVar();

// Bypass id -> bypass object (entry object + 0x08 == id); 0 if invalid.
std::uintptr_t BypassFromId(std::uint32_t id);

// Bypass -> its bypass type object (bypass + 0x50); 0 on error.
std::uintptr_t BypassType(std::uintptr_t bypass);

// Bypass type -> key ("gateway", "ftl_warp_anchor"; std::string at type + 0x28).
std::string BypassTypeKey(std::uintptr_t type);

// `fleet_table_var` = address of the global with the fleet handle table pointer
// (read from MergeFleetsCommand::IsValid, see hooks.cpp).
void SetFleetTableVar(std::uintptr_t fleet_table_var);

// Fleet id -> fleet object (entry object + 0x30 == id); 0 if invalid.
std::uintptr_t FleetFromId(std::uint32_t id);

// `system_table_var` = address of the global with the star system handle table
// pointer (read from PathParams::Init, see hooks.cpp).
void SetSystemTableVar(std::uintptr_t system_table_var);
std::uintptr_t SystemTableVar();

// System id -> system object (entry object + 0x08 == id); 0 if invalid.
std::uintptr_t SystemFromId(std::uint32_t id);

// Galaxy map position in game fixed point (x 100000), from the coordinate object
// returned by the virtual getter of system + 0x28 (fields +0x08 X, +0x10 Y).
struct Pos {
    std::int64_t x;
    std::int64_t y;
};
bool SystemPosition(std::uintptr_t system, Pos* out);

// Pointer to the system's coordinate object (virtual getter of system + 0x28); 0 on error.
std::uintptr_t SystemCoordinate(std::uintptr_t system);

// Position of a system by id, cached (star systems never move). Lock-free; safe
// to call from the game's worker threads.
bool SystemPositionById(std::uint32_t system_id, Pos* out);
// Changes when the galaxy changes (new game, load): system table object, entries, count.
std::uint64_t GalaxyGeneration();

// Coordinate object of a spatial object given by (type, id), as bypass owners are
// stored (bypass + 0x60 / + 0x64); 0 on error. Uses the game's resolver.
void SetSpatialResolver(std::uintptr_t fn);
std::uintptr_t SpatialObjectCoordinate(std::uint32_t type, std::uint32_t id);

// Id of a system object (system + 0x08); 0xffffffff on error.
std::uint32_t SystemId(std::uintptr_t system);

// System id of a bypass (bypass + 0x78); 0xffffffff on error.
std::uint32_t BypassSystemId(std::uintptr_t bypass);

// connection_type of a bypass type (type + 0x654): 0 any_other, 1 one_to_one,
// 2 scripted_connection, 3 hyper_relay, 4 to_any_system; -1 on error.
int BypassTypeConnection(std::uintptr_t type);

// ---- Modifiers ----
// Registry: array of 0xb0-byte records (base variable, count variable); each record
// holds three name strings (std::string at +0x10, +0x40, +0x70) and its index (+0x94).
void SetModifierRegistry(std::uintptr_t base_var, std::uintptr_t count_var);
// Index of a modifier by name (script-defined ones included); -1 if not found.
int ModifierIndex(const char* name);
// Diagnostics: logs the raw layout of registry record `index` (qwords and any
// readable std::string at each 8-byte offset).
// Reader FUN_140e40d40(stage ctx, out, ship modifier container, index).
void SetModifierReader(std::uintptr_t fn);
// Value of modifier `index` on a ship (fixed point x 100000); 0 if unknown.
std::int64_t ShipModifier(std::uintptr_t ship, int index);

// HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED (fixed point per micro update).
void SetHyperdriveSpeedVar(std::uintptr_t var);
std::int64_t HyperdriveSpeed();

// The exe's own TLS block for the current thread (ThreadLocalStoragePointer[exe
// tls index]); 0 if the exe has no TLS directory.
std::uintptr_t ExeTlsBlock();


// ---- Owners and country modifiers (wormhole stations) ----
// Country table variable (from Megastructure::GetOwner) and ModifierList::Get.
void SetWormholeData(std::uintptr_t country_table_var, std::uintptr_t modifier_get);
std::uintptr_t FleetTableVar();
// Design stages / object tables (fleet split, fleet manager).
int DesignRequiredTemplates(std::uintptr_t design, int stage_index, std::uintptr_t* out, int max);
std::uintptr_t DesignOfRef(std::uintptr_t ref);
std::uintptr_t ObjectFromTable(std::uintptr_t table_var, std::uint32_t id, std::uintptr_t id_offset);
std::uint32_t TableSlots(std::uintptr_t table_var);
std::uintptr_t TableSlot(std::uintptr_t table_var, std::uint32_t index);
// Size of a fleet for the wormhole capacity (1.9: sum of the ships' fleet slot sizes).
std::int64_t FleetWormholeSize(std::uintptr_t fleet);
// Owner country id of a star system; 0xffffffff if none / unknown.
std::uint32_t SystemOwnerId(std::uint32_t system_id);
std::uintptr_t CountryFromId(std::uint32_t id);
// Owner country id of a fleet; 0xffffffff if unknown.
std::uint32_t FleetOwnerId(std::uintptr_t fleet);
// Owner country id of a ship (its fleet's owner; fleet id at ship + 0xa58); 0xffffffff if unknown.
std::uint32_t ShipOwnerId(std::uint32_t ship_id);
// Ship size object of a ship (its design stage + 0x08); 0 on error. Key string at size + 0x20.
std::uintptr_t ShipSizeOf(std::uintptr_t ship);
// Holder object of a spatial object (resolver result; a dummy holder for invalid ids); 0 on error.
std::uintptr_t SpatialObjectHolder(std::uint32_t type, std::uint32_t id);
// Owner country id of the spatial object (type, id) of a megastructure; 0xffffffff if unknown.
std::uint32_t MegastructureOwnerId(std::uint32_t type, std::uint32_t id);
// Value of a country modifier by name (fixed point, 100000 = 1.0); 0 if unknown.
std::int64_t CountryModifier(std::uint32_t country_id, const char* name);
}  // namespace ftl::game
