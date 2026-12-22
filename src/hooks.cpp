#include "hooks.h"

#include <windows.h>

#include <intrin.h>
#include <shlobj.h>
#undef hyper  // rpcndr.h: #define hyper __int64
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

#include <MinHook.h>

#include <atomic>
#include <vector>
#include <unordered_map>
#include <functional>
#include <map>
#include <array>
#include <memory>
#include <unordered_set>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "ftl_types.h"
#include "game.h"
#include "log.h"
#include "sigscan.h"

// FTL exclusivity (the author's research notes):
//  - PathParams::Init: warp fleets lose "may use hyperlanes" (bit 0x8 of +0x1c);
//    the params pointer and the fleet's FTL type are remembered for this thread.
//  - the 9 fleet path searches (5th argument = PathParams*): while one runs with
//    remembered params, the FTL type is "active" for this thread.
//  - BuildBypassExits: with an active FTL type, only exits of bypasses of that
//    type stay in the thread's exit array (warp: warp nodes only; hyper: no warp nodes).
//  - PathQueryParams::Init: the FTL type is mixed into the cache key byte +0x24.
//  - CanTransferShip: ships with different FTL types never share a fleet.
namespace ftl::hooks {
namespace {

using types::Ftl;
}  // namespace
void LogStats();
namespace {

// ---------------------------------------------------------------------------
// Signatures (Stellaris 4.6.0). expected_rva only checks that the match is where
// the analysis found it.
// ---------------------------------------------------------------------------
struct Target {
    const char* name;
    const char* sig;
    std::uintptr_t expected_rva;
    std::uintptr_t address = 0;
};

Target g_targets[] = {
    {"FleetCanUseHyperlanes",
     "40 53 48 83 EC 20 83 B9 2C 03 00 00 00 48 8B D9 74 5D", 0xd7e6c0},
    {"PathQueryParams::Init",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B FA 48 8B D9 48 89 11",
     0xb6b120},
    {"PathParams::Init",
     "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B FA 48 8B D9 48 89 11", 0xf78e20},
    {"ComputePath",
     "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 60 48 8B D9 49 8B F0", 0xb6af10},
    {"PathCache::Get",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC 70 49 8B E9 4D 8B F0",
     0x622ae0},
    {"PathCache::Find",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 FF 41 18", 0x622c10},
    {"BuildBypassExits",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 83 EC 20 65 48 8B 04 25 ?? ?? ?? ??",
     0xc015f0},
    {"EstimatePathStepTime",
     "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 49 63 D9", 0x84edf0},
    {"CanTransferShip",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 70 FF FF FF 48 81 EC 90 01 00 00 45 8B E1 45 0F B6 E8",
     0xd7d860},
    {"TransferShipToFleet", "44 88 44 24 18 53 55 41 56 41 57 48 83 EC 48", 0xd7cb60},
    {"TickTransit", "40 55 53 56 48 8D 6C 24 B9 48 81 EC B0 00 00 00", 0xf4dc30},
    {"BeginJump",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 48 8D 6C 24 A9 48 81 EC A0 00 00 00 48 8B 59 08",
     0xf4f100},
    {"EnterTransit",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 80 FC FF FF 48 81 EC 80 04 00 00 48 8B F2",
     0xf4e1c0},
    {"ExitTransit", "48 89 5C 24 10 48 89 6C 24 18 56 57 41 56 48 83 EC 60 4C 8B F2", 0xf4eec0},
    {"MoveFleetToSystem",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 B0 FD FF FF 48 81 EC 50 03 00 00 4D 8B F0",
     0x963410},
    {"BypassType::ParseKey",
     "48 89 5C 24 08 48 89 74 24 10 57 48 81 EC 60 01 00 00 48 8B DA 48 8B F9", 0x49a610},
    {"GetConnections", "48 89 5C 24 08 57 48 83 EC 20 4C 8B 49 50", 0x6efb00},
    {"CanConnect",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B F2 48 8B E9 48 3B D1",
     0x6ecf60},
    {"CreateBypassEffect::Create",
     "40 53 48 83 EC 20 B9 58 03 00 00 E8 ?? ?? ?? ?? 48 8B D8 48 89 44 24 38 33 D2 41 B8 58 03 00 00 48 8B C8 E8 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ?? 90 48 8D 05 ?? ?? ?? ?? 48 89 03 48 8D 05 ?? ?? ?? ?? 48 89 43 08 48 8D 8B C0 00 00 00",
     0x18f8980},
    {"RegisterBypassInSystem", "40 57 48 83 EC 20 8B 51 64 48 8B F9", 0x6ecc80},
    {"GalaxyMap::BuildBypassIcons",
     "48 8B C4 4C 89 48 20 4C 89 40 18 89 50 10 48 89 48 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D 68 B8",
     0x17ae1c0},
    {"CountryKnowsBypass",
     "48 89 5C 24 08 57 48 83 EC 20 48 8B 02 48 8B F9 48 8B CA 48 8B DA FF 50 08 84 C0 75 0B", 0x81e830},
    {"GetJumpWindup",
     "48 89 5C 24 08 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 10 FA FF FF 48 81 EC F0 06 00 00 4C 8B FA 4C 8B C1 33 F6 44 8B E6 89 B5 40 06 00 00 40 38 35 ?? ?? ?? ?? 74 07 33 C0 E9 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 48 85 D2 74 2A 44 8B 49 34 41 8B C1 25 FF FF FF 00 3B 42 20 73 19 8B C8 48 03 C9 48 8B 42 18 4C 8B 74 C8 08 4D 85 F6 74 06 45 39 4E 30 74 07 4C 8B 35 ?? ?? ?? ?? 41 83 78 38 01 75 54",
     0xf46c30},
    {"GetJumpWinddown",
     "48 89 5C 24 08 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 10 FA FF FF 48 81 EC F0 06 00 00 4C 8B FA 4C 8B C1 33 F6 44 8B E6 89 B5 40 06 00 00 40 38 35 ?? ?? ?? ?? 74 07 33 C0 E9 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 48 85 D2 74 2A 44 8B 49 34 41 8B C1 25 FF FF FF 00 3B 42 20 73 19 8B C8 48 03 C9 48 8B 42 18 4C 8B 74 C8 08 4D 85 F6 74 06 45 39 4E 30 74 07 4C 8B 35 ?? ?? ?? ?? 41 83 78 38 01 75 4C",
     0xf47310},
    {"ModifierRegister",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 54 41 55 41 56 41 57 48 8D 6C 24 F9", 0x406890},
    {"ShipModifierValue",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 54 41 56 41 57 48 83 EC 20 41 8B 70 1C",
     0xe40d40},
    {"SetFleetEta",
     "48 89 5C 24 10 48 89 74 24 18 55 57 41 54 41 56 41 57 48 8D AC 24 30 FF FF FF 48 81 EC D0 01 00 00 49 63 F0",
     0xd8fa20},
    {"GetSegmentTravelTime",
     "48 89 74 24 18 57 48 83 EC 20 48 8B FA 48 8B F1 48 8B 15 ?? ?? ?? ??", 0xf46890},
    {"MergeFleetsCommand::IsValid",
     "48 8B C4 48 89 50 10 48 89 48 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D A8 C8 FE FF FF 48 81 EC F8 01 00 00 0F 29 70 A8 4C 8B E2",
     0xb56060},
    // Galaxy map: points of a fleet path arrow between two order points (4.6.1 0x1414f1870).
    {"PathArrowPoints",
     "48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20 48 89 54 24 10 55 41 54 41 55 41 56 41 57 48 8D 6C 24 E9 48 81",
     0x14eebf0},
    // Galaxy map: jump drive range circles of the selected fleets (sensor_range_graphics.cpp,
    // 4.6.1 0x1416f6510); +0x177 CALL JumpDriveAllowed, +0x18b CALL JumpDriveRange.
    {"RangeCircles", "4C 89 44 24 18 F3 0F 11 4C 24 10 48 89 4C 24 08", 0x16f3840},
    // Game setup ("galaxy setup") object: our FTL mode lives in its padding byte +0x12c.
    {"GalaxySetup::ctor",
     "40 53 48 83 EC 20 48 8B D9 48 8D 05 ?? ?? ?? ?? 48 89 01 48 8B 05 ?? ?? ?? ?? 48 8B 90 90 00 00 00 48 89 51 08 33 C9 89 4B 10",
     0x56db90},
    {"GalaxySetup::copy",
     "48 89 5C 24 10 48 89 74 24 18 48 89 4C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9 48 8D 05 ?? ?? ?? ?? 48 89 01 48 8B 42 08",
     0x9ceea0},
    {"GameState::ApplyGalaxySetup", "48 89 5C 24 08 57 48 83 EC 20 48 8B 42 08 48 8B DA 48 8B B9", 0x2f13c0},
    {"GalaxySetup::Write",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 83 EC 40 48 8B DA 48 8B F1 48 8B 79 08",
     0x56e5b0},
    {"GalaxySetup::ReadKey",
     "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 60 48 8B FA 48 8B D9 41 81 F8", 0x56f010},
    {"GalaxySetupValueType", "81 F9 ?? ?? 00 00 7F 6C 74 64 81 F9 ?? ?? 00 00", 0x571350},  // token ids (4.6.2: 0x3e94 / 0x3ad3)
    {"GalaxySetupGetInt", "81 FA ?? ?? 00 00 7F 53 74 4D 81 EA ?? ?? 00 00", 0x571450},  // token ids (4.6.2: 0x3b2e / 0x2a8f)
    {"TokenFromString", "48 89 5C 24 18 88 54 24 10 55 56 57 41 56 41 57", 0x1d6a990},
    // Game setup screen: one category of settings and its entries.
    {"SetupView::BuildCategory", "48 85 C9 0F 84 46 0F 00 00 48 89 5C 24 10 44 88", 0x114bb70},
    {"SetupCategory::ctor",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 48 89 4C 24 08 55 41 56 41 57 48 8D 6C 24 B9 48 81 EC A0 00 00 00 49 8B F8",
     0x15934d0},
    {"SetupCategory::Add", "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 48 8B DA 48 8B 89 80", 0x1593900},
    {"SetupCategory::Finalize", "40 53 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 88 00 00 00 48 8B F1 48", 0x1593a00},
    // Callers used to locate the searches whose prologues are not unique.
    {"PathSearchDispatch", "48 89 5C 24 08 57 48 83 EC 40 49 8B F9", 0xb6ad90},
    {"FleetOrderPaths",
     "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 70 48 8B FA 48 8B F1 48 8D 4A 38",
     0xdffae0},
    // Fleet path searches with unique prologues.
    {"FleetSearch_c580",
     "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC B8 00 00 00 48 8D 6C 24 40 0F 29 75 60 49 8B D9",
     0xf7c580},
    {"FleetSearch_d250",
     "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC B8 00 00 00 48 8D 6C 24 40 0F 29 75 60 49 8B F9",
     0xf7d250},
    {"FleetSearch_dd60",
     "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC 98 00 00 00 48 8D 6C 24 30 0F 29 75 50 49 8B D9 4C 8B E1",
     0xf7dd60},
    {"FleetSearch_e7e0",
     "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC A8 00 00 00 48 8D 6C 24 30 0F 29 75 60 49 8B D9",
     0xf7e7e0},
    {"FleetSearch_fd90",
     "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC C8 00 00 00 48 8D 6C 24 30 0F 29 B5 80 00 00 00 48 8B D9",
     0xf7fd90},
};

// Optional group: the FTL method of the empire designer (4a). If one of these is not
// found, only this feature is disabled.
// inhibitor catch: order cancel + message (4.6.1 rvas); optional, resolved on their own
Target g_inh_targets[] = {
    {"Fleet::ClearOrders", "48 89 5C 24 20 56 48 83 EC 20 48 8B F1", 0xd814a0},
    {"Fleet::ClearOrderQueue", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B B9 D8 02 00 00 48 8B D9 48 63 89 E4 02 00 00", 0xd817e0},
    {"Movement::Stop", "4C 8B DC 49 89 5B 08 57 48 81 EC 90 00 00 00", 0xf55450},
    {"CreateMessage", "48 89 5C 24 08 48 89 6C 24 18 56 57 41 56 48 83 EC 30 49 8B E9", 0x3c2e90},
    {"Message::AddVar",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 81 EC 90 00 00 00 4D 8B E9", 0x3be060},
    {"PostMessage", "40 53 48 83 EC 20 4C 8B 05 ?? ?? ?? ?? 44 0F B6 CA", 0x3c30f0},
    // three identical copies of the string destructor: the first one
    {"String::Dtor", "40 53 48 83 EC 20 48 83 79 28 10 48 8B D9 72 0E 83 39 01 74 09 48 8B 49 10 E8", 0x1741f0},
    // "No Access" message: MOV RCX,[rip+disp] (message manager) at +0x14 before CALL CreateMessage
    {"MessageManagerLoad",
     "C7 44 24 20 1E 00 00 00 4C 8D 4D 97 4C 8D 45 C7 48 8B 57 08 48 8B 0D ?? ?? ?? ?? E8", 0x6f2c8a},
};

// nomad waystation networks by distance (4.6.1 rvas); optional, resolved on their own
Target g_ws_targets[] = {
    {"System::ForEachNeighbour",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 20 48 8B 99 50 06 00 00", 0x977360},
    // WaystationNetworks::Update / AssignStarbase: the CALL ForEachNeighbour at +0xE
    {"WsUpdateNeighbourCall", "45 33 C9 4D 8B 47 08 48 8D 55 E7 49 8B CE E8", 0x86676a},
    {"WsAssignNeighbourCall", "45 33 C9 4C 8B 46 08 48 8D 55 C7 48 8B CF E8", 0x86696d},
    {"WsNetwork::IsConnected",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40 48 8B F9 83 B9 44 03 00 00 01", 0xbffea0},
    {"WsNetwork::Owner", "83 B9 44 03 00 00 00 75 08 48 8B 05 ?? ?? ?? ?? C3 48 8B 15", 0x864fa0},
    {"WaylineMesh::Build",
     "48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC 28 02 00 00 48 8D 6C 24 30 0F 29 B5 E0 01 00 00",
     0x1066ef0},
    // WaylineLines::AddLane(lines, sysA, sysB); +0x68: MOV RDX,[network table]
    {"WaylineLines::AddLane", "40 53 57 41 55 41 56 41 57 48 83 EC 20 8B 9A D4 15 00 00", 0x1502230},
    {"WaylineBatch::Upload", "48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 8B 71 24 48 8B F9 3B 71 28 7F 5D", 0x1501a10},
    // diagnostics: MoveToPoint::IsFinished(order, fleet) of construction orders
    {"MoveToPoint::IsFinished", "48 89 5C 24 08 57 48 83 EC 70 4C 8B 05 ?? ?? ?? ??", 0xdf2d70},
    // galaxy map hyperlane draw (lanes, waylines, relays): only when the hyperlane view is on
    {"HyperlaneMesh::Draw", "4C 89 44 24 18 55 56 57 48 8D 6C 24 B9 48 81 EC A0 00 00 00 80 3D ?? ?? ?? ?? 00 48 8B F2 48 8B F9",
     0x1067cf0},
    // WaylineLines::Draw(lines, camera, ctx); +0x34: MOV RBX,[map view] (view + 0xf46 = show hyperlanes)
    {"WaylineLines::Draw", "4C 89 44 24 18 57 41 56 48 81 EC 98 00 00 00 80 3D ?? ?? ?? ?? 00 4C 8B F2 48 8B F9", 0x1502010},
};

Target g_opt_targets[] = {
    {"Design::ctor", "4C 8B DC 49 89 5B 20 49 89 4B 08 55 56 57 48 81", 0x580ec0},
    {"Design::ctorArgs",
     "48 89 4C 24 08 53 55 56 57 41 56 48 81 EC 90 00 00 00 49 8B F0 8B EA 48 8B F9 48 8D 44 24 30 48 89 84 24 D0 00 "
     "00 00 49 8D 51 10 48 83 7A 18 10 72 03 48 8B 12 45 33 F6 44 89 74 24 30 0F 57 C0 F3 0F 7F 44 24 38 4C 89 74 24 "
     "50 48 C7 44 24 58 0F 00 00 00 48 C7 C3 FF FF FF FF 4C 8B C3 66 90 49 FF C0 42 80 3C 02 00 75 F6 48 8D 4C 24 30 "
     "E8 ?? ?? ?? ?? 90 48 8D 56 10 48 83 7A 18 10 72 03 48 8B 12 44 89 74 24 60 0F 57 C0 F3 0F 7F 44 24 68 4C 89 B4 "
     "24 80 00 00 00 48 C7 84 24 88 00 00 00 0F 00 00 00 48 FF C3 80 3C 1A 00 75 F7 4C 8B C3 48 8D 4C 24 60 E8 ?? ?? "
     "?? ?? 90 0F B6 84 24 E0 00 00 00 88 44 24 20 4C 8D 4C 24 30 4C 8D 44 24 60 8B D5 48 8B CF E8 ?? ?? ?? ?? 90 48 "
     "8D 05 ?? ?? ?? ?? 48 89 07 48 8D 05 ?? ?? ?? ?? 48 89 47 78 C7 87",
     0x581320},
    {"Design::copy",
     "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 48 89 4C 24 08 57 48 83 EC 20 48 8B DA 48 8B F9 48 8D 05 ?? ?? ?? "
     "?? 48 89 01 8B 42 08 89 41 08 48 83 C1 10 48 83 C2",
     0x586820},
    {"Design::copyReset", "48 89 4C 24 08 53 55 56 57 41 56 48 81 EC 90 00 00 00 48 8B", 0x581740},
    {"Design::move", "48 89 5C 24 10 48 89 74 24 18 48 89 4C 24 08 57 48 83 EC 30 48 8B DA 48 8B F9 48 8D", 0xa9d3a0},
    {"Design::assign",
     "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B 42 08 48 8B F2 48 83 C2 20 89 41 08 48 8B F9 48 83 7A 18 10 72 "
     "03 48 8B 12 48 C7 C3 FF FF FF FF 4C 8B C3 49 FF C0 42 80 3C 02 00 75 F6 48 83 C1 10 E8 ?? ?? ?? ?? 48 83 7E 68 "
     "10 48 8D 56 50 72 03 48 8B 12 4C 8B",
     0x5839f0},
    {"Design::moveAssign", "48 89 5C 24 08 57 48 83 EC 20 8B 42 08 48 8B FA 89 41", 0x585c70},
    {"Design::Write",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 54 41 56 41 57 48 83 EC 40 48 8B DA 48 8B F1 80 "
     "79",
     0x581ed0},
    {"Design::ReadToken",
     "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 81 EC 80 00 00 00 48 8B DA 48", 0x582770},
    {"ApplyDesignToCountry",
     "48 89 5C 24 08 44 88 4C 24 20 44 88 44 24 18 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 A0",
     0x818520},
    {"RandomizeDesign",
     "4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 78 0F 29 74 24 60 4C 8B EA 4C 8B F1",
     0xa97910},
    {"DesignerView::ctor",
     "48 89 5C 24 18 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 D9 48 81 EC F0 00 00 00 49 8B F0",
     0x11f84d0},
    {"DesignerView::OnMenuClick", "48 89 5C 24 08 57 48 83 EC 20 48 63 7A 20 48 8B", 0x11f9710},
    {"DesignerView::OpenEditor", "40 53 55 56 41 55 41 56 48 83 EC 40 45 33 ED 4C", 0x11f9750},
    {"DesignerView::Update", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B 91 0C", 0x11fad70},
    {"DesignerView::Close", "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B F1 48 8B 49 78", 0x11f94c0},
    {"DesignerView::dtor",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 8B EA 48 8B D9 48 8D 05 ?? ?? ?? ?? 48 89 01 48 8D "
     "05 ?? ?? ?? ?? 48 89 41 38 48 8D 05 ?? ?? ?? ?? 48 89 41 40 48 8B 49",
     0x11f8be0},
    {"DesignerView::Commit", "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B F9 48 8D", 0x11f95e0},
    {"ValidateDesignEditor",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 54 41 55 41 56 41 57 48 8D AC 24 20 FF FF FF 48 81 EC E0 01 "
     "00 00 4D 8B E0",
     0x5888b0},
    {"EditorBase::ctor", "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 48 8D 6C 24 B1 48 81 EC E0 00", 0x15c21c0},
    {"OptionItem::ctor", "48 89 5C 24 08 57 48 83 EC 20 48 89 11 48 8D 05", 0x174b860},
    {"OptionItem::SetSelected", "48 89 5C 24 08 57 48 83 EC 50 0F B6 FA 48 8B 09", 0x174b8f0},
    {"FlagId", "40 55 57 41 56 48 83 EC 50 4C 8B 4A 20 48 8B EA", 0x1c30550},
    {"Flags::Set", "48 89 5C 24 08 44 89 4C 24 20 66 89 54 24 10 57", 0x1c2fbd0},
};

// Optional group: FTL reverse engineering (debris research).
Target g_re_targets[] = {
    {"DebrisAnalyze", "48 89 5C 24 18 4C 89 4C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 F0", 0xe83060},
    {"TechStatus::AddProgress", "48 89 5C 24 20 57 48 83 EC 40 44 8B 8A 28 05 ?? ?? ?? ?? FA", 0x8f9d50},
    {"TechStatus::AddOption",
     "48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20 48 89 54 24 10 55 41 54 41 55 41 56 41 57 48 8D AC 24 20 FF FF FF "
     "48 81 EC E0 01 00 00 48 8B",
     0x8f9f40},
    {"Tech::Cost", "48 89 5C 24 08 57 48 83 EC 30 45 8B 90 E4 1A 00", 0x8574b0},
    {"TechDbReader", "40 55 41 56 41 57 48 83 EC 20 48 8D 6C 24 20 48 89 5D 20 48 8B 1D", 0x8fc2d0},
    // Technology requirement of a component, "can be reverse-engineered by country" (debris
    // window: which components are listed as traces). Calls Tech::Potential at +0x11.
    {"TechReq::Reversible",
     "48 83 EC 28 48 8B 49 18 F6 81 60 0A 00 00 01 74 10 E8 ?? ?? ?? ?? 84 C0 74 07 B0 01 48 83 C4 28 C3",
     0xb1ac60},
};

// Optional group: warp visual effects.
Target g_fx_targets[] = {
    // Ship::AttachEffectEntity(ship, name, slot): creates the FTL windup entity of a ship
    // (called by the ship FTL effect update with the define FTL_WINDUP_ENTITY_*).
    {"Ship::AttachEffectEntity",
     "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 60 49 8B F0 48 8B DA 48 8B F9 49 83 38 00 0F 85 ?? ?? ?? ?? 48 8B "
     "0D ?? ?? ?? ?? 48 85 C9 74 13 48 8B 01 FF 50 08 84 C0 74 09 48 8B 3D",
     0x10a4bb0},
    // Ship::PlayJumpEffect(gfx, ship, name, state): entity of a bypass jump (jump out / in),
    // named by the entry bypass type's ftl_ship_effect.
    {"Ship::PlayJumpEffect",
     "48 8B C4 48 89 58 08 48 89 70 10 48 89 78 18 55 41 56 41 57 48 8D 68 A1 48 81 EC B0 00 00 00 0F 29 70 D8 0F 29 "
     "78 C8 45 8B F9 49 8B F8 48 8B DA",
     0x10adeb0},
};

// Optional group: wormhole station data (owners, country modifiers). Not hooked, only read.
Target g_wh_targets[] = {
    // +0x00: 48 8B 15 disp32 = MOV RDX,[country table]; reads the owner id at mega + 0x1d0.
    {"Megastructure::GetOwner",
     "48 8B 15 ?? ?? ?? ?? 48 85 D2 74 2D 44 8B 81 D0 01 00 00 41 8B C0 25 FF FF FF 00 3B 42 20 73 19 8B C8 48 8B 42 18",
     0xea1550},
    {"ModifierList::Get", "48 89 5C 24 08 33 C0 4C 8B DA 8B 51 1C", 0x2d3750},
    // ResolveBypassPair(system X, system Y, &entry, &exit): first active connection X -> Y
    // in the order of X's bypasses (BuildFleetRoute turns path nodes into steps with it).
    {"ResolveBypassPair",
     "4C 8B DC 4D 89 4B 20 4D 89 43 18 41 55 41 57 48 83 EC 28 48 63 81 7C 06 00 00 4C 8B FA 4C 8B E9 85 C0 0F 8E",
     0x96ac30},
    // StepTargetCoord(step, &out, flag): arrival coordinate of a step; for bypass steps the
    // coordinate of the exit bypass's holder (step + 0x40).
    // StepApproachCoord(segment, &out, single): approach point of a step; for a bypass step of a
    // one-node path between hyperlane neighbours it rewrites the step into a hyperlane jump
    // (method 0, no bypasses).
    {"StepApproachCoord",
     "48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 57 48 8D 6C 24 D9 48 81 EC D0 00 00 00 44 8B 49 38 4C 8B "
     "FA 48 8B 15",
     0xf479e0},
    {"StepTargetCoord",
     "44 88 44 24 18 41 54 41 57 48 83 EC 78 83 79 38 01 4C 8B E2 4C 8B F9 0F 85 ?? ?? ?? ?? 4C 8B 05 ?? ?? ?? ?? 4D 85 "
     "C0 74 28 8B 51 40",
     0xf47e80},
};

std::uintptr_t ReAddr(const char* name) {
    for (const Target& t : g_re_targets) {
        if (std::strcmp(t.name, name) == 0) return t.address;
    }
    return 0;
}

std::uintptr_t OptAddr(const char* name) {
    for (const Target& t : g_opt_targets) {
        if (std::strcmp(t.name, name) == 0) return t.address;
    }
    return 0;
}

Target* FindTarget(const char* name) {
    for (Target& t : g_targets) {
        if (std::strcmp(t.name, name) == 0) return &t;
    }
    return nullptr;
}

std::uintptr_t Addr(const char* name) {
    const Target* t = FindTarget(name);
    return t ? t->address : 0;
}

// Searches located through a CALL rel32 inside a known function.
struct CallSite {
    const char* name;
    const char* caller;
    std::uintptr_t offset;  // offset of the E8 byte inside the caller
    std::uintptr_t expected_rva;
};
const CallSite kSearchCallSites[] = {
    {"FleetSearch_a4d0", "PathSearchDispatch", 0x118, 0xf7a4d0},
    {"FleetSearch_b000", "PathSearchDispatch", 0xfd, 0xf7b000},
    {"FleetSearch_bac0", "PathSearchDispatch", 0x84, 0xf7bac0},
    {"FleetSearch_f2c0", "FleetOrderPaths", 0x2ac, 0xf7f2c0},
};

// All 9 fleet searches start with this prologue (checked for the call targets).
const unsigned char kSearchPrologue[] = {0x4C, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44,
                                         0x24, 0x18, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x55};

std::uintptr_t CallTarget(std::uintptr_t call) {
    const auto* p = reinterpret_cast<const unsigned char*>(call);
    if (p[0] != 0xE8) return 0;
    std::int32_t rel = 0;
    std::memcpy(&rel, p + 1, 4);
    return call + 5 + static_cast<std::intptr_t>(rel);
}

// ---------------------------------------------------------------------------
// Per-thread search context
// ---------------------------------------------------------------------------
struct Rules {
    Ftl ftl;
    std::int64_t warp_range;  // fixed point
    std::int64_t warp_speed;  // fixed point per micro update (0 = unknown)
    std::int64_t jump_k;      // windup + winddown ticks per map unit (fixed point)
    std::uint32_t owner = 0xffffffffu;  // wormhole fleets: owner country id (station check)
    // The fleet stands in a system with a hostile FTL inhibitor: from trap_system it may leave through
    // inhibitable bypasses only to trap_to (the system it came from). 0xffffffff = not trapped.
    std::uint32_t trap_system = 0xffffffffu;
    std::uint32_t trap_to = 0xffffffffu;
    bool jump = false;  // jump drive fleet: fixed windup + winddown per jump, instant transit
    // ftl_overhaul_jump_from / _to of the fleet's drive (trigger containers, 0 = none) and the scopes' ids
    std::uintptr_t trig_from = 0, trig_to = 0;
    std::uint32_t country_id = 0xffffffffu, fleet_id = 0xffffffffu;
    // Edge costs by the fleet itself (unification 2026-12-14; SetRuleCosts): hyperdrive windup / winddown (cost units:
    // micro updates x 1e5) and hyperlane speed of the fleet (0 = vanilla define cost); wormhole opening time into an
    // own / a foreign system (cost units).
    std::int64_t hyper_windup = 0, hyper_winddown = 0, hyper_speed = 0;
    std::int64_t wh_open_own = 0, wh_open_foreign = 0;
};
void SetRuleCosts(Rules* rules, std::uintptr_t fleet);
// Fills the jump trigger fields of a fleet's rules (defined with the jump trigger code below).
void SetRuleTriggers(Rules* rules, std::uintptr_t fleet);
// Fills the trap fields of a fleet's rules (defined with the inhibitor code further below).
void FleetTrap(std::uintptr_t fleet, std::uint32_t* trap_system, std::uint32_t* trap_to);
struct LastParams {
    std::uintptr_t params;
    std::uintptr_t fleet;
    Rules rules;
};
struct Active {
    bool on;
    Rules rules;
};
thread_local LastParams t_last = {0, 0, {Ftl::kHyper, 0, 0, 0}};

using KnowsBypassFn = bool(__fastcall*)(std::uintptr_t country, std::uintptr_t bypass);
KnowsBypassFn g_orig_knows_bypass = nullptr;
std::uint32_t BypassOwnerSystemId(std::uintptr_t b);
thread_local Active t_active = {false, {Ftl::kHyper, 0, 0, 0}};

// Warp speed of a fleet: hyperlane speed x 0.35 (1.9 WARP_INTERSTELLAR_TRAVEL_SPEED
// 0.35 vs HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED 1.0). 0 if unknown.
std::int64_t FleetWarpSpeed(std::uintptr_t fleet);

// Exact integer square root (deterministic on every machine).
// Exact floor(sqrt(n)): a double estimate corrected with integer checks, so the
// result does not depend on floating point rounding (identical on every machine).
std::uint64_t ISqrt(std::uint64_t n) {
    if (n < 2) return n;
    std::uint64_t r = static_cast<std::uint64_t>(std::sqrt(static_cast<double>(n)));
    while (r > 0 && r * r > n) --r;
    while ((r + 1) * (r + 1) <= n) ++r;  // n < 2^63, r < 3.1e9: no overflow
    return r;
}

// Travel time (fixed point micro updates) of a straight warp flight.
std::int64_t WarpTravelTime(std::int64_t dx, std::int64_t dy, std::int64_t warp_speed) {
    if (warp_speed <= 0) return 0;
    const std::uint64_t d2 = static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy);
    const auto dist = static_cast<std::int64_t>(ISqrt(d2));
    return dist * 100000 / warp_speed;  // dist < 3e9, product < 3e14: no overflow
}

// Limited logging counters.
std::atomic<int> g_log_filter{0};
std::atomic<int> g_log_cache_key{0};
std::atomic<long long> g_exits_removed{0};
std::atomic<long long> g_searches_with_ftl{0};
std::atomic<long long> g_searches_without{0};
std::atomic<long long> g_searches_total{0};

std::uintptr_t SafeReadPtr(std::uintptr_t addr) {
    __try {
        return *reinterpret_cast<const std::uintptr_t*>(addr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// ---- PathParams::Init(out, fleet) -> out ----
using PathParamsInitFn = std::uintptr_t*(__fastcall*)(std::uintptr_t* out, std::uintptr_t fleet);
PathParamsInitFn g_orig_params_init = nullptr;

// PathParams + 0x1c flags: 0x8 = may use hyperlanes; 0x1 = may enter terra incognita.
// Vanilla closes every bypass edge into an unexplored system (country + 0x200 per-system
// flags, bit 2) unless 0x1 is set (FUN_140f81230); hyperlanes may enter unexplored but
// known systems. Warp fleets get 0x1 so they can jump into unexplored systems in range.
bool SafeClearHyperlaneBit(std::uintptr_t* out) {
    __try {
        auto* flags = reinterpret_cast<std::uint32_t*>(reinterpret_cast<std::uintptr_t>(out) + 0x1c);
        const bool had = (*flags & 0x8) != 0;
        *flags &= ~0x8u;
        *flags |= 0x1u;
        return had;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Wormhole range of a country: 65 x (1 + country_wormhole_range_mult), at most
// kMaxWormholeRange (the reach of the anchor links).
std::int64_t MaxWormholeRange() { return types::ModDefineFixed(types::ModDefine::kWormholeMaxRange); }

// Range of a station whose generator gives `base` (fixed point; <= 0: no generator, the define
// WORMHOLE_BASE_RANGE): base x (1 + country_wormhole_range_mult of the owner), at most the define
// WORMHOLE_MAX_RANGE.
std::int64_t StationRangeFrom(std::int64_t base, std::uint32_t country_id) {
    if (base <= 0) base = types::ModDefineFixed(types::ModDefine::kWormholeBaseRange);
    const std::int64_t mult = game::CountryModifier(country_id, "country_wormhole_range_mult");  // fixed point
    std::int64_t r = base + base / types::kFixedOne * mult;
    if (r > MaxWormholeRange()) r = MaxWormholeRange();
    if (r < types::kFixedOne) r = types::kFixedOne;
    return r;
}

std::int64_t OwnerMaxStationRange(std::uint32_t country_id);  // stations section
std::int64_t StationRange(std::uint32_t bypass_id);
std::int64_t OwnStationRangeIn(std::uint32_t system_id, std::uint32_t owner);
std::uint64_t OwnerStationRangeHash(std::uint32_t country_id);
// Wormhole range of a country: the longest range of its stations (none: a station without a
// generator would have).
std::int64_t WormholeRange(std::uint32_t country_id) {
    const std::int64_t r = OwnerMaxStationRange(country_id);
    return r > 0 ? r : StationRangeFrom(0, country_id);
}

std::uintptr_t* __fastcall HookPathParamsInit(std::uintptr_t* out, std::uintptr_t fleet) {
    std::uintptr_t* result = g_orig_params_init(out, fleet);
    if (out == nullptr || fleet == 0) return result;
    // Some callers (ComputePath) call it without a fleet argument: RDX is then whatever was in
    // the register. Only a real fleet counts; the search takes the fleet from ComputePath.
    if (game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu)) != fleet) {
        t_last = {0, 0, {Ftl::kHyper, 0, 0, 0}};
        return result;
    }
    const types::FleetFtlInfo info = types::FleetFtl(fleet);
    std::int64_t range = info.warp_range;
    std::uint32_t owner = 0xffffffffu;
    if (info.type == Ftl::kWormhole) {
        owner = game::FleetOwnerId(fleet);
        range = WormholeRange(owner);
        [[maybe_unused]] const bool had = SafeClearHyperlaneBit(out);
    }
    if (info.type == Ftl::kWarp) {
        [[maybe_unused]] const bool had = SafeClearHyperlaneBit(out);
    }
    t_last = {reinterpret_cast<std::uintptr_t>(out), fleet,
              {info.type, range, info.type == Ftl::kWarp ? info.warp_speed : 0, info.windup_k + info.winddown_k,
               owner}};
    t_last.rules.jump = info.jump;
    SetRuleTriggers(&t_last.rules, fleet);
    SetRuleCosts(&t_last.rules, fleet);
    if (info.type != Ftl::kHyper) FleetTrap(fleet, &t_last.rules.trap_system, &t_last.rules.trap_to);
    return result;
}

// ---- The 9 fleet path searches: arg 5 = PathParams* ----
// All arguments are integers/pointers; 8 are forwarded (the searches take 5..8),
// extra ones are ignored by the callee.
using SearchFn = std::uintptr_t(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                             std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                             std::uintptr_t, std::uintptr_t);
constexpr int kSearchCount = 9;
SearchFn g_orig_search[kSearchCount] = {};
const char* g_search_name[kSearchCount] = {};
std::atomic<int> g_search_seen[kSearchCount] = {};





// ---- Short-lived cache of warp searches on the main (UI) thread ----
// With a warp fleet selected the interface repeats the same searches (route preview
// under the cursor, the selected fleet's path) ~100-300 times a second; one warp
// search costs milliseconds (dense graph). The simulation runs on other threads, so
// a cache used only on the main thread does not affect the game state or MP sync.
// Key: search copy, from, to, fleet, PathParams flags (+0x18..+0x1f), warp rules,
// neighbour cache signature; entries live kUiCacheMs. Result = *out (cost or
// -100000) + the path nodes, rebuilt with the game's allocator in the same order.
DWORD g_main_thread = 0;
using AllocFn = void*(__cdecl*)(std::size_t);
AllocFn g_alloc = nullptr;  // the CALL at FleetSearch_a4d0 + 0xa50 (node allocation)
constexpr std::uint64_t kUiCacheMs = 150;
constexpr int kUiCacheSize = 32;
std::atomic<long long> g_ui_cache_hits{0};
std::atomic<long long> g_ui_cache_misses{0};
long long NeighborSignature();

struct UiCacheEntry {
    bool valid = false;
    std::uint64_t when = 0;
    int index = 0;
    std::uintptr_t from = 0, to = 0, fleet = 0;
    std::uint64_t flags = 0;
    std::int64_t range = 0, speed = 0;
    long long sig = 0;
    std::int64_t out0 = 0;
    std::vector<std::uint64_t> nodes;  // node[0] (system id | extra << 32), head to tail
};
UiCacheEntry g_ui_cache[kUiCacheSize];  // main thread only
int g_ui_cache_next = 0;

struct UiKey {
    int index;
    std::uintptr_t from, to, fleet;
    std::uint64_t flags;
    std::int64_t range, speed;
    long long sig;
};

bool SameKey(const UiCacheEntry& e, const UiKey& k) {
    return e.index == k.index && e.from == k.from && e.to == k.to && e.fleet == k.fleet && e.flags == k.flags &&
           e.range == k.range && e.speed == k.speed && e.sig == k.sig;
}

// Rebuilds the path list exactly as the search does (insert at head, target first).
bool SafeRebuildPath(std::uintptr_t list, const UiCacheEntry& e) {
    __try {
        for (std::size_t i = e.nodes.size(); i-- > 0;) {
            auto* node = static_cast<std::uint64_t*>(g_alloc(0x20));
            if (node == nullptr) return false;
            const std::uintptr_t old_head = *reinterpret_cast<std::uintptr_t*>(list + 0x08);
            node[0] = e.nodes[i];
            node[1] = 0;
            node[2] = old_head;
            *reinterpret_cast<unsigned char*>(reinterpret_cast<std::uintptr_t>(node) + 0x18) = 0;
            *reinterpret_cast<std::uintptr_t*>(list + 0x08) = reinterpret_cast<std::uintptr_t>(node);
            int* count = reinterpret_cast<int*>(list + 0x18);
            if (*count == 0) {
                *reinterpret_cast<std::uintptr_t*>(list + 0x10) = reinterpret_cast<std::uintptr_t>(node);
            } else {
                *reinterpret_cast<std::uintptr_t*>(old_head + 0x08) = reinterpret_cast<std::uintptr_t>(node);
            }
            ++*count;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeCapturePath(std::uintptr_t list, std::uint64_t* buf, int max, int* n) {
    __try {
        std::uintptr_t node = *reinterpret_cast<const std::uintptr_t*>(list + 0x08);
        int k = 0;
        while (node != 0) {
            if (k >= max) return false;
            buf[k++] = *reinterpret_cast<const std::uint64_t*>(node);
            node = *reinterpret_cast<const std::uintptr_t*>(node + 0x10);
        }
        *n = k;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ListEmpty(std::uintptr_t list) {
    return (SafeReadPtr(list + 0x18) & 0xffffffffu) == 0 && SafeReadPtr(list + 0x08) == 0;
}

long long StationSignature();

// ComputePath(query, {from, to}, list): remembers the fleet of the search (t_compute_fleet); for wormhole fleets
// without any search when the query mode (+0x20) is not 0 or an end is not valid.
thread_local std::uintptr_t t_compute_fleet = 0;  // fleet of the ComputePath running on this thread
using ComputePathFn = std::uint64_t(__fastcall*)(std::uintptr_t query, std::uintptr_t ends, std::uintptr_t list);
ComputePathFn g_orig_compute_path = nullptr;

std::uint32_t SafeCoordSpace(std::uintptr_t coord) {
    __try {
        return coord ? *reinterpret_cast<const std::uint32_t*>(coord + 0x20) : 0xffffffffu;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffffffffu;
    }
}

std::uint64_t __fastcall HookComputePath(std::uintptr_t query, std::uintptr_t ends, std::uintptr_t list) {
    const std::uintptr_t qfleet = query ? SafeReadPtr(query) : 0;
    const std::uintptr_t saved_compute = t_compute_fleet;
    t_compute_fleet =
        (qfleet != 0 && game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(qfleet + 0x30) & 0xffffffffu)) == qfleet)
            ? qfleet
            : 0;
    const std::uint64_t r = g_orig_compute_path(query, ends, list);
    t_compute_fleet = saved_compute;
    const std::uintptr_t fleet = qfleet;
    if (fleet == 0 || game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu)) != fleet) return r;
    if (types::FleetFtl(fleet).type != Ftl::kWormhole) return r;
    static SRWLOCK lock = SRWLOCK_INIT;
    static std::unordered_map<std::uint64_t, int> seen;
    static std::atomic<int> lines{0};
    if (lines.load(std::memory_order_relaxed) >= 300) return r;
    // {from, to} are system objects (id at +0x08) or coordinates (system id at +0x20).
    auto end_id = [](std::uintptr_t o) -> std::uint32_t {
        if (o == 0) return 0xffffffffu;
        const auto id = static_cast<std::uint32_t>(SafeReadPtr(o + 8) & 0xffffffffu);
        if (game::SystemFromId(id) == o) return id;
        return SafeCoordSpace(o);
    };
    const std::uint32_t from = end_id(ends ? SafeReadPtr(ends) : 0);
    const std::uint32_t to = end_id(ends ? SafeReadPtr(ends + 8) : 0);
    const int mode = static_cast<int>(SafeReadPtr(query + 0x20) & 0xffffffffu);
    std::uint64_t key = (static_cast<std::uint64_t>(from) << 32 | to) ^ (static_cast<std::uint64_t>(mode) << 56) ^
                        ((r & 0xff) << 48) ^ static_cast<std::uint64_t>(StationSignature()) * 0x9E3779B97F4A7C15ULL ^
                        (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) * 31);
    {
        std::uintptr_t nd = list ? SafeReadPtr(list + 0x08) : 0;
        for (int i = 0; i < 20 && nd != 0; ++i) {
            key = (key ^ SafeReadPtr(nd)) * 1099511628211ULL;
            nd = SafeReadPtr(nd + 0x10);
        }
    }
    AcquireSRWLockExclusive(&lock);
    const bool fresh = seen.emplace(key, 1).second;
    ReleaseSRWLockExclusive(&lock);
    if (!fresh) return r;
    lines.fetch_add(1, std::memory_order_relaxed);
    char nodes[400];
    int nn = 0;
    nodes[0] = 0;
    std::uintptr_t node = list ? SafeReadPtr(list + 0x08) : 0;
    for (int i = 0; i < 20 && node != 0 && nn < 360; ++i) {
        nn += std::snprintf(nodes + nn, sizeof(nodes) - nn, " 0x%x(%u)", static_cast<unsigned>(SafeReadPtr(node) & 0xffffffffu),
                            static_cast<unsigned>((SafeReadPtr(node) >> 32) & 0xffffffffu));
        node = SafeReadPtr(node + 0x10);
    }
    return r;
}


// Fleet whose route BuildFleetRoute is building on this thread (set by its hook).
thread_local std::uintptr_t t_route_fleet = 0;

bool IsFleetObject(std::uintptr_t f) {
    return f != 0 && game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(f + 0x30) & 0xffffffffu)) == f;
}

void SafeForbidHyperlanes(std::uintptr_t params) {
    __try {
        auto* flags = reinterpret_cast<std::uint32_t*>(params + 0x1c);
        *flags = (*flags & ~0x8u) | 0x1u;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// The search was not prepared through the PathParams::Init hook on this thread (some callers,
// e.g. BuildFleetRoute's own path computation, build the params without the fleet argument):
// take the rules from the fleet in the params, else from the fleet whose route is being built.
// Warp / wormhole fleets also get the hyperlane flag cleared here.
bool AdoptSearchFleet(std::uintptr_t params, std::uintptr_t forced = 0) {
    std::uintptr_t f = forced;
    if (!IsFleetObject(f)) f = SafeReadPtr(params);
    if (!IsFleetObject(f)) f = t_route_fleet;
    if (!IsFleetObject(f)) return false;
    const types::FleetFtlInfo info = types::FleetFtl(f);
    if (!info.ok) return false;
    std::int64_t range = info.warp_range;
    std::uint32_t owner = 0xffffffffu;
    if (info.type == Ftl::kWormhole) {
        owner = game::FleetOwnerId(f);
        range = WormholeRange(owner);
    }
    if (info.type != Ftl::kHyper) SafeForbidHyperlanes(params);
    t_last = {params, f,
              {info.type, range, info.type == Ftl::kWarp ? info.warp_speed : 0, info.windup_k + info.winddown_k, owner}};
    t_last.rules.jump = info.jump;
    SetRuleTriggers(&t_last.rules, f);
    SetRuleCosts(&t_last.rules, f);
    if (info.type != Ftl::kHyper) FleetTrap(f, &t_last.rules.trap_system, &t_last.rules.trap_to);
    return true;
}


// ---- Day cache of warp searches ----
// Some game code asks for the same warp paths again and again within a day (auto explore without a
// target: tens of candidate systems every day; AI target choice). A warp search costs ~2 ms (anchor
// graph ~100 links per node), so the answer (cost + path nodes) is kept for the game day. Key: search
// copy, from, to, fleet, the fleet's position, PathParams flags, the fleet's FTL rules (range, speed,
// windup, jump, trap, jump triggers), the anchor graph signature. The FTL rules inside a day are
// already per day (jump triggers cached per day), so a hit gives what the search would give.
struct DayKey {
    int index;
    std::uintptr_t from, to, fleet;
    std::uint64_t flags;
    std::int64_t range, speed, windup;
    std::int64_t px, py;
    std::uint32_t space, trap;
    std::uintptr_t trig_from, trig_to;
    long long sig;
    bool jump;
    bool operator==(const DayKey& o) const {
        return index == o.index && from == o.from && to == o.to && fleet == o.fleet && flags == o.flags &&
               range == o.range && speed == o.speed && windup == o.windup && px == o.px && py == o.py &&
               space == o.space && trap == o.trap && trig_from == o.trig_from && trig_to == o.trig_to &&
               sig == o.sig && jump == o.jump;
    }
};
struct DayKeyHash {
    std::size_t operator()(const DayKey& k) const {
        std::uint64_t h = 1469598103934665603ull;
        auto mix = [&h](std::uint64_t v) { h = (h ^ v) * 1099511628211ull; };
        mix(static_cast<std::uint64_t>(k.index));
        mix(k.from);
        mix(k.to);
        mix(k.fleet);
        mix(static_cast<std::uint64_t>(k.px));
        mix(static_cast<std::uint64_t>(k.py));
        return static_cast<std::size_t>(h);
    }
};
struct DayEntry {
    std::int64_t out0 = 0;
    std::vector<std::uint64_t> nodes;
};
SRWLOCK g_day_cache_lock = SRWLOCK_INIT;
std::unordered_map<DayKey, DayEntry, DayKeyHash> g_day_cache;
std::int64_t g_day_cache_date = -2;
std::atomic<long long> g_day_cache_hits{0}, g_day_cache_misses{0};
std::int64_t SafeGameDate();
long long NeighborSignature();

DayKey MakeDayKey(int index, std::uintptr_t from, std::uintptr_t to, std::uintptr_t params, const Rules& r,
                  std::uintptr_t fleet) {
    const std::uintptr_t pos = fleet + 0x510 + 0x78;  // movement object -> coordinate (+8 x, +0x10 y, +0x20 space)
    DayKey k{};
    k.index = index;
    k.from = from;
    k.to = to;
    k.fleet = fleet;
    k.flags = SafeReadPtr(params + 0x18);
    k.range = r.warp_range;
    k.speed = r.warp_speed;
    k.windup = r.jump_k;
    k.px = static_cast<std::int64_t>(SafeReadPtr(pos + 0x08));
    k.py = static_cast<std::int64_t>(SafeReadPtr(pos + 0x10));
    k.space = static_cast<std::uint32_t>(SafeReadPtr(pos + 0x20) & 0xffffffffu);
    k.trap = r.trap_system;
    k.trig_from = r.trig_from;
    k.trig_to = r.trig_to;
    k.sig = NeighborSignature();
    k.jump = r.jump;
    return k;
}

// True if the cached answer was written into out / list.
bool DayCacheGet(const DayKey& k, std::uintptr_t out, std::uintptr_t list) {
    const std::int64_t date = SafeGameDate();
    UiCacheEntry e{};
    AcquireSRWLockShared(&g_day_cache_lock);
    bool found = false;
    if (g_day_cache_date == date) {
        const auto it = g_day_cache.find(k);
        if (it != g_day_cache.end()) {
            e.out0 = it->second.out0;
            e.nodes = it->second.nodes;
            found = true;
        }
    }
    ReleaseSRWLockShared(&g_day_cache_lock);
    if (!found || !SafeRebuildPath(list, e)) return false;
    *reinterpret_cast<std::int64_t*>(out) = e.out0;
    return true;
}

void DayCachePut(const DayKey& k, std::uintptr_t out, std::uintptr_t list) {
    std::uint64_t buf[1024];
    int n = 0;
    if (!SafeCapturePath(list, buf, 1024, &n)) return;
    const std::int64_t date = SafeGameDate();
    DayEntry e;
    e.out0 = static_cast<std::int64_t>(SafeReadPtr(out));
    e.nodes.assign(buf, buf + n);
    AcquireSRWLockExclusive(&g_day_cache_lock);
    if (g_day_cache_date != date || g_day_cache.size() > 50000) {
        g_day_cache.clear();
        g_day_cache_date = date;
    }
    g_day_cache[k] = std::move(e);
    ReleaseSRWLockExclusive(&g_day_cache_lock);
}

// The last fleet search of the interface (main thread): galaxy map tooltip "no route" reason.
std::uintptr_t g_ui_last_fleet = 0;
std::uint32_t g_ui_last_to = 0xffffffffu;
bool g_ui_last_failed = false;

thread_local std::uintptr_t t_search_params = 0;  // PathParams of the fleet search running on this thread (0 = none)

// A* by edge reweighting (defined with the PathEdgeCost hook below): a target search of a warp / jump / wormhole fleet
// adds h(to) - h(from) to every edge cost; the found cost is corrected by h(start).
struct HeurCtx {
    bool on = false;
    std::int64_t tx = 0, ty = 0;  // target position (fixed point)
    std::int64_t h_start = 0;
};
thread_local HeurCtx t_heur;
void HeurBegin(const Rules* rules, std::uintptr_t from, std::uintptr_t to);
// Edges per target search by FTL kind (0 hyper, 1 warp, 2 jump, 3 wormhole), heuristic on or off: PathEdgeCost calls
// while a dispatcher search of a fleet runs on this thread (-1 = none).
thread_local int t_edge_kind = -1;
std::atomic<long long> g_kind_searches[4] = {}, g_kind_edges[4] = {};

template <int I>
std::uintptr_t __fastcall HookSearch(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3,
                                     std::uintptr_t a4, std::uintptr_t params, std::uintptr_t a6,
                                     std::uintptr_t a7, std::uintptr_t a8) {
    const Active saved = t_active;
    // ComputePath copies the PathParams built by PathParams::Init into another local
    // before the search, so the pointer differs; the fleet (params[0]) is copied too.
    bool match = params != 0 && t_last.fleet != 0 && SafeReadPtr(params) == t_last.fleet;
    // Inside ComputePath the query names the fleet: it wins over whatever the params hold.
    if (params != 0 && t_compute_fleet != 0 && (!match || t_last.fleet != t_compute_fleet)) {
        match = AdoptSearchFleet(params, t_compute_fleet);
    } else if (!match && params != 0) {
        match = AdoptSearchFleet(params);
    }
    t_active = {match, t_last.rules};
    (match ? g_searches_with_ftl : g_searches_without).fetch_add(1, std::memory_order_relaxed);
    // The game may be closed without DLL_PROCESS_DETACH: log counters now and then.
    if (g_searches_total.fetch_add(1, std::memory_order_relaxed) % 20000 == 19999) LogStats();
    // UI cache (dispatcher copies 5..7: FindPath(out, from, to, path_list, params)).
    bool cacheable = false;
    UiKey key{};
    if constexpr (I >= 5 && I <= 7) {
        if (match && t_last.rules.ftl == Ftl::kWarp && g_alloc != nullptr && a1 != 0 && a4 != 0 &&  // not wormhole
            GetCurrentThreadId() == g_main_thread && ListEmpty(a4)) {
            key = {I, a2, a3, t_last.fleet, SafeReadPtr(params + 0x18), t_last.rules.warp_range,
                   t_last.rules.warp_speed, NeighborSignature()};
            cacheable = true;
            const std::uint64_t now = GetTickCount64();
            for (UiCacheEntry& e : g_ui_cache) {
                if (!e.valid || now - e.when > kUiCacheMs || !SameKey(e, key)) continue;
                if (SafeRebuildPath(a4, e)) {
                    *reinterpret_cast<std::int64_t*>(a1) = e.out0;
                    g_ui_cache_hits.fetch_add(1, std::memory_order_relaxed);
                    t_active = saved;
                    return a1;
                }
                break;  // rebuild failed: compute normally
            }
        }
    }
    bool day_cacheable = false;
    DayKey day_key{};
    if constexpr (I >= 5 && I <= 7) {
        if (match && t_last.rules.ftl == Ftl::kWarp && g_alloc != nullptr && a1 != 0 && a4 != 0 && params != 0 &&
            ListEmpty(a4)) {
            day_key = MakeDayKey(I, a2, a3, params, t_last.rules, t_last.fleet);
            if (DayCacheGet(day_key, a1, a4)) {
                g_day_cache_hits.fetch_add(1, std::memory_order_relaxed);
                t_active = saved;
                return a1;
            }
            day_cacheable = true;
        }
    }
    const std::uintptr_t saved_params = t_search_params;
    t_search_params = match ? params : 0;
    const HeurCtx saved_heur = t_heur;
    const int saved_kind = t_edge_kind;
    t_heur.on = false;
    t_edge_kind = -1;
    if constexpr (I >= 5 && I <= 7) {
        if (match && a1 != 0) {
            HeurBegin(&t_last.rules, a2, a3);
            const Rules& rr = t_last.rules;
            t_edge_kind = rr.ftl == Ftl::kHyper ? 0 : rr.ftl == Ftl::kWormhole ? 3 : rr.jump ? 2 : 1;
            g_kind_searches[t_edge_kind].fetch_add(1, std::memory_order_relaxed);
        }
    }
    const std::uintptr_t r = g_orig_search[I](a1, a2, a3, a4, params, a6, a7, a8);
    if (t_heur.on && a1 != 0) {
        // reweighted cost = true cost - h(start); -100000 = no path
        const auto c = *reinterpret_cast<std::int64_t*>(a1);
        if (c != -100000) *reinterpret_cast<std::int64_t*>(a1) = c + t_heur.h_start;
    }
    t_heur = saved_heur;
    t_edge_kind = saved_kind;
    t_search_params = saved_params;
    if (day_cacheable) {
        g_day_cache_misses.fetch_add(1, std::memory_order_relaxed);
        DayCachePut(day_key, a1, a4);
    }
    if (cacheable) {
        g_ui_cache_misses.fetch_add(1, std::memory_order_relaxed);
        std::uint64_t buf[1024];
        int n = 0;
        if (SafeCapturePath(a4, buf, 1024, &n)) {
            UiCacheEntry& e = g_ui_cache[g_ui_cache_next];
            g_ui_cache_next = (g_ui_cache_next + 1) % kUiCacheSize;
            e.valid = true;
            e.when = GetTickCount64();
            e.index = key.index;
            e.from = key.from;
            e.to = key.to;
            e.fleet = key.fleet;
            e.flags = key.flags;
            e.range = key.range;
            e.speed = key.speed;
            e.sig = key.sig;
            e.out0 = static_cast<std::int64_t>(SafeReadPtr(a1));
            e.nodes.assign(buf, buf + n);
        }
    }
    if constexpr (I >= 5 && I <= 7) {
        // the last fleet search of the interface (main thread): its fleet / target and whether it found a path
        if (match && a4 != 0 && GetCurrentThreadId() == g_main_thread) {
            g_ui_last_fleet = t_last.fleet;
            g_ui_last_to = game::SystemId(a3);
            g_ui_last_failed = ListEmpty(a4);
        }
    }
    t_active = saved;
    return r;
}

// ---- "Where to return" searches of a fleet (Fleet::GoMIA and fleet behaviour, 0x140d78650) ----
// Three nearest-system searches (0x140dac760, fallbacks 0x140dad410, 0x140dae070) with the arguments (out cost,
// from system, ?, out system, Fleet** fleet, int* ...). They do not go through the dispatcher, so the DLL saw them as
// searches without a fleet (country exits, anchors at hyperlane cost). Hooked (2026-12-14, unification): PathParams of
// the fleet are built with PathParams::Init (its hook sets the fleet's rules) and the search runs with them (exits,
// range, exploration, edge costs of the fleet; warp / wormhole fleets get no hyperlane edges, HookStepTime).
using HomeSearchFn = std::uintptr_t(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                                 std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t);
HomeSearchFn g_orig_home_search[3] = {};
std::atomic<long long> g_home_searches{0};

template <int K>
std::uintptr_t __fastcall HookHomeSearch(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t a4,
                                         std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7, std::uintptr_t a8) {
    const std::uintptr_t fleet = a5 != 0 ? SafeReadPtr(a5) : 0;
    if (fleet == 0 || !IsFleetObject(fleet) || g_orig_params_init == nullptr) {
        return g_orig_home_search[K](a1, a2, a3, a4, a5, a6, a7, a8);
    }
    alignas(16) std::uintptr_t params[64] = {};
    HookPathParamsInit(params, fleet);  // sets t_last (the fleet's rules)
    const Active saved = t_active;
    const std::uintptr_t saved_params = t_search_params;
    const bool match = t_last.fleet == fleet;
    if (match && t_last.rules.ftl != Ftl::kHyper) SafeForbidHyperlanes(reinterpret_cast<std::uintptr_t>(params));
    t_active = {match, t_last.rules};
    t_search_params = match ? reinterpret_cast<std::uintptr_t>(params) : 0;
    g_home_searches.fetch_add(1, std::memory_order_relaxed);
    const std::uintptr_t r = g_orig_home_search[K](a1, a2, a3, a4, a5, a6, a7, a8);
    t_search_params = saved_params;
    t_active = saved;
    return r;
}
const HomeSearchFn kHomeDetours[3] = {
    reinterpret_cast<HomeSearchFn>(&HookHomeSearch<0>), reinterpret_cast<HomeSearchFn>(&HookHomeSearch<1>),
    reinterpret_cast<HomeSearchFn>(&HookHomeSearch<2>)};

using SearchDetour = std::uintptr_t(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                                 std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                                 std::uintptr_t, std::uintptr_t);
const SearchDetour kSearchDetours[kSearchCount] = {
    &HookSearch<0>, &HookSearch<1>, &HookSearch<2>, &HookSearch<3>, &HookSearch<4>,
    &HookSearch<5>, &HookSearch<6>, &HookSearch<7>, &HookSearch<8>,
};

// ---- BuildBypassExits(system) ----
// Fills the exe's per-thread array: TLS + 0x370 = uint32 bypass ids, + 0x37c = count.
using BuildBypassExitsFn = void(__fastcall*)(std::uintptr_t system);
BuildBypassExitsFn g_orig_build_exits = nullptr;

// Offsets of the thread's bypass exit array inside the exe's TLS block. They differ
// between builds (4.6.0: array object at +0x368, 4.6.1: +0x378), so they are read
// from BuildBypassExits (+0x3d: BD imm32 = MOV EBP,<array offset>): data pointer at
// array + 0x08, count at array + 0x14.
std::uintptr_t kTlsExitData = 0x370;
std::uintptr_t kTlsExitCount = 0x37c;

struct ExitArray {
    std::uint32_t* data;
    int count;
};

bool SafeExitArray(std::uintptr_t tls, ExitArray* out) {
    __try {
        out->data = *reinterpret_cast<std::uint32_t**>(tls + kTlsExitData);
        out->count = *reinterpret_cast<int*>(tls + kTlsExitCount);
        return out->data != nullptr || out->count == 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Wormhole stations (defined further below).
thread_local std::uint32_t t_from_system = 0xffffffffu;  // system whose exits are filtered
bool OwnStationIn(std::uint32_t system_id, std::uint32_t owner);
std::uint32_t StationOwnerId(std::uintptr_t b);
long long StationSignature();

// Exit rules. Who may use a bypass type: its ftl_overhaul_users (no key: every fleet); the mod's
// files give the anchors "warp wormhole", stations / gate links "wormhole", the hyper relay
// (relay_bypass, overridden) "hyper". Then the class rules:
//   wormhole station: wormhole fleets of the station's owner, within the station's range;
//   warp node:   warp fleets within the warp range of `from`; wormhole fleets within the owner's
//                wormhole range when an own station is in the current or in the target system
//                (1.9); hyper fleets never (no drive range);
//   own-range types: their connections are already limited to their own range;
//   vanilla bypasses and gate links: no further rule.
// *warp_d2 = squared distance for kept warp node / own-range exits, -1 otherwise;
// *own_range = the kept exit is of a type with its own range (no fleet range check).
bool KeepExit(std::uintptr_t bypass, const Rules& rules, const game::Pos* from, int* out_of_range,
              std::int64_t* warp_d2, bool* own_range) {
    *warp_d2 = -1;
    *own_range = false;
    if (bypass == 0) return true;  // unreadable: vanilla behaviour
    const std::uintptr_t btype = game::BypassType(bypass);
    if (!types::BypassUsableBy(btype, rules.ftl, rules.jump)) return false;  // ftl_overhaul_users
    const types::BypassClass cls = types::ClassifyBypassType(btype);
    if (cls == types::BypassClass::kWormholeGateLink) {
        // gate pair: an unlinked gate is linked to itself (script set_linked_to = this): an exit
        // into the own system is no link
        game::Pos to{};
        if (from != nullptr && game::SystemPositionById(game::BypassSystemId(bypass), &to) && to.x == from->x &&
            to.y == from->y) {
            return false;
        }
        return true;
    }
    if (cls == types::BypassClass::kWormholeStation) {
        // Jump into a station system: wormhole fleets of the station's owner, within range.
        if (rules.ftl != Ftl::kWormhole || from == nullptr) return false;
        if (StationOwnerId(bypass) != rules.owner) return false;
        game::Pos to{};
        if (!game::SystemPositionById(BypassOwnerSystemId(bypass), &to)) return false;
        const std::int64_t dx = to.x - from->x, dy = to.y - from->y;
        const std::int64_t sr = StationRange(static_cast<std::uint32_t>(SafeReadPtr(bypass + 8) & 0xffffffffu));
        if (dx * dx + dy * dy > sr * sr) {
            ++*out_of_range;
            return false;
        }
        return true;
    }
    if (cls == types::BypassClass::kVanilla || cls == types::BypassClass::kHyperRelay) return true;
    if (cls == types::BypassClass::kWarpNode && rules.ftl == Ftl::kHyper) return false;  // no drive range
    if (rules.ftl == Ftl::kWormhole && cls == types::BypassClass::kWarpNode) {
        game::Pos to{};
        const std::uint32_t to_sys = game::BypassSystemId(bypass);
        if (from == nullptr || !game::SystemPositionById(to_sys, &to)) return false;
        const std::int64_t dx = to.x - from->x;
        const std::int64_t dy = to.y - from->y;
        const std::int64_t d2 = dx * dx + dy * dy;
        // Jump out of a station system (the station's list gives the anchors), or into one:
        // normally through the station bypass (anchor -> station); the game adds a new station to
        // the anchors' connection lists only at its daily rebuild, so until then anchor -> anchor
        // into the station system is allowed too. Each station has its own range (its generator).
        const std::int64_t r_from = OwnStationRangeIn(t_from_system, rules.owner);
        const std::int64_t r_to = OwnStationRangeIn(to_sys, rules.owner);
        if (r_from < 0 && r_to < 0) return false;
        const bool in_range = (r_from > 0 && d2 <= r_from * r_from) || (r_to > 0 && d2 <= r_to * r_to);
        if (!in_range) {
            ++*out_of_range;
            return false;
        }
        return true;
    }
    if (cls == types::BypassClass::kWarpOwnRange) {
        *own_range = true;  // own range: no fleet range check
        game::Pos to{};
        if (from != nullptr && game::SystemPositionById(game::BypassSystemId(bypass), &to)) {
            const std::int64_t dx = to.x - from->x;
            const std::int64_t dy = to.y - from->y;
            *warp_d2 = dx * dx + dy * dy;
        }
        return true;
    }
    // Warp node: range check (integer math, exact and identical on every machine).
    game::Pos to{};
    if (from == nullptr || !game::SystemPositionById(game::BypassSystemId(bypass), &to)) {
        return false;  // position unknown: no warp jump
    }
    const std::int64_t dx = to.x - from->x;
    const std::int64_t dy = to.y - from->y;
    // Coordinates stay far below 3e9 (30000 map units), so the squares cannot overflow.
    const std::int64_t d2 = dx * dx + dy * dy;
    const std::int64_t r2 = rules.warp_range * rules.warp_range;
    if (d2 <= r2) {
        *warp_d2 = d2;
        return true;
    }
    ++*out_of_range;
    return false;
}

// Whole jump in the path cost (fixed point micro updates): flight + distance-based
// windup + winddown (the warp bypass types have windup/winddown 0 in the script).
// Jump drive: windup + winddown per jump (rules.jump_k = whole ticks, fixed point, from the drive's fields) + the flight
// (only with ftl_overhaul_speed; an instant drive has kInstantSpeed, so the term is ~0).
std::int64_t JumpDriveMoveTime(std::int64_t dist, const Rules& rules) {
    return rules.jump_k + (rules.warp_speed > 0 ? dist * 100000 / rules.warp_speed : 0);
}

std::int64_t JumpTime(std::int64_t dist, const Rules& rules) {
    if (rules.jump) return JumpDriveMoveTime(dist, rules);
    return dist * 100000 / rules.warp_speed + dist * rules.jump_k / 100000;
}

// Time of a warp bypass edge by the fields of its type: flight (ftl_overhaul_flight, at the fleet's
// warp speed x ftl_overhaul_speed) + windup / winddown by distance (unless ftl_overhaul_windup =
// script: then they come from the type's windup_time / winddown_time, already in the vanilla cost).
std::int64_t EdgeTime(std::int64_t dist, std::uintptr_t type, const Rules& rules) {
    if (rules.jump) return JumpDriveMoveTime(dist, rules);
    std::int64_t t = 0;
    if (types::BypassFlight(type)) {
        const std::int64_t mult = types::BypassSpeedMult(type);
        t += dist * 100000 / rules.warp_speed * types::kFixedOne / (mult > 0 ? mult : types::kFixedOne);
    }
    if (!types::BypassScriptWindup(type)) t += dist * rules.jump_k / 100000;
    return t;
}

// Flight time of every kept exit of the system last filtered on this thread, so the
// edge cost (EstimatePathStepTime, called right after for each edge of that node)
// does not look anything up again. -1 = not a warp exit.
constexpr int kMaxExitTimes = 1024;
struct ExitTimes {
    std::uintptr_t system = 0;
    int count = 0;
    std::int64_t time[kMaxExitTimes];
    std::uint32_t id[kMaxExitTimes];  // exit bypass id of time[i]
};
thread_local ExitTimes t_exit_times;


int SafeCompactExits(std::uintptr_t tls, const ExitArray& a, const Rules& rules, const game::Pos* from,
                     int* out_of_range, ExitTimes* times) {
    int removed = 0;
    __try {
        int w = 0;
        for (int i = 0; i < a.count; ++i) {
            const std::uint32_t id = a.data[i];
            std::int64_t d2 = -1;
            bool own_range = false;
            const bool kept = KeepExit(game::BypassFromId(id), rules, from, out_of_range, &d2, &own_range);
            if (kept) {
                if (w < kMaxExitTimes) {
                    times->id[w] = id;
                    times->time[w] =
                        (d2 >= 0 && rules.warp_speed > 0)
                            ? EdgeTime(static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(d2))), game::BypassType(game::BypassFromId(id)), rules)
                            : -1;
                }
                a.data[w++] = id;
            } else {
                ++removed;
            }
        }
        times->count = w < kMaxExitTimes ? w : kMaxExitTimes;
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    return removed;
}

// A trapped fleet (Rules::trap_*) in its trap system: inhibitable bypass exits only to trap_to; the
// exit times (index-aligned with the exits) are compacted with them. Returns the removed count.

// ---- Jump conditions of FTL components: ftl_overhaul_jump_from / ftl_overhaul_jump_to = { triggers } ----
// Parsed by the game's own trigger parser (ParseTriggerBlock 0x1403da9f0, THIS = system, scope 0x80) into an AND
// container of our own (0xd8 bytes, AndTrigger ctor 0x1403de770 + the vtables of the template's valid_for_country
// container), kept for the session. Evaluated like the game's valid_for_country (0x1407203a0): scope objects on the
// stack (ctor 0x1404288f0, dtor 0x1402cf3f0; +0x08 type, +0x10 id, +0x38 from): THIS = system (0x80), FROM = the
// fleet's owner (4), FROMFROM = the fleet (0x40); container vt + 0x10. Normal moves only (not the vanilla Jump
// order): exits of our FTL classes whose departure / target system fails are removed. Result cached per day
// (trigger, system, fleet). Notes: the author's research notes "Блоки условий компонентов".
struct JumpTriggers {
    std::uintptr_t from = 0, to = 0;
};
SRWLOCK g_jt_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, JumpTriggers> g_jump_triggers;  // component template -> containers
std::atomic<int> g_jt_count{0};
using ParseTriggerFn = void(__fastcall*)(std::uintptr_t reader, std::uintptr_t container, std::uint64_t scope);
using ObjCtorFn = void(__fastcall*)(void* obj);
ParseTriggerFn g_parse_trigger = nullptr;
ObjCtorFn g_and_trigger_ctor = nullptr;
ObjCtorFn g_scope_ctor = nullptr;
ObjCtorFn g_scope_dtor = nullptr;
constexpr std::uintptr_t kTmplValidContainer = 0x8f8;  // the template's own AND container (constructed before parsing)
constexpr std::size_t kTriggerSize = 0xd8;
constexpr std::size_t kScopeSize = 0x170;

std::uintptr_t SafeNewTriggerContainer(std::uintptr_t tmpl) {
    void* mem = _aligned_malloc(kTriggerSize, 16);
    if (mem == nullptr) return 0;
    std::memset(mem, 0, kTriggerSize);
    const auto obj = reinterpret_cast<std::uintptr_t>(mem);
    __try {
        g_and_trigger_ctor(mem);
        *reinterpret_cast<std::uintptr_t*>(obj) = *reinterpret_cast<const std::uintptr_t*>(tmpl + kTmplValidContainer);
        *reinterpret_cast<std::uintptr_t*>(obj + 0xc0) = *reinterpret_cast<const std::uintptr_t*>(tmpl + kTmplValidContainer + 0xc0);
        *reinterpret_cast<int*>(obj + 0xc8) = -1;
        *reinterpret_cast<std::uint8_t*>(obj + 0xd0) = 1;
        return obj;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;  // leaked on purpose: a half-built game object must not be freed
    }
}

// A plain AND container (for bypass types: they load before the component templates, so there is no template to
// copy the derived vtables from; the AND trigger's own vtable parses and evaluates the block the same way).
std::uintptr_t SafeNewPlainTriggerContainer() {
    void* mem = _aligned_malloc(kTriggerSize, 16);
    if (mem == nullptr) return 0;
    std::memset(mem, 0, kTriggerSize);
    __try {
        g_and_trigger_ctor(mem);
        return reinterpret_cast<std::uintptr_t>(mem);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;  // leaked on purpose
    }
}

bool SafeParseTriggerBlock(std::uintptr_t reader, std::uintptr_t container) {
    __try {
        g_parse_trigger(reader, container, 0x80);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Key name of a block value "ftl_overhaul_jump_from / _to = { ... }": 1 from, 2 to, 0 other.
int SafeJumpTriggerKey(std::uintptr_t reader, int key) {
    if (key != 0xf || reader == 0) return 0;  // kTokenWord
    __try {
        const char* kt = *reinterpret_cast<const char* const*>(reader + 0x48);
        if (kt == nullptr || *reinterpret_cast<const int*>(reader + 0x278) != 3) return 0;  // not a block
        if (std::strcmp(kt, "ftl_overhaul_jump_from") == 0) return 1;
        if (std::strcmp(kt, "ftl_overhaul_jump_to") == 0) return 2;
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// true = handled (the key is one of the two blocks)
bool TakeJumpTriggerBlock(std::uintptr_t tmpl, std::uintptr_t reader, int key) {
    const int which = SafeJumpTriggerKey(reader, key);
    if (which == 0) return false;
    if (g_parse_trigger == nullptr || g_and_trigger_ctor == nullptr) return false;  // the game reports the key
    const std::uintptr_t c = SafeNewTriggerContainer(tmpl);
    if (c == 0 || !SafeParseTriggerBlock(reader, c)) {
        FTL_LOG("jump triggers: component template %p: %s block could not be parsed", reinterpret_cast<void*>(tmpl),
                which == 1 ? "ftl_overhaul_jump_from" : "ftl_overhaul_jump_to");
        return c != 0;
    }
    AcquireSRWLockExclusive(&g_jt_lock);
    JumpTriggers& jt = g_jump_triggers[tmpl];
    (which == 1 ? jt.from : jt.to) = c;  // a second block of the same key replaces (the first stays allocated)
    ReleaseSRWLockExclusive(&g_jt_lock);
    g_jt_count.fetch_add(1, std::memory_order_relaxed);
    FTL_LOG("jump triggers: component template %p: %s parsed (%d triggers)", reinterpret_cast<void*>(tmpl),
            which == 1 ? "ftl_overhaul_jump_from" : "ftl_overhaul_jump_to",
            static_cast<int>(SafeReadPtr(c + 0x8c) & 0xffffffffu));
    return true;
}

// ftl_overhaul_jump_from / _to of a bypass type (common/bypass, user decision 2026-12-10): conditions of the
// bypass itself - every move through a bypass of the type, whatever the fleet's FTL type; vanilla types too when a
// mod overrides them. from: the system of the entry bypass; to: the system of the exit bypass.
SRWLOCK g_bt_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, JumpTriggers> g_bypass_triggers;  // bypass type -> containers
std::atomic<int> g_bt_count{0};
std::atomic<long long> g_bt_refused{0};

bool TakeBypassJumpTriggerBlock(std::uintptr_t type, std::uintptr_t reader, int key) {
    const int which = SafeJumpTriggerKey(reader, key);
    if (which == 0) return false;
    if (g_parse_trigger == nullptr || g_and_trigger_ctor == nullptr) return false;  // the game reports the key
    const std::uintptr_t c = SafeNewPlainTriggerContainer();
    if (c == 0 || !SafeParseTriggerBlock(reader, c)) {
        FTL_LOG("jump triggers: bypass type %p: %s block could not be parsed", reinterpret_cast<void*>(type),
                which == 1 ? "ftl_overhaul_jump_from" : "ftl_overhaul_jump_to");
        return c != 0;
    }
    AcquireSRWLockExclusive(&g_bt_lock);
    JumpTriggers& jt = g_bypass_triggers[type];
    (which == 1 ? jt.from : jt.to) = c;
    ReleaseSRWLockExclusive(&g_bt_lock);
    g_bt_count.fetch_add(1, std::memory_order_relaxed);
    FTL_LOG("jump triggers: bypass type %p: %s parsed (%d triggers)", reinterpret_cast<void*>(type),
            which == 1 ? "ftl_overhaul_jump_from" : "ftl_overhaul_jump_to", static_cast<int>(SafeReadPtr(c + 0x8c) & 0xffffffffu));
    return true;
}

JumpTriggers BypassTypeTriggers(std::uintptr_t type) {
    JumpTriggers r;
    if (type == 0) return r;
    AcquireSRWLockShared(&g_bt_lock);
    const auto it = g_bypass_triggers.find(type);
    if (it != g_bypass_triggers.end()) r = it->second;
    ReleaseSRWLockShared(&g_bt_lock);
    return r;
}

// The jump triggers of the fleet's drive: the first ship's required components (as the FTL type).
JumpTriggers FleetJumpTriggers(std::uintptr_t fleet) {
    JumpTriggers r;
    if (g_jt_count.load(std::memory_order_relaxed) == 0 || fleet == 0) return r;
    const auto ids = game::FleetShipIds(fleet);
    if (ids.empty()) return r;
    const std::uintptr_t ship = game::ShipFromId(ids[0]);
    if (ship == 0) return r;
    std::uintptr_t templates[32];
    const int n = game::RequiredTemplates(ship, templates, 32);
    AcquireSRWLockShared(&g_jt_lock);
    for (int i = 0; i < n; ++i) {
        const auto it = g_jump_triggers.find(templates[i]);
        if (it != g_jump_triggers.end()) {
            r = it->second;
            break;
        }
    }
    ReleaseSRWLockShared(&g_jt_lock);
    return r;
}

void SetRuleTriggers(Rules* rules, std::uintptr_t fleet) {
    const JumpTriggers jt = FleetJumpTriggers(fleet);
    rules->trig_from = jt.from;
    rules->trig_to = jt.to;
    if (jt.from != 0 || jt.to != 0 || g_bt_count.load(std::memory_order_relaxed) > 0) {
        rules->fleet_id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
        rules->country_id = game::FleetOwnerId(fleet);
    }
}

bool SafeEvalJumpTrigger(std::uintptr_t trig, std::uint32_t system_id, std::uint32_t country_id, std::uint32_t fleet_id) {
    if (trig == 0 || g_scope_ctor == nullptr || g_scope_dtor == nullptr) return true;
    alignas(16) unsigned char fl[kScopeSize + 0x10];
    alignas(16) unsigned char co[kScopeSize + 0x10];
    alignas(16) unsigned char sy[kScopeSize + 0x10];
    __try {
        if (*reinterpret_cast<const int*>(trig + 0x8c) <= 0) return true;  // empty block
        g_scope_ctor(fl);
        g_scope_ctor(co);
        g_scope_ctor(sy);
        *reinterpret_cast<std::uint64_t*>(fl + 0x08) = 0x40;  // fleet
        *reinterpret_cast<std::uint32_t*>(fl + 0x10) = fleet_id;
        *reinterpret_cast<std::uint64_t*>(co + 0x08) = 4;     // country
        *reinterpret_cast<std::uint32_t*>(co + 0x10) = country_id;
        *reinterpret_cast<void**>(co + 0x38) = fl;            // country.from = fleet (FROMFROM of the system)
        *reinterpret_cast<std::uint64_t*>(sy + 0x08) = 0x80;  // galactic object (system)
        *reinterpret_cast<std::uint32_t*>(sy + 0x10) = system_id;
        *reinterpret_cast<void**>(sy + 0x38) = co;            // system.from = country
        using EvalFn = bool(__fastcall*)(std::uintptr_t, void*);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(trig);
        const bool ok = reinterpret_cast<EvalFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0x10))(trig, sy);
        g_scope_dtor(sy);
        g_scope_dtor(co);
        g_scope_dtor(fl);
        return ok;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return true;  // unreadable: no restriction
    }
}

struct JtKey {
    std::uintptr_t trig;
    std::uint32_t system, fleet, country;
    bool operator==(const JtKey& o) const {
        return trig == o.trig && system == o.system && fleet == o.fleet && country == o.country;
    }
};
struct JtKeyHash {
    std::size_t operator()(const JtKey& k) const {
        return std::hash<std::uint64_t>()(static_cast<std::uint64_t>(k.trig) ^ (static_cast<std::uint64_t>(k.system) << 20) ^
                                          (static_cast<std::uint64_t>(k.fleet) * 0x9E3779B97F4A7C15ULL) ^
                                          (static_cast<std::uint64_t>(k.country) * 0xC2B2AE3D27D4EB4FULL));
    }
};
SRWLOCK g_jt_cache_lock = SRWLOCK_INIT;
std::unordered_map<JtKey, bool, JtKeyHash> g_jt_cache;
std::int64_t g_jt_cache_date = -2;
std::atomic<long long> g_jt_evals{0}, g_jt_refused{0};
std::int64_t SafeGameDate();

// Trigger result for (trig, system, fleet, country), cached for the current game day.
bool JumpTriggerOkIds(std::uintptr_t trig, std::uint32_t system_id, std::uint32_t country_id, std::uint32_t fleet_id) {
    if (trig == 0) return true;
    const JtKey key{trig, system_id, fleet_id, country_id};
    const std::int64_t date = SafeGameDate();
    AcquireSRWLockShared(&g_jt_cache_lock);
    if (g_jt_cache_date == date) {
        const auto it = g_jt_cache.find(key);
        if (it != g_jt_cache.end()) {
            const bool v = it->second;
            ReleaseSRWLockShared(&g_jt_cache_lock);
            return v;
        }
    }
    ReleaseSRWLockShared(&g_jt_cache_lock);
    const bool ok = SafeEvalJumpTrigger(trig, system_id, country_id, fleet_id);
    g_jt_evals.fetch_add(1, std::memory_order_relaxed);
    AcquireSRWLockExclusive(&g_jt_cache_lock);
    if (g_jt_cache_date != date || g_jt_cache.size() > 200000) {
        g_jt_cache.clear();
        g_jt_cache_date = date;
    }
    g_jt_cache[key] = ok;
    ReleaseSRWLockExclusive(&g_jt_cache_lock);
    return ok;
}
bool JumpTriggerOk(std::uintptr_t trig, std::uint32_t system_id, const Rules& rules) {
    return JumpTriggerOkIds(trig, system_id, rules.country_id, rules.fleet_id);
}

// Removes the exits whose bypass type's jump triggers fail (from: the node system, to: the exit's system); country /
// fleet 0xffffffff when the search has none. Returns the number removed.
int BypassTypeTriggerFilter(std::uintptr_t tls, std::uint32_t from_system, std::uint32_t country_id, std::uint32_t fleet_id,
                            ExitTimes* times);

// Removes the exits of our FTL classes failing the fleet drive's jump triggers (departure: the node system).
int JumpTriggerFilter(std::uintptr_t tls, const Rules& rules, std::uint32_t from_system, ExitTimes* times);

int SafeTrapFilter(std::uintptr_t tls, const Rules& rules, ExitTimes* times) {
    int removed = 0;
    __try {
        std::uint32_t* data = *reinterpret_cast<std::uint32_t**>(tls + kTlsExitData);
        const int count = *reinterpret_cast<const int*>(tls + kTlsExitCount);
        const bool aligned = times != nullptr && times->count == count;
        int w = 0;
        for (int i = 0; i < count; ++i) {
            const std::uintptr_t b = game::BypassFromId(data[i]);
            bool keep = true;
            if (b != 0 && types::BypassInhibitable(game::BypassType(b)) > 0) {
                const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
                const std::uint32_t target =
                    cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(b) : game::BypassSystemId(b);
                keep = target == rules.trap_to;
            }
            if (!keep) {
                ++removed;
                continue;
            }
            if (aligned && w < kMaxExitTimes && i < kMaxExitTimes) {
                times->id[w] = times->id[i];
                times->time[w] = times->time[i];
            }
            data[w++] = data[i];
        }
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
        if (aligned) times->count = w < kMaxExitTimes ? w : kMaxExitTimes;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    return removed;
}
std::atomic<long long> g_trap_exits_removed{0};

int SafeReadExits(std::uintptr_t tls, std::uint32_t* out, int max) {
    __try {
        const std::uint32_t* data = *reinterpret_cast<std::uint32_t* const*>(tls + kTlsExitData);
        const int count = *reinterpret_cast<const int*>(tls + kTlsExitCount);
        const int n = count < max ? count : max;
        for (int i = 0; i < n; ++i) out[i] = data[i];
        return count <= max ? n : -1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

int SafeWriteKeptExits(std::uintptr_t tls, const bool* keep, int count, ExitTimes* times) {
    int removed = 0;
    __try {
        std::uint32_t* data = *reinterpret_cast<std::uint32_t**>(tls + kTlsExitData);
        const bool aligned = times != nullptr && times->count == count;
        int w = 0;
        for (int i = 0; i < count; ++i) {
            if (!keep[i]) {
                ++removed;
                continue;
            }
            if (aligned && w < kMaxExitTimes && i < kMaxExitTimes) {
                times->id[w] = times->id[i];
                times->time[w] = times->time[i];
            }
            data[w++] = data[i];
        }
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
        if (aligned) times->count = w < kMaxExitTimes ? w : kMaxExitTimes;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    return removed;
}

int JumpTriggerFilter(std::uintptr_t tls, const Rules& rules, std::uint32_t from_system, ExitTimes* times) {
    constexpr int kMax = 4096;
    static thread_local std::uint32_t ids[kMax];
    static thread_local bool keep[kMax];
    const int n = SafeReadExits(tls, ids, kMax);
    if (n <= 0) return 0;
    const bool from_ok = JumpTriggerOk(rules.trig_from, from_system, rules);
    int refused = 0;
    for (int i = 0; i < n; ++i) {
        keep[i] = true;
        const std::uintptr_t b = game::BypassFromId(ids[i]);
        if (b == 0) continue;
        const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
        if (cls == types::BypassClass::kVanilla || cls == types::BypassClass::kHyperRelay) continue;  // not the drive's jump
        if (!from_ok) {
            keep[i] = false;
        } else if (rules.trig_to != 0) {
            const std::uint32_t target =
                cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(b) : game::BypassSystemId(b);
            keep[i] = JumpTriggerOk(rules.trig_to, target, rules);
        }
        if (!keep[i]) ++refused;
    }
    if (refused == 0) return 0;
    g_jt_refused.fetch_add(refused, std::memory_order_relaxed);
    static std::atomic<int> logs{0};
    return SafeWriteKeptExits(tls, keep, n, times);
}

// ---- Exploration limits for warp / wormhole fleets (LIMITED_EXPLORATION, CAN_TRAVEL_BETWEEN_UNEXPLORED_SYSTEMS) ----
// The game checks them only on hyperlane edges (4.6.2 0x140f81960(from, to, params), called from the edge check
// 0x140f89580 for lanes; bypass edges only check the bypass knowledge). For warp / wormhole fleets the exits of the
// mod's FTL classes get the same rule (PathParams + 0x08 country, + 0x10 start system, + 0x1c flags: bit 0 the fleet
// may explore (science ship with a scientist / fleet with a commander), bit 4 CAN_TRAVEL_BETWEEN_UNEXPLORED_SYSTEMS,
// bit 5 no exploration limit): refused unless the edge leads into the start, if the country (no type flag
// +0x2f28 -> +0x80 bit 49) has not visited the from system (0x140824380), or the target while the fleet may not
// explore; or both systems are unexplored (0x140824300) and travelling between them is not allowed.
using SysCheckFn = bool(__fastcall*)(std::uintptr_t country, std::uintptr_t system);
SysCheckFn g_sys_visited = nullptr;     // 0x140824380
SysCheckFn g_sys_unexplored = nullptr;  // 0x140824300
// Fleet::CanExplore (0x140da4650: science ship with a scientist / fleet with a commander). PathParams bit 0 is set for
// every fleet of a regular country (its type has no exploration limit flag), so the game limits the moves step by step
// (0x140e20c40: FLEET_NO_PATH_MUST_EXPLORE) - on hyperlane steps only; here the fleet itself is asked.
using FleetCanExploreFn = bool(__fastcall*)(std::uintptr_t fleet);
FleetCanExploreFn g_fleet_can_explore = nullptr;
std::atomic<long long> g_explore_refused{0};

bool SafeExploreEdgeOk(std::uintptr_t params, std::uintptr_t from, std::uintptr_t to) {
    __try {
        if (to == *reinterpret_cast<const std::uintptr_t*>(params + 0x10)) return true;
        const std::uintptr_t country = *reinterpret_cast<const std::uintptr_t*>(params + 8);
        if (country == 0) return true;
        const std::uintptr_t ct = *reinterpret_cast<const std::uintptr_t*>(country + 0x2f28);
        if (ct != 0 && ((*reinterpret_cast<const std::uint64_t*>(ct + 0x80) >> 49) & 1) != 0) return true;
        const std::uint32_t flags = *reinterpret_cast<const std::uint32_t*>(params + 0x1c);
        const std::uintptr_t fleet = *reinterpret_cast<const std::uintptr_t*>(params);
        const bool may_explore = (flags & 1) != 0 && (fleet == 0 || g_fleet_can_explore == nullptr || g_fleet_can_explore(fleet));
        if ((flags & 0x20) == 0) {
            if (!g_sys_visited(country, from)) return false;
            if (!may_explore && !g_sys_visited(country, to)) return false;
        }
        // the game's step check (0x140e20c40, FLEET_NO_PATH_MUST_EXPLORE): a fleet that may not explore never enters an
        // unexplored system - also one the country "may visit" (0x140824380 is true for some unexplored systems)
        if (!may_explore && g_sys_unexplored(country, to)) return false;
        if ((flags & 0x10) == 0 && !may_explore && g_sys_unexplored(country, from) && g_sys_unexplored(country, to)) return false;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return true;
    }
}

int ExplorationFilter(std::uintptr_t tls, std::uintptr_t params, std::uintptr_t from_system, ExitTimes* times) {
    if (params == 0 || g_sys_visited == nullptr || g_sys_unexplored == nullptr || from_system == 0) return 0;
    constexpr int kMax = 4096;
    static thread_local std::uint32_t ids[kMax];
    static thread_local bool keep[kMax];
    const int n = SafeReadExits(tls, ids, kMax);
    if (n <= 0) return 0;
    int refused = 0;
    for (int i = 0; i < n; ++i) {
        keep[i] = true;
        const std::uintptr_t b = game::BypassFromId(ids[i]);
        if (b == 0) continue;
        const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
        if (cls == types::BypassClass::kVanilla || cls == types::BypassClass::kHyperRelay) continue;  // as the game
        const std::uint32_t target = cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(b) : game::BypassSystemId(b);
        const std::uintptr_t to = game::SystemFromId(target);
        if (to == 0 || to == from_system) continue;
        keep[i] = SafeExploreEdgeOk(params, from_system, to);
        if (!keep[i]) ++refused;
    }
    if (refused == 0) return 0;
    g_explore_refused.fetch_add(refused, std::memory_order_relaxed);
    return SafeWriteKeptExits(tls, keep, n, times);
}

int BypassTypeTriggerFilter(std::uintptr_t tls, std::uint32_t from_system, std::uint32_t country_id, std::uint32_t fleet_id,
                            ExitTimes* times) {
    if (g_bt_count.load(std::memory_order_relaxed) == 0) return 0;
    constexpr int kMax = 4096;
    static thread_local std::uint32_t ids[kMax];
    static thread_local bool keep[kMax];
    const int n = SafeReadExits(tls, ids, kMax);
    if (n <= 0) return 0;
    int refused = 0;
    for (int i = 0; i < n; ++i) {
        keep[i] = true;
        const std::uintptr_t b = game::BypassFromId(ids[i]);
        if (b == 0) continue;
        const JumpTriggers jt = BypassTypeTriggers(game::BypassType(b));
        if (jt.from == 0 && jt.to == 0) continue;
        if (jt.from != 0 && !JumpTriggerOkIds(jt.from, from_system, country_id, fleet_id)) {
            keep[i] = false;
        } else if (jt.to != 0) {
            const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
            const std::uint32_t target = cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(b) : game::BypassSystemId(b);
            keep[i] = JumpTriggerOkIds(jt.to, target, country_id, fleet_id);
        }
        if (!keep[i]) ++refused;
    }
    if (refused == 0) return 0;
    g_bt_refused.fetch_add(refused, std::memory_order_relaxed);
    static std::atomic<int> logs{0};
    return SafeWriteKeptExits(tls, keep, n, times);
}

// Fast warp filter using the neighbour cache (defined further below); returns the
// number of removed exits, or -2 if the cache could not be used.
int FilterWarpExitsCached(std::uintptr_t system, std::uintptr_t tls, const ExitArray& a, const Rules& rules,
                          int* out_of_range);


// ---- Bypass exits of searches without a fleet ----
// Searches without fleet rules (country path caches, AI conquest / transport paths, scripts)
// would get every exit the country may use: hidden warp anchors, wormhole stations and warp
// own-range types are usable by every country (country_can_use = always; the type is "seen" by all),
// at the cost of a vanilla bypass (about 1). Without a fleet the exits follow the rules of a
// hyperspace fleet (no FTL Overhaul links); with a known country that owns wormhole stations,
// also the rules of a wormhole fleet of that country (its stations, its range): an exit is kept
// if one of these rules keeps it. Warp / wormhole countries' path caches are answered by the
// DLL (distance) and do not reach the game's search.
struct CountryCtx {
    bool on = false;
    std::uint32_t id = 0xffffffffu;
    bool wormhole = false;
    std::int64_t wormhole_range = 0;
    // a warp / wormhole country's own path cache (user decision 2026-12-06): no hyperlanes (edge
    // filters), hidden warp anchors within NEIGHBOR_DISTANCE as edges, vanilla bypasses as usual
    bool ftl = false;
};
std::atomic<bool> g_country_ftl_paths{false};  // the three edge filters are hooked
thread_local CountryCtx t_country_ctx;
// AI conquest path of a warp / wormhole country (HookConquestPath): its FTL rules for the exits.
struct ConquestCtx {
    bool on = false;
    Rules rules{Ftl::kHyper, 0, 0, 0};
};
thread_local ConquestCtx t_conquest;
std::atomic<long long> g_exits_removed_nofleet{0};

bool CountryOwnsStation(std::uint32_t owner);

CountryCtx MakeCountryCtx(std::uintptr_t country) {
    CountryCtx c;
    if (country == 0) return c;
    c.on = true;
    c.id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    c.wormhole = CountryOwnsStation(c.id);
    if (c.wormhole) c.wormhole_range = WormholeRange(c.id);
    return c;
}

// Hyperspace rule of a search without a fleet (rules[0] = kHyper, no owner, no range): the answer of KeepExit
// depends only on the bypass type (users mask, class) except for gate links (self link check) - cached per
// thread by type (a handful of types; the type objects live as long as the game's database).
// 1 = keep, 0 = drop, 2 = ask KeepExit (gate link / unreadable).
struct HyperTypeDecision {
    std::uintptr_t type;
    std::uint8_t decision;
    types::BypassClass cls;
};
thread_local HyperTypeDecision t_hyper_types[32];
thread_local int t_hyper_type_count = 0;

inline const HyperTypeDecision& HyperDecisionForType(std::uintptr_t type) {
    for (int i = 0; i < t_hyper_type_count; ++i) {
        if (t_hyper_types[i].type == type) return t_hyper_types[i];
    }
    HyperTypeDecision d{type, 2, types::BypassClass::kVanilla};
    if (type != 0) {
        d.cls = types::ClassifyBypassType(type);
        if (d.cls != types::BypassClass::kWormholeGateLink) {
            if (!types::BypassUsableBy(type, Ftl::kHyper)) {
                d.decision = 0;
            } else if (d.cls == types::BypassClass::kVanilla || d.cls == types::BypassClass::kHyperRelay ||
                       d.cls == types::BypassClass::kWarpOwnRange) {
                d.decision = 1;
            } else {
                d.decision = 0;  // warp node / wormhole station: not for hyperspace rules
            }
        }
    }
    if (t_hyper_type_count < 32) {
        t_hyper_types[t_hyper_type_count++] = d;
        return t_hyper_types[t_hyper_type_count - 1];
    }
    static thread_local HyperTypeDecision spare;
    spare = d;
    return spare;
}

int SafeCompactExitsNoFleet(std::uintptr_t tls, const ExitArray& a, const Rules* rules, int nrules, const game::Pos* from) {
    int removed = 0;
    __try {
        int w = 0;
        for (int i = 0; i < a.count; ++i) {
            const std::uint32_t id = a.data[i];
            const std::uintptr_t bypass = game::BypassFromId(id);
            bool keep = false;
            // fast path: the hyperspace rule by the type (rules[0] is always kHyper without an owner here, except
            // for an AI conquest path, which passes its own rules)
            if (bypass != 0 && rules[0].ftl == Ftl::kHyper && rules[0].owner == 0xffffffffu) {
                const HyperTypeDecision& d = HyperDecisionForType(game::BypassType(bypass));
                if (d.decision != 2) {
                    keep = d.decision == 1;
                    if (!keep && nrules > 1 && (d.cls == types::BypassClass::kWormholeStation ||
                                                d.cls == types::BypassClass::kWarpNode)) {
                        int oor = 0;
                        std::int64_t d2 = -1;
                        bool own_range = false;
                        keep = KeepExit(bypass, rules[1], from, &oor, &d2, &own_range);
                    }
                    if (keep) {
                        a.data[w++] = id;
                    } else {
                        ++removed;
                    }
                    continue;
                }
            }
            for (int r = 0; r < nrules && !keep; ++r) {
                int oor = 0;
                std::int64_t d2 = -1;
                bool own_range = false;
                keep = KeepExit(bypass, rules[r], from, &oor, &d2, &own_range);
            }
            if (keep) {
                a.data[w++] = id;
            } else {
                ++removed;
            }
        }
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    return removed;
}

// A warp / wormhole country's own path cache: vanilla exits and hidden warp anchors whose system is
// within NEIGHBOR_DISTANCE of `from` (one "jump" of the country, comparable to a hyperlane); no
// wormhole stations (they move: the country caches would go stale) and no other FTL Overhaul types.
bool IsHiddenAnchorPtr(std::uintptr_t b);  // warp anchor held by an ambient object (defined below)

int SafeCompactExitsCountryFtl(std::uintptr_t tls, const ExitArray& a, const game::Pos& from) {
    (void)from;
    int removed = 0;
    __try {
        int w = 0;
        for (int i = 0; i < a.count; ++i) {
            const std::uint32_t id = a.data[i];
            const std::uintptr_t bypass = game::BypassFromId(id);
            bool keep = false;
            if (bypass != 0) {
                const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(bypass));
                if (cls == types::BypassClass::kVanilla) {
                    keep = true;
                } else if (cls == types::BypassClass::kWarpNode && IsHiddenAnchorPtr(bypass)) {
                    keep = true;  // stored anchor links are within NEIGHBOR_DISTANCE already (Links by rules)
                }
            }
            if (keep) {
                a.data[w++] = id;
            } else {
                ++removed;
            }
        }
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    return removed;
}

// Result cache of the two fixed rule sets of searches without a fleet (0: hyperspace rules, 1: a warp / wormhole
// country's own edges): their answer for an exit depends only on the bypass (type, hidden anchor, its system) and
// on the system searched from, so the same exit list of a system always gives the same kept list. Per thread,
// per system: the exit ids the game gave and the ids kept; a list that differs is filtered again. Cleared when
// the galaxy changes (bypass ids are unique per object: a new or deleted bypass gives another list).
// Measured 2026-12-07: this filter took ~90 % of a core (2.9 us per call, ~10^6 calls per second).
struct NoFleetExitEntry {
    std::vector<std::uint32_t> in, out;  // the exit ids the game gave, the ids kept
    std::vector<std::int64_t> len;       // per kept exit: hidden anchor edge length (straight distance), -1 = not one
};
struct NoFleetExitCache {
    std::uint64_t gen = 0;
    std::unordered_map<std::uint32_t, NoFleetExitEntry> lists;  // system id -> entry
};
thread_local NoFleetExitCache t_nofleet_cache[2];
std::atomic<long long> g_nofleet_cache_hits{0}, g_nofleet_cache_misses{0};

// The kept exits of the system last filtered through the cache on this thread with their anchor edge lengths:
// the edge cost (HookStepTime, called right after for each edge of that node) takes the length from here instead
// of looking up the bypass, both systems and a square root for every edge again.
constexpr int kMaxNoFleetLens = 1024;
struct NoFleetLens {
    std::uintptr_t system = 0;
    int count = 0;
    std::uint32_t id[kMaxNoFleetLens];
    std::int64_t len[kMaxNoFleetLens];
};
thread_local NoFleetLens t_nofleet_lens;

void SetNoFleetLens(std::uintptr_t system, const NoFleetExitEntry& e) {
    const int n = static_cast<int>(e.out.size());
    if (n > kMaxNoFleetLens || e.len.size() != e.out.size()) {
        t_nofleet_lens.system = 0;
        return;
    }
    if (n > 0) {
        std::memcpy(t_nofleet_lens.id, e.out.data(), static_cast<std::size_t>(n) * 4);
        std::memcpy(t_nofleet_lens.len, e.len.data(), static_cast<std::size_t>(n) * 8);
    }
    t_nofleet_lens.count = n;
    t_nofleet_lens.system = system;
}

void SafeExitLengths(const std::uint32_t* ids, int n, const game::Pos& from, std::int64_t* len) {
    for (int i = 0; i < n; ++i) len[i] = -1;
    __try {
        for (int i = 0; i < n; ++i) {
            const std::uintptr_t bypass = game::BypassFromId(ids[i]);
            if (bypass == 0 || !IsHiddenAnchorPtr(bypass)) continue;
            game::Pos q{};
            if (!game::SystemPositionById(game::BypassSystemId(bypass), &q)) continue;
            const std::int64_t dx = from.x - q.x, dy = from.y - q.y;
            len[i] = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

bool SafeCachedExits(std::uintptr_t tls, const ExitArray& a, const NoFleetExitEntry& e, int* removed) {
    __try {
        if (static_cast<int>(e.in.size()) != a.count || e.in.empty()) return false;
        if (std::memcmp(e.in.data(), a.data, static_cast<std::size_t>(a.count) * 4) != 0) return false;
        const int out = static_cast<int>(e.out.size());
        if (out > 0) std::memcpy(a.data, e.out.data(), static_cast<std::size_t>(out) * 4);
        *reinterpret_cast<int*>(tls + kTlsExitCount) = out;
        *removed = a.count - out;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Filters with `filter` (0 hyperspace, 1 country FTL) through the cache; returns the number of exits removed
// (-1 on error). Leaves the kept exits' anchor edge lengths for the edge cost (t_nofleet_lens).
template <class Fn>
int CachedNoFleetFilter(int filter, std::uintptr_t system, std::uintptr_t tls, const ExitArray& a, Fn&& compute) {
    const std::uint32_t system_id = game::SystemId(system);
    t_nofleet_lens.system = 0;
    NoFleetExitCache& c = t_nofleet_cache[filter];
    const std::uint64_t gen = game::GalaxyGeneration();
    if (c.gen != gen) {
        c.lists.clear();
        c.gen = gen;
    }
    NoFleetExitEntry& e = c.lists[system_id];
    int removed = 0;
    if (SafeCachedExits(tls, a, e, &removed)) {
        thread_local int hits = 0;
        if (++hits >= 4096) {
            g_nofleet_cache_hits.fetch_add(hits, std::memory_order_relaxed);
            hits = 0;
        }
        SetNoFleetLens(system, e);
        return removed;
    }
    thread_local int misses = 0;
    if (++misses >= 256) {
        g_nofleet_cache_misses.fetch_add(misses, std::memory_order_relaxed);
        misses = 0;
    }
    if (a.count > 4096) return compute();
    e.in.assign(a.data, a.data + a.count);  // the list the game gave (before the filter compacts it)
    removed = compute();
    if (removed < 0) {
        e.in.clear();
        e.out.clear();
        e.len.clear();
        return removed;
    }
    const int out = a.count - removed;
    e.out.assign(a.data, a.data + out);
    e.len.assign(static_cast<std::size_t>(out), -1);
    game::Pos from{};
    if (out > 0 && game::SystemPositionById(system_id, &from)) SafeExitLengths(e.out.data(), out, from, e.len.data());
    SetNoFleetLens(system, e);
    return removed;
}


void FilterExitsNoFleet(std::uintptr_t system) {
    const std::uintptr_t tls = game::ExeTlsBlock();
    ExitArray a{};
    if (tls == 0 || !SafeExitArray(tls, &a) || a.count <= 0) return;
    if (t_country_ctx.on && t_country_ctx.ftl && !t_conquest.on) {
        game::Pos from{};
        const std::uint32_t sid = game::SystemId(system);
        if (game::SystemPositionById(sid, &from)) {
            CachedNoFleetFilter(1, system, tls, a, [&] { return SafeCompactExitsCountryFtl(tls, a, from); });
            return;
        }
    }
    Rules rules[2] = {{Ftl::kHyper, 0, 0, 0}, {Ftl::kWormhole, 0, 0, 0}};
    int n = 1;
    game::Pos from{};
    const game::Pos* pfrom = nullptr;
    const CountryCtx ctx = t_country_ctx;
    if (t_conquest.on) {
        // conquest path of a warp / wormhole country: that country's FTL rules only
        t_from_system = game::SystemId(system);
        rules[0] = t_conquest.rules;
        if (game::SystemPositionById(t_from_system, &from)) pfrom = &from;
    } else if (ctx.on && ctx.wormhole) {
        t_from_system = game::SystemId(system);
        if (game::SystemPositionById(t_from_system, &from)) {
            pfrom = &from;
            rules[1].owner = ctx.id;
            rules[1].warp_range = ctx.wormhole_range;
            n = 2;
        }
    }
    // the plain hyperspace rule set (no conquest path, no own wormhole stations) through the result cache
    const bool plain = n == 1 && !t_conquest.on;
    if (!plain) t_nofleet_lens.system = 0;
    const int removed = plain ? CachedNoFleetFilter(0, system, tls, a,
                                                    [&] { return SafeCompactExitsNoFleet(tls, a, rules, n, pfrom); })
                              : SafeCompactExitsNoFleet(tls, a, rules, n, pfrom);
    if (removed > 0) {
        // counted per thread and added to the shared total in batches: a shared atomic on every call made the
        // worker threads fight over one cache line (this hook runs ~10^6 times per second)
        thread_local long long pending = 0;
        thread_local int pending_calls = 0;
        pending += removed;
        [[maybe_unused]] long long total = 0;
        if (++pending_calls >= 4096) {
            total = g_exits_removed_nofleet.fetch_add(pending, std::memory_order_relaxed);
            pending = 0;
            pending_calls = 0;
        }
        static std::atomic<int> logs{0};
    }
}

void AppendGeneratedExits(std::uintptr_t system, std::int64_t range, bool stations);  // Links by rules (below)
extern thread_local int t_gen_n;

void __fastcall HookBuildBypassExits(std::uintptr_t system) {
    {
        g_orig_build_exits(system);
    }
    // links longer than NEIGHBOR_DISTANCE are not stored (Links by rules): generated for the searches that can use them
    t_gen_n = 0;
    if (t_active.on) {
        const Rules& r = t_active.rules;
        if (r.ftl == Ftl::kWarp) AppendGeneratedExits(system, r.warp_range, false);
        else if (r.ftl == Ftl::kWormhole) AppendGeneratedExits(system, INT64_MAX, true);
    } else if (t_conquest.on) {
        const bool warp = t_conquest.rules.ftl == Ftl::kWarp;
        AppendGeneratedExits(system, warp ? t_conquest.rules.warp_range : INT64_MAX, !warp);
    } else if (t_country_ctx.on && t_country_ctx.wormhole && !t_country_ctx.ftl) {
        AppendGeneratedExits(system, t_country_ctx.wormhole_range, true);
    }
    if (!t_active.on) {
        FilterExitsNoFleet(system);
        if (g_bt_count.load(std::memory_order_relaxed) > 0) {
            const std::uintptr_t tls = game::ExeTlsBlock();
            if (tls != 0) {
                BypassTypeTriggerFilter(tls, game::SystemId(system), t_country_ctx.on ? t_country_ctx.id : 0xffffffffu, 0xffffffffu,
                                        nullptr);
            }
        }
        return;
    }
    const std::uintptr_t tls = game::ExeTlsBlock();
    ExitArray a{};
    if (tls == 0 || !SafeExitArray(tls, &a) || a.count <= 0) return;
    const Rules rules = t_active.rules;
    game::Pos from{};
    t_from_system = game::SystemId(system);
    const bool have_from = rules.ftl != Ftl::kHyper && game::SystemPositionById(t_from_system, &from);
    int out_of_range = 0;
    t_exit_times.system = system;
    t_exit_times.count = 0;
    int removed = -2;
    {
        if (rules.ftl == Ftl::kWarp) removed = FilterWarpExitsCached(system, tls, a, rules, &out_of_range);
        if (removed == -2) {
            removed = SafeCompactExits(tls, a, rules, have_from ? &from : nullptr, &out_of_range, &t_exit_times);
        }
    }
    if (rules.trap_system != 0xffffffffu && rules.trap_system == t_from_system) {
        const int trapped = SafeTrapFilter(tls, rules, &t_exit_times);
        if (trapped > 0) {
            g_trap_exits_removed.fetch_add(trapped, std::memory_order_relaxed);
            removed = (removed > 0 ? removed : 0) + trapped;
        }
    }
    if ((rules.trig_from != 0 || rules.trig_to != 0) && rules.ftl != Ftl::kHyper) {
        const int refused = JumpTriggerFilter(tls, rules, t_from_system, &t_exit_times);
        if (refused > 0) removed = (removed > 0 ? removed : 0) + refused;
    }
    if (g_bt_count.load(std::memory_order_relaxed) > 0) {
        const int refused = BypassTypeTriggerFilter(tls, t_from_system, rules.country_id, rules.fleet_id, &t_exit_times);
        if (refused > 0) removed = (removed > 0 ? removed : 0) + refused;
    }
    if (rules.ftl != Ftl::kHyper && t_search_params != 0) {
        const int refused = ExplorationFilter(tls, t_search_params, system, &t_exit_times);
        if (refused > 0) removed = (removed > 0 ? removed : 0) + refused;
    }
    if (removed > 0) {
        g_exits_removed.fetch_add(removed, std::memory_order_relaxed);
    } else if (removed < 0 && g_log_filter.fetch_add(1) < 20) {
        FTL_LOG("exits: exception while filtering (array left as is)");
    }
}

// ---- PathQueryParams::Init(out, fleet) -> out: FTL type in the cache key ----
using PathQueryParamsInitFn = std::uintptr_t*(__fastcall*)(std::uintptr_t* out, std::uintptr_t fleet);
PathQueryParamsInitFn g_orig_query_init = nullptr;

constexpr std::uintptr_t kQueryKindByte = 0x24;  // fleet kind, read only by PathCache::Get

// Returns the old kind byte, or -1 on error.
int SafeMixCacheKey(std::uintptr_t* out, std::uint8_t ftl) {
    __try {
        auto* kind = reinterpret_cast<std::uint8_t*>(reinterpret_cast<std::uintptr_t>(out) + kQueryKindByte);
        const int old = *kind;
        if (old < 32) *kind = static_cast<std::uint8_t>(old | (ftl << 5));
        return old;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

// ---- Path cache stamp for wormhole fleets ----
// The game's path cache key is (fleet kind byte, from, to, flags): no country, no station
// state. Wormhole paths depend on the owner's stations and range, so a wormhole query gets a
// 24-bit stamp (owner, range, station signature) kept in the unused key bytes +0x29..+0x2b
// of the cache entry: an entry with another stamp is not a hit (it is disabled and computed
// again). Stamp of a query: remembered per PathQueryParams object by the Init hook.
struct QueryStamp {
    std::uintptr_t params = 0;
    std::uint32_t stamp = 0;
};
thread_local QueryStamp t_query_stamps[8];
thread_local int t_query_stamp_next = 0;
thread_local std::uint32_t t_cache_stamp = 0;  // stamp of the PathCache::Get running on this thread
std::atomic<long long> g_cache_stale{0};
long long StationSignature();
std::int64_t WormholeRange(std::uint32_t country_id);

std::uint32_t WormholeStamp(std::uintptr_t fleet) {
    const std::uint32_t owner = game::FleetOwnerId(fleet);
    std::uint64_t h = 1469598103934665603ULL;
    for (std::uint64_t v : {static_cast<std::uint64_t>(owner), static_cast<std::uint64_t>(WormholeRange(owner)),
                            static_cast<std::uint64_t>(StationSignature()), OwnerStationRangeHash(owner)}) {
        h = (h ^ v) * 1099511628211ULL;
    }
    const std::uint32_t s = static_cast<std::uint32_t>((h ^ (h >> 29)) & 0xffffffu);
    return s != 0 ? s : 1;
}

// Warp fleets: the exact jump range (the 3 key bits hold only 6 range ranks; with more distinct
// ranges the biggest ones share rank 6 — the stamp keeps their cache entries apart).
std::uint32_t WarpStamp(std::int64_t warp_range) {
    std::uint64_t h = 1469598103934665603ULL;
    for (std::uint64_t v : {0x57415250ULL /* "WARP" */, static_cast<std::uint64_t>(warp_range)}) {
        h = (h ^ v) * 1099511628211ULL;
    }
    const std::uint32_t s = static_cast<std::uint32_t>((h ^ (h >> 29)) & 0xffffffu);
    return s != 0 ? s : 1;
}

std::uint32_t SafeReadStamp(std::uintptr_t entry) {
    __try {
        const auto* p = reinterpret_cast<const std::uint8_t*>(entry + 0x29);
        return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
               (static_cast<std::uint32_t>(p[2]) << 16);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeWriteStamp(std::uintptr_t entry, std::uint32_t stamp) {
    __try {
        auto* p = reinterpret_cast<std::uint8_t*>(entry + 0x29);
        p[0] = static_cast<std::uint8_t>(stamp);
        p[1] = static_cast<std::uint8_t>(stamp >> 8);
        p[2] = static_cast<std::uint8_t>(stamp >> 16);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void SafeDisableEntry(std::uintptr_t entry) {
    __try {
        *reinterpret_cast<std::uint32_t*>(entry + 0x2c) = 0xffffffffu;  // "from": never matches again
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

using CacheGetFn = std::uintptr_t(__fastcall*)(std::uintptr_t cache, std::uintptr_t params, std::uintptr_t from,
                                              std::uintptr_t to, std::uintptr_t a5, std::uintptr_t a6);
using CacheFindFn = std::uintptr_t(__fastcall*)(std::uintptr_t cache, std::uintptr_t key, std::uint8_t* found);
CacheGetFn g_orig_cache_get = nullptr;
CacheFindFn g_orig_cache_find = nullptr;

std::uintptr_t __fastcall HookCacheGet(std::uintptr_t cache, std::uintptr_t params, std::uintptr_t from,
                                       std::uintptr_t to, std::uintptr_t a5, std::uintptr_t a6) {
    std::uint32_t stamp = 0;
    for (const QueryStamp& q : t_query_stamps) {
        if (q.params == params && params != 0) stamp = q.stamp;
    }
    if (stamp == 0) return g_orig_cache_get(cache, params, from, to, a5, a6);
    const std::uint32_t saved = t_cache_stamp;
    t_cache_stamp = stamp;
    const std::uintptr_t entry = g_orig_cache_get(cache, params, from, to, a5, a6);
    t_cache_stamp = saved;
    if (entry != 0) SafeWriteStamp(entry, stamp);  // hit: same stamp; new entry: stamp it
    return entry;
}

std::uintptr_t __fastcall HookCacheFind(std::uintptr_t cache, std::uintptr_t key, std::uint8_t* found) {
    const std::uintptr_t entry = g_orig_cache_find(cache, key, found);
    const std::uint32_t stamp = t_cache_stamp;
    if (stamp == 0 || found == nullptr || *found == 0 || entry == 0 || entry == key) return entry;
    if (SafeReadStamp(entry) == stamp) return entry;
    SafeDisableEntry(entry);
    g_cache_stale.fetch_add(1, std::memory_order_relaxed);
    *found = 0;
    return key;
}

std::uintptr_t* __fastcall HookPathQueryParamsInit(std::uintptr_t* out, std::uintptr_t fleet) {
    std::uintptr_t* result = g_orig_query_init(out, fleet);
    if (out == nullptr || fleet == 0) return result;
    const types::FleetFtlInfo info = types::FleetFtl(fleet);
    const bool bypass_triggers = g_bt_count.load(std::memory_order_relaxed) > 0;
    if (info.type == Ftl::kWormhole || (info.type == Ftl::kWarp && info.ok) || bypass_triggers) {
        QueryStamp* q = nullptr;
        for (QueryStamp& e : t_query_stamps) {
            if (e.params == reinterpret_cast<std::uintptr_t>(out)) q = &e;  // the same params object again
        }
        if (q == nullptr) {
            q = &t_query_stamps[t_query_stamp_next];
            t_query_stamp_next = (t_query_stamp_next + 1) % 8;
        }
        q->params = reinterpret_cast<std::uintptr_t>(out);
        q->stamp = info.type == Ftl::kWormhole ? WormholeStamp(fleet)
                   : info.type == Ftl::kWarp   ? WarpStamp(info.jump ? -info.warp_range : info.warp_range)  // jump: other costs
                                               : 0x485950u;  // hyperspace (only with bypass type triggers)
        {
            // drive / bypass type jump triggers: the paths depend on the fleet (FROMFROM), its owner and the day
            const JumpTriggers jt = FleetJumpTriggers(fleet);
            if (jt.from != 0 || jt.to != 0 || bypass_triggers) {
                std::uint64_t h = (q->stamp * 1099511628211ULL) ^ jt.from ^ (jt.to << 7) ^ (SafeReadPtr(fleet + 0x30) & 0xffffffffu) ^
                                  (static_cast<std::uint64_t>(SafeGameDate()) << 32);
                h ^= h >> 29;
                q->stamp = static_cast<std::uint32_t>(h & 0xffffffu) ? static_cast<std::uint32_t>(h & 0xffffffu) : 1;
            }
        }
        // a trapped fleet (FTL inhibitor) has other paths than the free ones: own stamp
        std::uint32_t trap_system = 0xffffffffu, trap_to = 0xffffffffu;
        FleetTrap(fleet, &trap_system, &trap_to);
        if (trap_system != 0xffffffffu) {
            std::uint32_t h = (q->stamp ^ (trap_system * 0x9E3779B1u) ^ (trap_to * 0x85EBCA77u)) & 0xffffffu;
            q->stamp = h != 0 ? h : 1;
        }
    } else {
        for (QueryStamp& q : t_query_stamps) {
            if (q.params == reinterpret_cast<std::uintptr_t>(out)) q.params = 0;  // reused for another fleet
        }
    }
    if (info.cache_class == 0) return result;  // vanilla key
    // 3 high bits: 1 + drive index of the warp range (different ranges, different paths).
    const std::uint8_t cls = info.cache_class < 7 ? info.cache_class : 7;
    const int old = SafeMixCacheKey(out, cls);
    if ((old < 0 || old >= 32) && g_log_cache_key.fetch_add(1) < 20) {
        FTL_LOG("cache key: fleet %p kind byte %d not changed (%s)", reinterpret_cast<void*>(fleet), old,
                old < 0 ? "exception" : ">= 32");
    }
    return result;
}

}  // namespace
void AppendRefusal(std::uintptr_t tooltip, const char* key);  // localisation section (outside the anonymous namespace)
namespace {

// ---- CanTransferShip(fleet, ship, flag, mode, tooltip) -> bool ----
using CanTransferShipFn = bool(__fastcall*)(std::uintptr_t fleet, std::uintptr_t ship, char flag,
                                            int mode, std::uintptr_t tooltip);
CanTransferShipFn g_orig_can_transfer = nullptr;

thread_local bool t_allow_mixed = false;  // create_ship: a ship of another FTL type may join (split the next day)

bool __fastcall HookCanTransferShip(std::uintptr_t fleet, std::uintptr_t ship, char flag, int mode,
                                    std::uintptr_t tooltip) {
    const bool allowed = g_orig_can_transfer(fleet, ship, flag, mode, tooltip);
    if (fleet == 0 || ship == 0 || t_allow_mixed) return allowed;
    const auto ids = game::FleetShipIds(fleet);
    if (ids.empty()) return allowed;  // empty fleet accepts any ship
    const std::uintptr_t first = game::ShipFromId(ids[0]);
    if (first == 0 || first == ship) return allowed;
    const Ftl a = types::ShipFtlType(ship);
    const Ftl b = types::ShipFtlType(first);
    if (a == b && types::ShipIsJump(ship) == types::ShipIsJump(first)) return allowed;
    // the vanilla key for mixed FTL types (vanilla writes it only for hyperlane / no-hyperlane ships)
    if (tooltip != 0 && allowed) AppendRefusal(tooltip, "SHIP_TRANSFER_DIFFERENT_FTL");
    if (!allowed) return false;
    return false;
}

// ---- MergeFleetsCommand::IsValid(cmd, tooltip) -> bool ----
// The "Merge" button / AI merge: the command holds fleet ids (cmd + 0x30, count
// + 0x3c). Executing it gives every other fleet a merge order, which then fails
// ship by ship (CanTransferShip) — the leader jumps back and forth. So fleets with
// different FTL types are refused here, before anything happens.
using MergeIsValidFn = bool(__fastcall*)(std::uintptr_t cmd, std::uintptr_t tooltip);
MergeIsValidFn g_orig_merge_valid = nullptr;

int SafeCommandFleetIds(std::uintptr_t cmd, std::uint32_t* out, int max) {
    __try {
        const int count = *reinterpret_cast<const int*>(cmd + 0x3c);
        if (count <= 0) return 0;
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(cmd + 0x30);
        const int n = count < max ? count : max;
        for (int i = 0; i < n; ++i) out[i] = ids[i];
        return n;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

bool __fastcall HookMergeIsValid(std::uintptr_t cmd, std::uintptr_t tooltip) {
    const bool valid = g_orig_merge_valid(cmd, tooltip);
    if (!valid || cmd == 0) return valid;
    std::uint32_t ids[64];
    const int n = SafeCommandFleetIds(cmd, ids, 64);
    bool have = false;
    Ftl first = Ftl::kHyper;
    bool first_jump = false;
    for (int i = 0; i < n; ++i) {
        const types::FleetFtlInfo info = types::FleetFtl(game::FleetFromId(ids[i]));
        if (!info.ok) continue;
        const Ftl t = info.type;
        if (!have) {
            have = true;
            first = t;
            first_jump = info.jump;
        } else if (t != first || info.jump != first_jump) {
            if (tooltip != 0) AppendRefusal(tooltip, "SHIP_TRANSFER_DIFFERENT_FTL");
            return false;
        }
    }
    return valid;
}


// ---- Mixed FTL fleets (user request 2026-12-09) ----
// 1) Split: every day (GameState::DailyUpdate 0x1402f9ac0, main thread, fleets in table order: deterministic) a fleet
//    whose ships have different FTL types (type + jump drive) gives the ships of another type than its first ship to a
//    new fleet: MoveShipsToFleetCommand (the fleet view's "split", ctor 0x140b5afe0(cmd, country = fleet + 0x448,
//    vector<u32> ships, target 0 = new fleet, select mode 2 = none); vt + 0x40 IsValid, + 0x48 Execute, + 0 dtor)
//    executed directly in the simulation (not posted: every client runs the same daily code). Fleets in FTL
//    (+0x690 == 4) or refused by IsValid are retried the next day. Several other types: split again the next day.
// 2) create_ship (0x14186cfd0) checks CanTransferShip first; a refusal left the ship without a fleet ("cannot add ship
//    to fleet"): during create_ship our FTL refusal is off (the fleet is split the next day).
// 3) Fleet manager: AvailableDesigns::Fill (0x141603510; template = arg 3) -> AppendAvailableDesigns (0x1416030b0,
//    {begin,end} of design ids): ids of designs of another FTL type than the template's are left out;
//    AddDesignToFleetTemplateCommand::IsValid (0x141ee3270; +0x20 template id, +0x28 DesignRef, +0x554 stage) refuses
//    them (AI, multiplayer). Template: entries +0x28 (0x560 each, count +0x34): +0x20 DesignRef, +0x54c stage.
struct FtlKey {
    Ftl type = Ftl::kHyper;
    bool jump = false;
    bool operator==(const FtlKey& o) const { return type == o.type && jump == o.jump; }
    bool operator!=(const FtlKey& o) const { return !(*this == o); }
};

FtlKey ShipKey(std::uintptr_t ship) { return FtlKey{types::ShipFtlType(ship), types::ShipIsJump(ship)}; }

FtlKey DesignKey(std::uintptr_t design, int stage) {
    std::uintptr_t templates[32];
    const int n = game::DesignRequiredTemplates(design, stage, templates, 32);
    FtlKey k;
    types::TemplatesFtl(templates, n, &k.type, &k.jump);
    return k;
}

std::uintptr_t g_design_table_var = 0, g_template_table_var = 0;

// FTL type of a fleet template: its first design; false if empty.
bool TemplateKey(std::uintptr_t tmpl, FtlKey* key) {
    if (tmpl == 0) return false;
    const std::uintptr_t entries = SafeReadPtr(tmpl + 0x28);
    const int n = static_cast<int>(SafeReadPtr(tmpl + 0x34) & 0xffffffffu);
    for (int i = 0; i < n && i < 256 && entries != 0; ++i) {
        const std::uintptr_t e = entries + static_cast<std::uintptr_t>(i) * 0x560;
        const std::uintptr_t design = game::DesignOfRef(e + 0x20);
        if (design == 0) continue;
        *key = DesignKey(design, static_cast<int>(SafeReadPtr(e + 0x54c) & 0xffffffffu));
        return true;
    }
    return false;
}

// -- split --
using MoveShipsCtorFn = void(__fastcall*)(void* cmd, std::uint32_t country, const void* ships, std::uintptr_t target, int mode);
MoveShipsCtorFn g_move_ships_ctor = nullptr;
struct U32Vector {
    const std::uint32_t* begin;
    const std::uint32_t* end;
    const std::uint32_t* cap;
};
std::atomic<long long> g_fleets_split{0};

bool SafeRunMoveShips(std::uint32_t country, const std::uint32_t* ids, int n) {
    void* mem = _aligned_malloc(0x100, 16);
    if (mem == nullptr) return false;
    std::memset(mem, 0, 0x100);
    bool done = false;
    __try {
        const U32Vector v{ids, ids + n, ids + n};
        g_move_ships_ctor(mem, country, &v, 0, 2);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(mem);
        using IsValidFn = bool(__fastcall*)(void*, std::uintptr_t);
        using ExecFn = void(__fastcall*)(void*);
        using DtorFn = void(__fastcall*)(void*, int);
        if (reinterpret_cast<IsValidFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0x40))(mem, 0)) {
            reinterpret_cast<ExecFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0x48))(mem);
            done = true;
        }
        reinterpret_cast<DtorFn>(*reinterpret_cast<const std::uintptr_t*>(vt))(mem, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("mixed fleets: exception while splitting a fleet");
    }
    _aligned_free(mem);
    return done;
}

// Upgrade orders (trigger is_upgrading, evaluate 0x141b60cf0): the fleet's current order (fleet + 0x2c8) has type
// (+ 0x18) 0x2fc2 or 0x3a9c (read from the trigger's code). A fleet on its way to or at the starbase for an upgrade is
// not split: its ships are upgraded one by one and are mixed meanwhile (user report 2026-12-12: the split took the
// upgraded ships away and the upgrade stopped).
std::uint32_t g_upgrade_order_off = 0;
int g_upgrade_order_a = -1, g_upgrade_order_b = -1;
std::atomic<long long> g_split_skipped_upgrade{0};

bool FleetIsUpgrading(std::uintptr_t fleet) {
    if (g_upgrade_order_off == 0) return false;
    const std::uintptr_t order = SafeReadPtr(fleet + g_upgrade_order_off);
    if (order == 0) return false;
    const int type = static_cast<int>(SafeReadPtr(order + 0x18) & 0xffffffffu);
    return type == g_upgrade_order_a || type == g_upgrade_order_b;
}

void SplitMixedFleets() {
    if (g_move_ships_ctor == nullptr) return;
    const std::uintptr_t table = game::FleetTableVar();
    const std::uint32_t slots = game::TableSlots(table);
    std::vector<std::uint32_t> other;
    for (std::uint32_t i = 0; i < slots; ++i) {
        const std::uintptr_t fleet = game::TableSlot(table, i);
        if (fleet == 0 || !IsFleetObject(fleet)) continue;
        const auto ids = game::FleetShipIds(fleet);
        if (ids.size() < 2) continue;
        const std::uintptr_t first = game::ShipFromId(ids[0]);
        if (first == 0) continue;
        const FtlKey k0 = ShipKey(first);
        other.clear();
        for (std::size_t j = 1; j < ids.size(); ++j) {
            const std::uintptr_t s = game::ShipFromId(ids[j]);
            if (s != 0 && ShipKey(s) != k0) other.push_back(ids[j]);
        }
        if (other.empty()) continue;
        if ((SafeReadPtr(fleet + 0x690) & 0xffffffffu) == 4) continue;  // in FTL: next day
        if (FleetIsUpgrading(fleet)) {  // upgrade: after it
            g_split_skipped_upgrade.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        const auto country = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x448) & 0xffffffffu);
        const bool ok = SafeRunMoveShips(country, other.data(), static_cast<int>(other.size()));
        if (ok) g_fleets_split.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<int> logs{0};
    }
}

using DailyUpdateFn = void(__fastcall*)(std::uintptr_t gs);
DailyUpdateFn g_orig_daily_update = nullptr;
std::atomic<long long> g_day_counter{0};  // game days passed since the start of the process (DailyUpdate)

void __fastcall HookDailyUpdate(std::uintptr_t gs) {
    g_orig_daily_update(gs);
    g_day_counter.fetch_add(1, std::memory_order_relaxed);
    SplitMixedFleets();
}

// ---- Automated fleet orders (auto explore, automated construction ships): fewer failed retries ----
// AutoOrder::PickTarget (4.6.2 0x140e10e30(order, fleet)) runs while the order has no target: it lists
// candidate systems (0x140e116c0) and searches a path to each (tens of searches, each ~2 ms on the warp
// anchor graph). An idle automated ship with nothing to do repeats this every day. When a pick found
// nothing (order target +0x08: vt+0x38 = valid), the next picks of the same fleet at the same position
// are skipped for kAutoOrderRetryDays (all FTL types); a found target, a move or a new day past the
// pause runs the game's pick as usual.
constexpr long long kAutoOrderRetryDays = 10;
using AutoPickFn = void(__fastcall*)(std::uintptr_t order, std::uintptr_t fleet);
AutoPickFn g_orig_auto_pick = nullptr;
struct AutoPickFail {
    long long day;
    std::int64_t x, y;
    std::uint32_t space;
};
SRWLOCK g_auto_pick_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, AutoPickFail> g_auto_pick_fail;
std::atomic<long long> g_auto_pick_runs{0}, g_auto_pick_skips{0};

bool SafeOrderHasTarget(std::uintptr_t order) {
    __try {
        const auto target = *reinterpret_cast<std::uintptr_t*>(order + 0x08);
        if (target == 0) return false;
        using ValidFn = bool(__fastcall*)(std::uintptr_t);
        const auto vt = *reinterpret_cast<std::uintptr_t*>(target);
        return reinterpret_cast<ValidFn>(*reinterpret_cast<std::uintptr_t*>(vt + 0x38))(target);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return true;  // unknown: do not pause
    }
}

void __fastcall HookAutoPick(std::uintptr_t order, std::uintptr_t fleet) {
    const std::uintptr_t pos = fleet + 0x510 + 0x78;  // movement object -> coordinate
    const auto x = static_cast<std::int64_t>(SafeReadPtr(pos + 0x08));
    const auto y = static_cast<std::int64_t>(SafeReadPtr(pos + 0x10));
    const auto space = static_cast<std::uint32_t>(SafeReadPtr(pos + 0x20) & 0xffffffffu);
    const long long day = g_day_counter.load(std::memory_order_relaxed);
    AcquireSRWLockShared(&g_auto_pick_lock);
    const auto it = g_auto_pick_fail.find(fleet);
    const bool skip = it != g_auto_pick_fail.end() && it->second.x == x && it->second.y == y &&
                      it->second.space == space && day - it->second.day < kAutoOrderRetryDays;
    ReleaseSRWLockShared(&g_auto_pick_lock);
    if (skip) {
        g_auto_pick_skips.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_auto_pick_runs.fetch_add(1, std::memory_order_relaxed);
    g_orig_auto_pick(order, fleet);
    const bool found = SafeOrderHasTarget(order);
    AcquireSRWLockExclusive(&g_auto_pick_lock);
    if (found) {
        g_auto_pick_fail.erase(fleet);
    } else {
        if (g_auto_pick_fail.size() > 20000) g_auto_pick_fail.clear();
        g_auto_pick_fail[fleet] = AutoPickFail{day, x, y, space};
    }
    ReleaseSRWLockExclusive(&g_auto_pick_lock);
}

using Passthrough6Fn = std::uintptr_t(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                                   std::uintptr_t, std::uintptr_t);
Passthrough6Fn g_orig_create_ship = nullptr;
std::uintptr_t __fastcall HookCreateShip(std::uintptr_t a, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d, std::uintptr_t e,
                                         std::uintptr_t f) {
    const bool saved = t_allow_mixed;
    t_allow_mixed = true;
    const std::uintptr_t r = g_orig_create_ship(a, b, c, d, e, f);
    t_allow_mixed = saved;
    return r;
}

// -- fleet manager --
thread_local std::uintptr_t t_fm_template = 0;
Passthrough6Fn g_orig_fm_fill = nullptr;
Passthrough6Fn g_orig_fm_append = nullptr;

std::uintptr_t __fastcall HookFmFill(std::uintptr_t list, std::uintptr_t country, std::uintptr_t tmpl, std::uintptr_t window,
                                     std::uintptr_t grid, std::uintptr_t f) {
    const std::uintptr_t saved = t_fm_template;
    t_fm_template = tmpl;
    const std::uintptr_t r = g_orig_fm_fill(list, country, tmpl, window, grid, f);
    t_fm_template = saved;
    return r;
}

std::uintptr_t __fastcall HookFmAppend(std::uintptr_t range, std::uintptr_t country, std::uintptr_t out, std::uintptr_t d,
                                       std::uintptr_t e, std::uintptr_t f) {
    FtlKey key;
    if (t_fm_template == 0 || range == 0 || g_design_table_var == 0 || !TemplateKey(t_fm_template, &key)) {
        return g_orig_fm_append(range, country, out, d, e, f);
    }
    const auto* b = reinterpret_cast<const std::uint32_t*>(SafeReadPtr(range));
    const auto* en = reinterpret_cast<const std::uint32_t*>(SafeReadPtr(range + 8));
    std::vector<std::uint32_t> kept;
    const std::ptrdiff_t n = (b != nullptr && en != nullptr && en >= b) ? en - b : 0;
    int removed = 0;
    for (std::ptrdiff_t i = 0; i < n && i < 100000; ++i) {
        const auto id = static_cast<std::uint32_t>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(b + i)) & 0xffffffffu);
        const std::uintptr_t design = game::ObjectFromTable(g_design_table_var, id, 0x10);
        {
            static std::atomic<int> diag{0};
            if (diag.fetch_add(1, std::memory_order_relaxed) < 40) {
                std::uintptr_t tl[32];
                const int nt = design ? game::DesignRequiredTemplates(design, 0, tl, 32) : -1;
                const FtlKey dk = design ? DesignKey(design, 0) : FtlKey{};
            }
        }
        if (design != 0 && DesignKey(design, 0) != key) {
            ++removed;
            continue;
        }
        kept.push_back(id);
    }
    const U32Vector v{kept.data(), kept.data() + kept.size(), kept.data() + kept.size()};
    return g_orig_fm_append(reinterpret_cast<std::uintptr_t>(&v), country, out, d, e, f);
}

using CmdIsValidFn = bool(__fastcall*)(std::uintptr_t cmd, std::uintptr_t tooltip);
CmdIsValidFn g_orig_add_design_valid = nullptr;
bool __fastcall HookAddDesignValid(std::uintptr_t cmd, std::uintptr_t tooltip) {
    const bool valid = g_orig_add_design_valid(cmd, tooltip);
    if (!valid || cmd == 0 || g_template_table_var == 0) return valid;
    const std::uintptr_t tmpl =
        game::ObjectFromTable(g_template_table_var, static_cast<std::uint32_t>(SafeReadPtr(cmd + 0x20) & 0xffffffffu), 0x08);
    FtlKey key;
    if (!TemplateKey(tmpl, &key)) return valid;  // empty template: any design
    const std::uintptr_t design = game::DesignOfRef(cmd + 0x28);
    if (design == 0) return valid;
    if (DesignKey(design, static_cast<int>(SafeReadPtr(cmd + 0x554) & 0xffffffffu)) == key) return valid;
    if (tooltip != 0) AppendRefusal(tooltip, "SHIP_TRANSFER_DIFFERENT_FTL");
    return false;
}

// ---- TickTransit(movement): warp flight time ----
// Vanilla phase 4 ("in transit") teleports a fleet on a bypass step to the target
// system at once; only hyperlane steps fly. For a step through one of our warp
// nodes the fleet instead flies in a straight line to the target system, like a
// hyperlane step, at warp speed = hyperlane speed x 0.35 (1.9:
// WARP_INTERSTELLAR_TRAVEL_SPEED 0.35 vs HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED 1.0).
// Movement object layout: the author's research notes.
using TickTransitFn = void(__fastcall*)(std::uintptr_t move);
TickTransitFn g_orig_tick_transit = nullptr;
// GetFleetHyperlaneSpeed(out, fleet) -> out (fixed point per micro update)
using FleetSpeedFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t fleet);
FleetSpeedFn g_fleet_speed = nullptr;
// MoveToward(from, out, to, max_step, 0, 0) -> out (coordinate objects)
using MoveTowardFn = std::uintptr_t(__fastcall*)(std::uintptr_t from, std::uintptr_t out,
                                                 std::uintptr_t to, std::int64_t step, char, char);
MoveTowardFn g_move_toward = nullptr;
// ExitTransit(movement, current step copy)
using ExitTransitFn = void(__fastcall*)(std::uintptr_t move, std::uintptr_t step_copy);
ExitTransitFn g_exit_transit = nullptr;

constexpr std::uintptr_t kFleetMove = 0x510;      // fleet -> movement object
constexpr std::uintptr_t kMoveFleet = 0x08;       // fleet*
constexpr std::uintptr_t kMovePos = 0x78;         // coordinate object (+8 x, +0x10 y, +0x18 z, +0x20 space)
constexpr std::uintptr_t kMoveStepCopy = 0xa0;    // copy of the current step
constexpr std::uintptr_t kMoveStepMethod = 0xd8;  // = step copy + 0x38: 0 hyperlane, 1 bypass
constexpr std::uintptr_t kMoveStep = 0x100;       // current step*
constexpr std::uintptr_t kMoveStepCount = 0x10c;
constexpr std::uintptr_t kMovePhase = 0x180;
constexpr std::uintptr_t kStepTargetSpace = 0x20; // system id of the target coordinate
// The step copy written by EnterTransit (movement + 0xa0 + x = transit info + x):
// +0x38 method, +0x3c entry bypass id, +0x40 exit bypass id.
constexpr std::uintptr_t kMoveEntryBypass = 0xdc;
constexpr std::uintptr_t kMoveExitBypass = 0xe0;

std::atomic<long long> g_flight_ticks{0};

struct Coord {  // game coordinate object (0x28 bytes); vtable slot unused here
    std::uintptr_t vtbl;
    std::int64_t x;
    std::int64_t y;
    std::int64_t z;
    std::uint32_t space;
    std::uint8_t b24;
    std::uint8_t b25;
    std::uint8_t pad[2];
};
static_assert(sizeof(Coord) == 0x28, "coordinate layout");








// Returns the step pointer if this movement is in phase 4 on a step through one
// of our warp nodes, else 0.
std::uintptr_t SafeWarpFlightStep(std::uintptr_t move) {
    __try {
        const int phase = *reinterpret_cast<const int*>(move + kMovePhase);
        if (phase != 4) return 0;
        if (*reinterpret_cast<const int*>(move + kMoveStepCount) == 0) return 0;
        const int method = *reinterpret_cast<const int*>(move + kMoveStepMethod);
        const auto step = *reinterpret_cast<const std::uintptr_t*>(move + kMoveStep);
        if (step == 0) return 0;
        const std::uint32_t entry = *reinterpret_cast<const std::uint32_t*>(move + kMoveEntryBypass);
        [[maybe_unused]] const std::uint32_t exit = *reinterpret_cast<const std::uint32_t*>(move + kMoveExitBypass);
        if (method != 1) {
            return 0;
        }
        const std::uintptr_t bypass = game::BypassFromId(entry);
        const types::BypassClass cls =
            bypass ? types::ClassifyBypassType(game::BypassType(bypass)) : types::BypassClass::kVanilla;
        const bool flies = types::IsWarpFlight(cls) && types::BypassFlight(game::BypassType(bypass));
        return flies ? step : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// One micro update of warp flight. Returns false if something could not be read
// (then the vanilla tick runs instead).
bool SafeWarpFlightTick(std::uintptr_t move, std::uintptr_t step) {
    __try {
        const auto fleet = *reinterpret_cast<const std::uintptr_t*>(move + kMoveFleet);
        std::int64_t speed = 0;
        g_fleet_speed(&speed, fleet);
        if (speed <= 0 || speed == 0xffffffff) return false;
        std::int64_t warp_speed = FleetWarpSpeed(fleet);
        {
            const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(move + kMoveEntryBypass));
            if (entry != 0) warp_speed = warp_speed * types::BypassSpeedMult(game::BypassType(entry)) / types::kFixedOne;
        }
        if (warp_speed <= 0) return false;

        // Target: coordinate of the target system (as vanilla phase 4 does); if the
        // step has no target system, the step's own coordinate.
        const std::uint32_t space = *reinterpret_cast<const std::uint32_t*>(step + kStepTargetSpace);
        std::uintptr_t target = step;  // step + 8.. is a coordinate without vtable use
        if (space != 0xffffffffu) {
            const std::uintptr_t system = game::SystemFromId(space);
            if (system == 0) return false;
            target = game::SystemCoordinate(system);
            if (target == 0) return false;
        }

        Coord next{};
        g_move_toward(move + kMovePos, reinterpret_cast<std::uintptr_t>(&next), target, warp_speed, 0, 0);
        auto* pos = reinterpret_cast<Coord*>(move + kMovePos);
        pos->x = next.x;
        pos->y = next.y;
        pos->z = next.z;
        pos->space = next.space;
        pos->b24 = next.b24;
        pos->b25 = next.b25;

        const auto* t = reinterpret_cast<const Coord*>(target);
        const bool arrived = pos->space == t->space && pos->x == t->x && pos->y == t->y;
        if (arrived) g_exit_transit(move, move + kMoveStepCopy);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Jump drive fleets without ftl_overhaul_speed: no flight through space (instant transit, as 1.9 jump drives).
bool InstantJump(const types::FleetFtlInfo& info) { return info.jump && !info.jump_flies; }

bool MoveFleetIsJump(std::uintptr_t move) {
    const std::uintptr_t fleet = SafeReadPtr(move + kMoveFleet);
    return IsFleetObject(fleet) && InstantJump(types::FleetFtl(fleet));
}

bool SegmentFleetIsJump(std::uintptr_t seg) {
    const std::uintptr_t fleet = game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x34) & 0xffffffffu));
    return fleet != 0 && InstantJump(types::FleetFtl(fleet));
}

void __fastcall HookTickTransit(std::uintptr_t move) {
    std::uintptr_t step = move ? SafeWarpFlightStep(move) : 0;
    if (step != 0 && MoveFleetIsJump(move)) step = 0;  // vanilla bypass transit: instant
    if (step != 0 && SafeWarpFlightTick(move, step)) {
        g_flight_ticks.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_orig_tick_transit(move);
}

std::int64_t SafeFleetSpeed(std::uintptr_t fleet) {
    __try {
        std::int64_t speed = 0;
        g_fleet_speed(&speed, fleet);
        return speed;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

}  // namespace

namespace {

std::int64_t FleetWarpSpeed(std::uintptr_t fleet) {
    if (fleet == 0) return 0;
    const types::FleetFtlInfo info = types::FleetFtl(fleet);
    return info.type == Ftl::kWarp ? info.warp_speed : 0;
}

// ---- GetSegmentTravelTime(segment, out) -> out: ETA of one path segment ----
// Segment: +0x08 coordinate "from" (space +0x28; if != -1 the system's coordinate
// is used), +0x30 target system id, +0x34 fleet id, +0x38 method (1 = bypass),
// +0x3c entry bypass id. Vanilla bypass segments have length 0 -> ETA 0.
using SegmentTimeFn = std::int64_t*(__fastcall*)(std::uintptr_t seg, std::int64_t* out);
SegmentTimeFn g_orig_segment_time = nullptr;

// Is this segment a jump through our warp bypasses? Method 1 (bypass) with a warp
// entry, or method 0 with warp entry AND exit: the ETA of the remaining path builds its
// segments with method 0 and the bypass pair found between the systems.
// Returns kWarpNode / kWarpOwnRange for such a jump, kVanilla otherwise.
types::BypassClass SegmentWarpClass(std::uintptr_t seg) {
    const int method = *reinterpret_cast<const int*>(seg + 0x38);
    const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x3c));
    const types::BypassClass cls =
        entry ? types::ClassifyBypassType(game::BypassType(entry)) : types::BypassClass::kVanilla;
    if (!types::IsWarpFlight(cls)) return types::BypassClass::kVanilla;
    if (method == 1) return cls;
    if (method != 0) return types::BypassClass::kVanilla;
    const std::uintptr_t exit = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x40));
    return exit != 0 && types::ClassifyBypassType(game::BypassType(exit)) == cls ? cls : types::BypassClass::kVanilla;
}

// windup / winddown by distance (not ftl_overhaul_windup = script)
bool SegmentIsWarpJump(std::uintptr_t seg) {
    if (!types::IsWarpFlight(SegmentWarpClass(seg))) return false;
    const std::uintptr_t entry = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x3c) & 0xffffffffu));
    return entry != 0 && !types::BypassScriptWindup(game::BypassType(entry));
}

// ftl_overhaul_speed of the segment's entry bypass type (fixed point)
std::int64_t SegmentSpeedMult(std::uintptr_t seg) {
    const std::uintptr_t entry = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x3c) & 0xffffffffu));
    return entry != 0 ? types::BypassSpeedMult(game::BypassType(entry)) : types::kFixedOne;
}

std::int64_t SafeWarpSegmentTime(std::uintptr_t seg) {
    __try {
        if (!types::IsWarpFlight(SegmentWarpClass(seg))) return -1;
        {
            const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x3c));
            if (entry == 0 || !types::BypassFlight(game::BypassType(entry))) return -1;  // instant: vanilla
        }
        const std::uintptr_t fleet = game::FleetFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x34));
        const std::int64_t warp_speed = FleetWarpSpeed(fleet) * SegmentSpeedMult(seg) / types::kFixedOne;
        if (warp_speed <= 0) return -1;
        const std::uint32_t from_space = *reinterpret_cast<const std::uint32_t*>(seg + 0x28);
        std::uintptr_t from = seg + 0x08;  // coordinate object at seg + 0x08 (x +0x10, y +0x18)
        if (from_space != 0xffffffffu) {
            from = game::SystemCoordinate(game::SystemFromId(from_space));
        }
        const std::uintptr_t to =
            game::SystemCoordinate(game::SystemFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x30)));
        if (from == 0 || to == 0) return -1;
        const std::int64_t dx = *reinterpret_cast<const std::int64_t*>(to + 8) -
                                *reinterpret_cast<const std::int64_t*>(from + 8);
        const std::int64_t dy = *reinterpret_cast<const std::int64_t*>(to + 0x10) -
                                *reinterpret_cast<const std::int64_t*>(from + 0x10);
        return WarpTravelTime(dx, dy, warp_speed);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

std::int64_t* __fastcall HookSegmentTime(std::uintptr_t seg, std::int64_t* out) {
    std::int64_t* r = g_orig_segment_time(seg, out);
    if (seg == 0 || out == nullptr) return r;
    const std::int64_t t = SegmentFleetIsJump(seg) ? -1 : SafeWarpSegmentTime(seg);
    if (t >= 0) {
        // Method 1: vanilla time is 0 (bypass) -> add; method 0: vanilla computed a
        // hyperlane flight -> replace it.
        *out = t;
    }
    return r;
}

// ---- EstimatePathStepTime(out, system, ?, edge) -> out: cost of one search edge ----
// edge >= system + 0x65c (hyperlane count) -> bypass exit (TLS exit array index
// edge - count). For warp fleets add the flight time to the exit's system.
using StepTimeFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t system,
                                               std::uintptr_t x, int edge);
StepTimeFn g_orig_step_time = nullptr;

// Exit bypass id at index i of the current TLS exit array; 0xffffffff if out of range.
std::uint32_t SafeTlsExitId(int i) {
    __try {
        const std::uintptr_t tls = game::ExeTlsBlock();
        if (tls == 0 || i < 0 || i >= *reinterpret_cast<const int*>(tls + kTlsExitCount)) return 0xffffffffu;
        return (*reinterpret_cast<const std::uint32_t* const*>(tls + kTlsExitData))[i];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffffffffu;
    }
}


std::int64_t SafeWarpEdgeTime(std::uintptr_t system, int edge, const Rules& rules) {
    __try {
        const int hyper = *reinterpret_cast<const int*>(system + 0x65c);
        if (edge < hyper) return -1;
        const std::uintptr_t tls = game::ExeTlsBlock();
        if (tls == 0) return -1;
        const int count = *reinterpret_cast<const int*>(tls + kTlsExitCount);
        const int i = edge - hyper;
        if (i >= count) return -1;
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(tls + kTlsExitData);
        const std::uintptr_t bypass = game::BypassFromId(ids[i]);
        const types::BypassClass cls =
            bypass ? types::ClassifyBypassType(game::BypassType(bypass)) : types::BypassClass::kVanilla;
        if (!types::IsWarpFlight(cls)) return -1;
        game::Pos a{}, b{};
        if (!game::SystemPositionById(game::SystemId(system), &a) ||
            !game::SystemPositionById(game::BypassSystemId(bypass), &b)) {
            return -1;
        }
        const std::int64_t dx = b.x - a.x;
        const std::int64_t dy = b.y - a.y;
        return EdgeTime(static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx + dy * dy))),
                        game::BypassType(bypass), rules);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

// Warp-node exit at edge `edge` of `system` (current TLS exit array) and its distance from
// the system; false if the edge is not such an exit.
bool SafeWarpEdgeDistance(std::uintptr_t system, int edge, std::int64_t* dist, std::uint32_t* id) {
    __try {
        const int hyper = *reinterpret_cast<const int*>(system + 0x65c);
        if (edge < hyper) return false;
        const std::uintptr_t tls = game::ExeTlsBlock();
        if (tls == 0) return false;
        const int i = edge - hyper;
        if (i >= *reinterpret_cast<const int*>(tls + kTlsExitCount)) return false;
        *id = (*reinterpret_cast<const std::uint32_t* const*>(tls + kTlsExitData))[i];
        const std::uintptr_t bypass = game::BypassFromId(*id);
        if (bypass == 0 || types::ClassifyBypassType(game::BypassType(bypass)) != types::BypassClass::kWarpNode) {
            return false;
        }
        game::Pos a{}, b{};
        if (!game::SystemPositionById(game::SystemId(system), &a) ||
            !game::SystemPositionById(game::BypassSystemId(bypass), &b)) {
            return false;
        }
        const std::int64_t dx = b.x - a.x, dy = b.y - a.y;
        *dist = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx + dy * dy)));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::atomic<long long> g_edges_over{0};
constexpr std::int64_t kForbiddenEdgeCost = 1000000000000000LL;  // far above any real path

// ---- Anchor edge cost in searches without a fleet (inside HookStepTime = EdgeCost 0x140850490) ----
// Hyperlane: base (DAT_143389728) + 100000 + lane length x 100000 / divisor (DAT_143389710); bypass: (windup
// + winddown of its type + 1) x 100000. A hidden warp anchor edge costs like a hyperlane of the same length
// (straight distance between the systems) in every search that reaches it, whoever searches: the cost is a
// property of the edge; who may use the edge is decided by the exits and the edge filters.
std::uintptr_t g_edge_cost_base_var = 0;     // DAT_143389728
std::uintptr_t g_edge_cost_divisor_var = 0;  // DAT_143389710

// Cost of an anchor edge of length `len` (fixed point map units): the hyperlane formula of EdgeCost.
std::int64_t AnchorCostFromLength(std::int64_t len) {
    const std::int64_t base = *reinterpret_cast<const std::int64_t*>(g_edge_cost_base_var) + 100000;
    const std::int64_t div = *reinterpret_cast<const std::int64_t*>(g_edge_cost_divisor_var);
    if (div == 0) return base + 0xffffffffLL;
    if (div < 10000000000LL) return base + len * 100000 / div;
    return base + len / (div / 100000 != 0 ? div / 100000 : 1);
}

bool SafeAnchorEdgeCost(std::uintptr_t system, int edge, std::int64_t* cost) {
    __try {
        const int lanes = *reinterpret_cast<const int*>(system + 0x65c);
        if (edge < lanes) return false;
        const std::uintptr_t tls = game::ExeTlsBlock();
        ExitArray a{};
        if (tls == 0 || !SafeExitArray(tls, &a) || edge - lanes >= a.count || a.data == nullptr) return false;
        const std::uintptr_t bypass = game::BypassFromId(a.data[edge - lanes]);
        if (bypass == 0 || !IsHiddenAnchorPtr(bypass)) return false;
        game::Pos p{}, q{};
        if (!game::SystemPositionById(game::SystemId(system), &p) || !game::SystemPositionById(game::BypassSystemId(bypass), &q)) {
            return false;
        }
        const std::int64_t dx = p.x - q.x, dy = p.y - q.y;
        const auto len = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
        *cost = AnchorCostFromLength(len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ---- Edge costs by the fleet (unification 2026-12-14) ----
// Every edge = windup + transit + winddown of the fleet on that kind of edge:
// - hyperlane of a hyperdrive fleet: the vanilla EdgeCost takes HYPERLANE_WINDUP (no modifiers, no winddown) and the
//   define speed; the fleet's real values: windup = HYPERLANE_WINDUP x (1 + fleet modifier 0x58), winddown =
//   HYPERLANE_WINDDOWN x (1 + modifier 0x59) (Movement windup 0x140f4f920 / winddown 0x140f50000, modifier getter
//   0x140f4df60(out, fleet, index, tooltip)), transit = lane length / the fleet's hyperlane speed (0x140f4e540);
// - warp / jump drive: HookStepTime below (distance windup + flight + winddown);
// - wormhole fleet through an anchor / a station: + the opening time of the wormhole by this fleet (capacity
//   WORMHOLE_BASE_CAPACITY + fleet size, x WORMHOLE_FOREIGN_CAPACITY_MULT into a system not owned by the owner; rate
//   WORMHOLE_OPEN_RATE x (1 + country_wormhole_open_speed_mult)); the station queue is not in the path cost.
using FleetModifierFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t fleet, int index, std::uintptr_t tooltip);
FleetModifierFn g_fleet_modifier = nullptr;
std::uintptr_t g_hyper_winddown_var = 0;  // HYPERLANE_WINDDOWN (NShip), registered next to HYPERLANE_WINDUP

std::int64_t SafeFleetModifier(std::uintptr_t fleet, int index) {
    __try {
        std::int64_t v = 0;
        g_fleet_modifier(&v, fleet, index, 0);
        return v;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SetRuleCosts(Rules* rules, std::uintptr_t fleet) {
    rules->hyper_windup = rules->hyper_winddown = rules->hyper_speed = 0;
    rules->wh_open_own = rules->wh_open_foreign = 0;
    if (fleet == 0) return;
    if (rules->ftl == Ftl::kHyper && g_fleet_modifier != nullptr && g_edge_cost_base_var != 0 && g_hyper_winddown_var != 0 &&
        g_fleet_speed != nullptr) {
        const std::int64_t wu = static_cast<std::int64_t>(SafeReadPtr(g_edge_cost_base_var));
        const std::int64_t wd = static_cast<std::int64_t>(SafeReadPtr(g_hyper_winddown_var));
        std::int64_t speed = SafeFleetSpeed(fleet);
        if (wu >= 0 && wd >= 0 && speed > 0 && speed != 0xffffffff) {
            const std::int64_t mu = SafeFleetModifier(fleet, 0x58), md = SafeFleetModifier(fleet, 0x59);
            const std::int64_t a = wu / 100000 * (100000 + mu) + wu % 100000 * (100000 + mu) / 100000;
            const std::int64_t b = wd / 100000 * (100000 + md) + wd % 100000 * (100000 + md) / 100000;
            rules->hyper_windup = a > 0 ? a : 0;
            rules->hyper_winddown = b > 0 ? b : 0;
            rules->hyper_speed = speed;
        }
    }
    if (rules->ftl == Ftl::kWormhole && rules->owner != 0xffffffffu) {
        const std::int64_t required = types::ModDefineFixed(types::ModDefine::kWormholeBaseCapacity) +
                                      game::FleetWormholeSize(fleet) * types::kFixedOne;
        const std::int64_t foreign = required / 1000 * types::ModDefineFixed(types::ModDefine::kWormholeForeignMult) / 100;
        const std::int64_t mult = game::CountryModifier(rules->owner, "country_wormhole_open_speed_mult");
        const std::int64_t base_rate = types::ModDefineFixed(types::ModDefine::kWormholeOpenRate);
        std::int64_t rate = base_rate + base_rate / 1000 * mult / 100;
        if (rate < 1000) rate = 1000;
        rules->wh_open_own = (required + rate - 1) / rate * 100000;
        rules->wh_open_foreign = (foreign + rate - 1) / rate * 100000;
    }
}

// Cost of edge `edge` of `system` by the fleet's own numbers (true = *out set).
bool SafeFleetEdgeCost(std::uintptr_t system, int edge, const Rules& rules, std::int64_t* out) {
    __try {
        const int lanes = *reinterpret_cast<const int*>(system + 0x65c);
        if (rules.ftl == Ftl::kHyper && rules.hyper_speed > 0 && edge >= 0 && edge < lanes) {
            const std::uintptr_t data = *reinterpret_cast<const std::uintptr_t*>(system + 0x650);
            if (data == 0) return false;
            const std::int64_t len = *reinterpret_cast<const std::int64_t*>(data + static_cast<std::uintptr_t>(edge) * 0x20 + 0x10);
            *out = rules.hyper_windup + rules.hyper_winddown + 100000 + len * 100000 / rules.hyper_speed;
            return true;
        }
        if (rules.ftl == Ftl::kWormhole && edge >= lanes && rules.wh_open_own > 0) {
            const std::uint32_t id = SafeTlsExitId(edge - lanes);
            const std::uintptr_t b = game::BypassFromId(id);
            if (b == 0) return false;
            const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
            if (cls != types::BypassClass::kWarpNode && cls != types::BypassClass::kWormholeStation) return false;
            const std::uint32_t to = cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(b) : game::BypassSystemId(b);
            *out += game::SystemOwnerId(to) == rules.owner ? rules.wh_open_own : rules.wh_open_foreign;
            return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

// Country path cache A with A* (defined with the heuristic below): reweighting of a cache A search and the true costs of
// the found path's nodes before the game stores its sub-paths.
struct CountryHeur {
    bool on = false;
    std::int64_t tx = 0, ty = 0, h_start = 0;
};
thread_local CountryHeur t_cheur;
std::int64_t CountryHeurH(std::uintptr_t system);
std::uint32_t StepTargetSystem(std::uintptr_t system, int edge);
std::atomic<long long> g_cheur_negative{0};
std::int64_t* StepTimeInner(std::int64_t* out, std::uintptr_t system, std::uintptr_t x, int edge);

std::int64_t* __fastcall HookStepTime(std::int64_t* out, std::uintptr_t system, std::uintptr_t x, int edge) {
    std::int64_t* r = StepTimeInner(out, system, x, edge);
    if (t_cheur.on && !t_active.on && out != nullptr && system != 0 && *out < kForbiddenEdgeCost) {
        const std::uint32_t to = StepTargetSystem(system, edge);
        const std::uintptr_t tsys = to != 0xffffffffu ? game::SystemFromId(to) : 0;
        if (tsys != 0) {
            const std::int64_t c = *out + CountryHeurH(tsys) - CountryHeurH(system);
            if (c < 0 && g_cheur_negative.fetch_add(1, std::memory_order_relaxed) < 20) {
                FTL_LOG("path heuristic (country): negative edge 0x%08x -> 0x%08x: cost %lld", game::SystemId(system), to,
                        static_cast<long long>(*out));
            }
            *out = c > 0 ? c : 0;
        }
    }
    return r;
}

std::int64_t* StepTimeInner(std::int64_t* out, std::uintptr_t system, std::uintptr_t x, int edge) {
    std::int64_t* r = g_orig_step_time(out, system, x, edge);
    if (!t_active.on && out != nullptr && system != 0 && g_edge_cost_base_var != 0) {
        // search without a fleet (country path caches, ...): a hidden anchor edge costs like a hyperlane of the
        // same length - a property of the edge, whoever searches (fleet searches keep their FTL rules below)
        std::int64_t c = 0;
        if (system == t_nofleet_lens.system) {
            // exits of this system just filtered through the cache: the anchor length is known (or it is no anchor)
            const int lanes = static_cast<int>(SafeReadPtr(system + 0x65c) & 0xffffffffu);
            const int i = edge - lanes;
            if (edge < lanes) return r;
            if (i < t_nofleet_lens.count && SafeTlsExitId(i) == t_nofleet_lens.id[i]) {
                const std::int64_t len = t_nofleet_lens.len[i];
                if (len >= 0) *out = AnchorCostFromLength(len);
                return r;
            }
        }
        if (SafeAnchorEdgeCost(system, edge, &c)) *out = c;
        return r;
    }
    if (t_active.on && out != nullptr && system != 0 && SafeFleetEdgeCost(system, edge, t_active.rules, out)) return r;
    if (t_active.on && out != nullptr && system != 0 && t_active.rules.ftl != Ftl::kHyper &&
        edge < static_cast<int>(SafeReadPtr(system + 0x65c) & 0xffffffffu)) {
        *out = kForbiddenEdgeCost;  // a warp / wormhole fleet has no hyperlanes (searches not reading the lane flag)
        return r;
    }
    if (!t_active.on || t_active.rules.ftl != Ftl::kWarp || t_active.rules.warp_speed <= 0 ||
        out == nullptr || system == 0) {
        return r;
    }
    std::int64_t t = -1;
    const int hyper = static_cast<int>(SafeReadPtr(system + 0x65c) & 0xffffffffu);
    const int i = edge - hyper;
    if (edge < hyper) {
        t = -1;  // hyperlane edge (warp fleets have none, but keep vanilla cost)
    } else if (system == t_exit_times.system && i < t_exit_times.count &&
               SafeTlsExitId(i) == t_exit_times.id[i]) {
        // Only while the TLS exit array is still the one we filtered: the game can remove
        // more exits afterwards (borders etc.), which shifts the indices.
        t = t_exit_times.time[i];
    } else {
        t = SafeWarpEdgeTime(system, edge, t_active.rules);  // not prepared by the filter
        // The exit array may have been refilled for another system after our filter: then
        // the edge was range-checked from that system. Forbid warp-node edges beyond range.
        std::int64_t d = 0;
        std::uint32_t id = 0;
        if (t_active.rules.warp_range > 0 && SafeWarpEdgeDistance(system, edge, &d, &id) &&
            d > t_active.rules.warp_range) {
            g_edges_over.fetch_add(1, std::memory_order_relaxed);
            *out = kForbiddenEdgeCost;
            return r;
        }
    }
    if (t >= 0) {
        *out += t;
    }
    return r;
}

// ---- Own connection_type values ----
// BypassType::ParseKey(type, node, key_id): key 0x3ae3 (4.6.2) = connection_type; the value
// word's token id is at node + 0x278 and its text at *(char**)(node + 0x288).
// Unknown words become 5 ("no connections"); we turn "warp" into 6 and "wormhole" into 7.
using ParseKeyFn = std::uintptr_t(__fastcall*)(std::uintptr_t type, std::uintptr_t node, int key);
ParseKeyFn g_orig_parse_key = nullptr;
constexpr int kKeyConnectionType = 0x3ae3;  // 4.6.2 (4.6.1: 0x3ae2)
constexpr std::uintptr_t kNodeText = 0x288;
constexpr std::uintptr_t kTypeConnection = 0x654;

void SafeFixConnectionType(std::uintptr_t type, std::uintptr_t node) {
    __try {
        auto* value = reinterpret_cast<int*>(type + kTypeConnection);
        if (*value != 5) return;
        const char* text = *reinterpret_cast<const char* const*>(node + kNodeText);
        if (text == nullptr) return;
        char word[16] = {};
        for (int i = 0; i < 15 && text[i] != 0; ++i) word[i] = text[i];
        int v = 0;
        if (std::strcmp(word, "warp") == 0) v = types::kConnectionWarp;
        if (std::strcmp(word, "wormhole") == 0) v = types::kConnectionWormhole;
        if (v != 0) {
            *value = v;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("parse: exception while reading connection_type");
    }
}

// ---- Script fields ftl_overhaul_* in component templates and bypass types ----
// An unregistered key word reaches ParseKey with the token id 0xf (the id of any plain word); its
// text is at reader + 0x48, the value's token id at + 0x278 (3 = a block), its text at + 0x288. The
// game reports "Unexpected token" itself in ParseKey's default branch: a key the DLL takes is not
// passed on (no error). A bad value: the game's "Malformed token" (file and line in error.log).
// Notes: the author's research notes.
constexpr int kTokenWord = 0xf;
using ReportMalformedFn = void(__fastcall*)(std::uintptr_t reader);
ReportMalformedFn g_report_malformed = nullptr;
using ComponentParseKeyFn = void(__fastcall*)(std::uintptr_t self, std::uintptr_t reader, int key);
ComponentParseKeyFn g_orig_component_parse = nullptr;
std::atomic<long long> g_script_fields{0};

// key / value texts of an ftl_overhaul_* key with a plain value; false otherwise
bool SafeScriptField(std::uintptr_t reader, int key, char* k, std::size_t kcap, char* v, std::size_t vcap) {
    k[0] = 0;
    v[0] = 0;
    if (key != kTokenWord || reader == 0) return false;
    __try {
        const char* kt = *reinterpret_cast<const char* const*>(reader + 0x48);
        if (kt == nullptr || std::strncmp(kt, "ftl_overhaul_", 13) != 0) return false;
        if (*reinterpret_cast<const int*>(reader + 0x278) == 3) return false;  // a block: the game reports it
        const char* vt = *reinterpret_cast<const char* const*>(reader + 0x288);
        std::size_t i = 0;
        for (; i + 1 < kcap && kt[i]; ++i) k[i] = kt[i];
        k[i] = 0;
        i = 0;
        for (; vt != nullptr && i + 1 < vcap && vt[i]; ++i) v[i] = vt[i];
        v[i] = 0;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void SafeReportMalformed(std::uintptr_t reader) {
    if (g_report_malformed == nullptr) return;
    __try {
        g_report_malformed(reader);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// true = the key is ours and handled (do not pass it to the game)
bool TakeScriptField(bool component, std::uintptr_t obj, std::uintptr_t reader, int key) {
    char k[64], v[64];
    if (!SafeScriptField(reader, key, k, sizeof(k), v, sizeof(v))) return false;
    const types::FieldResult r = component ? types::SetComponentField(obj, k, v) : types::SetBypassField(obj, k, v);
    if (r == types::FieldResult::kNotOurs || r == types::FieldResult::kUnknownKey) return false;  // the game: "Unexpected token"
    g_script_fields.fetch_add(1, std::memory_order_relaxed);
    if (r == types::FieldResult::kBadValue) {
        FTL_LOG("script: %s %p: %s = %s is not a valid value (see error.log)", component ? "component template" : "bypass type",
                reinterpret_cast<void*>(obj), k, v);
        SafeReportMalformed(reader);
    }
    return true;
}

void __fastcall HookComponentParseKey(std::uintptr_t self, std::uintptr_t reader, int key) {
    // self = the template's parser part (template + 0x78)
    if (self != 0 && TakeJumpTriggerBlock(self - 0x78, reader, key)) return;
    if (self != 0 && TakeScriptField(true, self - 0x78, reader, key)) return;
    g_orig_component_parse(self, reader, key);
}

// ---- Galaxy map: reason of "no route" from jump conditions ----
// The system tooltip (4.6.2 0x14096bb00) names FLEET_NO_PATH (or _RESTRICTED: Country::IsRestricted 0x140823680(country,
// system) just before) through the key view builder 0x140185d20(out, key). At that call site (return address) the key
// becomes FTL_NO_PATH_DRIVE_FROM / _DRIVE_TO / _BYPASS_FROM / _BYPASS_TO when the last interface search of a fleet into
// this system found no path and a jump condition of the fleet's drive or of a bypass type it may use refuses the
// departure (the fleet's system) or the target.
using IsRestrictedFn = bool(__fastcall*)(std::uintptr_t country, std::uintptr_t system);
using KeyViewBuildFn = std::uintptr_t(__fastcall*)(std::uintptr_t out, const char* key);
IsRestrictedFn g_orig_is_restricted = nullptr;
KeyViewBuildFn g_orig_key_view_build = nullptr;
std::uintptr_t g_tip_restricted_ret = 0, g_tip_key_ret = 0;
std::uint32_t g_tip_system = 0xffffffffu;  // main thread: the system of the tooltip being built
std::atomic<long long> g_tip_reasons{0};

bool __fastcall HookIsRestricted(std::uintptr_t country, std::uintptr_t system) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_tip_restricted_ret) g_tip_system = game::SystemId(system);
    return g_orig_is_restricted(country, system);
}

const char* JumpConditionReason(std::uintptr_t fleet, std::uint32_t target) {
    if (fleet == 0 || target == 0xffffffffu) return nullptr;
    const std::uint32_t fleet_id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
    const std::uint32_t country = game::FleetOwnerId(fleet);
    const auto from = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x510 + 0x78 + 0x20) & 0xffffffffu);  // move -> coordinate space
    const JumpTriggers drive = FleetJumpTriggers(fleet);
    if (drive.from != 0 && from != 0xffffffffu && !JumpTriggerOkIds(drive.from, from, country, fleet_id)) return "FTL_NO_PATH_DRIVE_FROM";
    if (drive.to != 0 && !JumpTriggerOkIds(drive.to, target, country, fleet_id)) return "FTL_NO_PATH_DRIVE_TO";
    if (g_bt_count.load(std::memory_order_relaxed) == 0) return nullptr;
    const types::FleetFtlInfo fi = types::FleetFtl(fleet);
    std::vector<std::pair<std::uintptr_t, JumpTriggers>> types_list;
    AcquireSRWLockShared(&g_bt_lock);
    types_list.assign(g_bypass_triggers.begin(), g_bypass_triggers.end());
    ReleaseSRWLockShared(&g_bt_lock);
    for (const auto& e : types_list) {
        if (!types::BypassUsableBy(e.first, fi.type, fi.jump)) continue;
        if (e.second.to != 0 && !JumpTriggerOkIds(e.second.to, target, country, fleet_id)) return "FTL_NO_PATH_BYPASS_TO";
    }
    for (const auto& e : types_list) {
        if (!types::BypassUsableBy(e.first, fi.type, fi.jump)) continue;
        if (e.second.from != 0 && from != 0xffffffffu && !JumpTriggerOkIds(e.second.from, from, country, fleet_id)) {
            return "FTL_NO_PATH_BYPASS_FROM";
        }
    }
    return nullptr;
}

std::uintptr_t __fastcall HookKeyViewBuild(std::uintptr_t out, const char* key) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_tip_key_ret && key != nullptr && std::strcmp(key, "FLEET_NO_PATH") == 0 &&
        g_ui_last_failed && g_ui_last_to == g_tip_system && g_tip_system != 0xffffffffu &&
        game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(g_ui_last_fleet + 0x30) & 0xffffffffu)) == g_ui_last_fleet) {
        const char* reason = JumpConditionReason(g_ui_last_fleet, g_tip_system);
        if (reason != nullptr) {
            g_tip_reasons.fetch_add(1, std::memory_order_relaxed);
            key = reason;
        }
    }
    return g_orig_key_view_build(out, key);
}

std::uintptr_t __fastcall HookParseKey(std::uintptr_t type, std::uintptr_t node, int key) {
    if (type != 0 && TakeBypassJumpTriggerBlock(type, node, key)) return 0;
    if (type != 0 && TakeScriptField(false, type, node, key)) return 0;
    const std::uintptr_t r = g_orig_parse_key(type, node, key);
    if (key == kKeyConnectionType && type != 0 && node != 0) SafeFixConnectionType(type, node);
    return r;
}

// GetConnections(bypass, list, include_inactive): for our warp value build the list
// the same way the game does for any_other — all bypasses of the same type that
// CanConnect accepts (FUN_1406ecd90, the CALL at GetConnections + 0x32).
std::atomic<long long> g_warp_links{0};
std::atomic<long long> g_warp_links_far{0};
using GetConnectionsFn = void(__fastcall*)(std::uintptr_t bypass, std::uintptr_t list, std::uintptr_t flag);
GetConnectionsFn g_orig_get_connections = nullptr;
GetConnectionsFn g_same_type_connections = nullptr;

int SafeBypassConnectionValue(std::uintptr_t bypass) {
    __try {
        const auto type = *reinterpret_cast<const std::uintptr_t*>(bypass + 0x50);
        return type ? *reinterpret_cast<const int*>(type + kTypeConnection) : -1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

// Neighbour lists for warp types: the game rebuilds every bypass's connections every
// day; with any_other-style "every bypass of the type through CanConnect" that is N²
// checks (2500 anchors: 12.5 million a day). Instead the DLL keeps, per warp type,
// the sorted list of same-type bypasses within the largest warp range (grid with
// cell = range), rebuilt only when warp bypasses were added (signature: bypass table
// size + warp registrations). Each day only the vanilla CanConnect checks remain
// (not itself, active unless include_inactive, same type), then the game's sorted
// append (the JMP at GetConnections + 0x96).
using AppendIdFn = void(__fastcall*)(std::uintptr_t list, const std::uint32_t* id);
AppendIdFn g_append_id = nullptr;
std::atomic<long long> g_warp_registrations{0};
std::atomic<long long> g_own_range_registrations{0};  // in the cache signature (own-range types are few)
std::atomic<long long> g_neighbor_rebuilds{0};

struct NeighborList {
    std::vector<std::uint32_t> ids;  // sorted ascending (same order as the game's connection lists)
    std::vector<std::int64_t> d2;    // squared distance between the systems (fixed point)
    std::vector<std::int64_t> dist;  // exact integer distance (fixed point)
    std::vector<std::uint32_t> stored;  // ids within NEIGHBOR_DISTANCE (the stored links: Links by rules), sorted
};
struct NeighborCache {
    std::uintptr_t type = 0;
    bool own_range = false;  // a type with its own ftl_overhaul_range: no fleet range check
    long long signature = -1;
    std::unordered_map<std::uint32_t, NeighborList> neighbors;
};
SRWLOCK g_nb_lock = SRWLOCK_INIT;
std::vector<NeighborCache> g_nb_caches;

// ---- Hyperlane islands ----
// An island = systems connected by hyperlanes (system + 0x650: lane records of 0x20
// bytes, +0x08 neighbour system id; count + 0x65c). Pockets reachable only through
// special bypasses (L-cluster behind the L-gates, Shroud tunnels, sealed systems of
// the starlit / entropy wormholes, ...) are separate islands: warp anchors connect only
// within their own island, so warp can neither enter nor leave them, but works inside.
struct Islands {
    std::unordered_map<std::uint32_t, int> of;  // system id -> island index
    std::vector<int> size;                      // systems per island
};
Islands g_islands;                       // under g_nb_lock
std::atomic<long long> g_lane_total{0};  // sum of lane counts, last seen

template <typename Fn>
void ForEachSystem(Fn&& fn) {
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    if (table == 0) return;
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (sys != 0) fn(sys);
    }
}

long long HyperlaneTotal() {
    long long total = 0;
    ForEachSystem([&](std::uintptr_t sys) { total += static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu); });
    return total;
}

void BuildIslands(Islands& out) {
    out.of.clear();
    out.size.clear();
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> lanes;
    long long total = 0;
    ForEachSystem([&](std::uintptr_t sys) {
        const auto id = static_cast<std::uint32_t>(SafeReadPtr(sys + 8) & 0xffffffffu);
        std::vector<std::uint32_t>& l = lanes[id];
        const int n = static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu);
        const std::uintptr_t data = SafeReadPtr(sys + 0x650);
        total += n;
        for (int k = 0; k < n && k < 4096 && data != 0; ++k) {
            l.push_back(static_cast<std::uint32_t>(SafeReadPtr(data + static_cast<std::uintptr_t>(k) * 0x20 + 8) &
                                                   0xffffffffu));
        }
    });
    std::vector<std::uint32_t> stack;
    for (const auto& kv : lanes) {
        if (out.of.count(kv.first)) continue;
        const int island = static_cast<int>(out.size.size());
        out.size.push_back(0);
        stack.assign(1, kv.first);
        out.of[kv.first] = island;
        while (!stack.empty()) {
            const std::uint32_t cur = stack.back();
            stack.pop_back();
            ++out.size[island];
            const auto it = lanes.find(cur);
            if (it == lanes.end()) continue;
            for (std::uint32_t nb : it->second) {
                if (lanes.count(nb) && out.of.emplace(nb, island).second) stack.push_back(nb);
            }
        }
    }
    g_lane_total.store(total, std::memory_order_relaxed);
}

// -1 = unknown system (no restriction).
int IslandOfLocked(std::uint32_t system_id) {
    const auto it = g_islands.of.find(system_id);
    return it == g_islands.of.end() ? -1 : it->second;
}

bool SameIslandLocked(int a, int b) {
    return a < 0 || b < 0 || a == b;
}

// ---- Wormhole stations ----
// Systems with a wormhole station bypass (megastructure ftl_wormhole_station); rebuilt when
// a station is registered or the bypass table grows. The owner is read live (captures).
std::atomic<long long> g_station_registrations{0};
SRWLOCK g_st_lock = SRWLOCK_INIT;
long long g_st_sig = -1;
std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> g_st_by_system;  // system -> station bypass ids

long long StationSignature() {
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    const long long bypasses = table ? static_cast<long long>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    return bypasses * 1000003LL + g_station_registrations.load(std::memory_order_acquire) +
           static_cast<long long>(game::GalaxyGeneration() & 0x7fffffffffffLL);
}

void EnsureStations() {
    const long long sig = StationSignature();
    AcquireSRWLockShared(&g_st_lock);
    const bool fresh = g_st_sig == sig;
    ReleaseSRWLockShared(&g_st_lock);
    if (fresh) return;
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> by_system;
    int n = 0;
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    if (table != 0) {
        const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
        const std::uintptr_t entries = SafeReadPtr(table + 0x18);
        for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
            const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (b == 0) continue;
            if (types::ClassifyBypassType(SafeReadPtr(b + 0x50)) != types::BypassClass::kWormholeStation) continue;
            // inactive: a mobile generator in flight / without its generator, a dead ship's bypass
            if ((SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
            const std::uint32_t sys = BypassOwnerSystemId(b);
            if (sys == 0xffffffffu) continue;
            by_system[sys].push_back(static_cast<std::uint32_t>(SafeReadPtr(b + 8) & 0xffffffffu));
            ++n;
        }
    }
    AcquireSRWLockExclusive(&g_st_lock);
    g_st_by_system.swap(by_system);
    g_st_sig = sig;
    ReleaseSRWLockExclusive(&g_st_lock);
    static std::atomic<int> logs{0};
}

// Owner country id of a station bypass (its megastructure); 0xffffffff if unknown.
std::uint32_t StationOwnerId(std::uintptr_t b) {
    const auto owner = SafeReadPtr(b + 0x60);
    if ((owner & 0xffffffffu) == 0) return game::ShipOwnerId(static_cast<std::uint32_t>(owner >> 32));  // ship
    return game::MegastructureOwnerId(static_cast<std::uint32_t>(owner & 0xffffffffu),
                                      static_cast<std::uint32_t>(owner >> 32));
}

// A station of `owner` in the system (owner 0xffffffff = any station).
bool OwnStationIn(std::uint32_t system_id, std::uint32_t owner) {
    if (system_id == 0xffffffffu) return false;
    EnsureStations();
    bool found = false;
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(system_id);
    if (it != g_st_by_system.end()) {
        for (std::uint32_t id : it->second) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b == 0) continue;
            if (owner == 0xffffffffu || StationOwnerId(b) == owner) {
                found = true;
                break;
            }
        }
    }
    ReleaseSRWLockShared(&g_st_lock);
    return found;
}

// ---- Range of each wormhole station: its generator component x the owner's range bonus ----
// Per station bypass id, refreshed with the station list and once per game day (technologies,
// modifiers, generator upgrades). Deterministic: game data only.
std::int64_t SafeGameDate();  // defined after g_game_state_var
SRWLOCK g_sr_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, std::int64_t> g_sr_range;    // station bypass id -> range
std::unordered_map<std::uint32_t, std::uint32_t> g_sr_owner;   // station bypass id -> owner
long long g_sr_sig = -1;
std::int64_t g_sr_date = -1;
bool g_sr_pending = false;           // a generator modifier was still 0 at the last computation
std::uint64_t g_sr_retry = 0;        // tick count of the next computation while pending

void EnsureStationRanges() {
    EnsureStations();
    const std::int64_t date = SafeGameDate();
    AcquireSRWLockShared(&g_st_lock);
    const long long sig = g_st_sig;
    ReleaseSRWLockShared(&g_st_lock);
    AcquireSRWLockShared(&g_sr_lock);
    // while a station's generator modifier is not applied yet (after a load) the ranges are computed again
    // every second until it is
    const bool fresh = g_sr_sig == sig && g_sr_date == date && (!g_sr_pending || GetTickCount64() < g_sr_retry);
    ReleaseSRWLockShared(&g_sr_lock);
    if (fresh) return;
    bool pending = false;
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_st_lock);
    for (const auto& kv : g_st_by_system) ids.insert(ids.end(), kv.second.begin(), kv.second.end());
    ReleaseSRWLockShared(&g_st_lock);
    std::sort(ids.begin(), ids.end());
    std::unordered_map<std::uint32_t, std::int64_t> ranges;
    std::unordered_map<std::uint32_t, std::uint32_t> owners;
    for (std::uint32_t id : ids) {
        const std::uintptr_t b = game::BypassFromId(id);
        if (b == 0) continue;
        const std::uint32_t owner = StationOwnerId(b);
        const std::uint64_t holder = SafeReadPtr(b + 0x60);
        const std::uintptr_t ship = (holder & 0xffffffffu) == 0 ? game::ShipFromId(static_cast<std::uint32_t>(holder >> 32)) : 0;
        const std::int64_t base = ship != 0 ? types::ShipWormholeGeneratorRange(ship, &pending) : -1;
        ranges[id] = StationRangeFrom(base, owner);
        owners[id] = owner;
        static std::atomic<int> logs{0};
        static SRWLOCK last_lock = SRWLOCK_INIT;
        static std::unordered_map<std::uint32_t, std::int64_t> last;
        AcquireSRWLockExclusive(&last_lock);
        [[maybe_unused]] const bool changed = last[id] != ranges[id];
        last[id] = ranges[id];
        ReleaseSRWLockExclusive(&last_lock);
    }
    AcquireSRWLockExclusive(&g_sr_lock);
    g_sr_range.swap(ranges);
    g_sr_owner.swap(owners);
    g_sr_sig = sig;
    g_sr_date = date;
    g_sr_pending = pending;
    g_sr_retry = GetTickCount64() + 1000;
    ReleaseSRWLockExclusive(&g_sr_lock);
}

// Range of one station (bypass id); the base range if unknown.
std::int64_t StationRange(std::uint32_t bypass_id) {
    EnsureStationRanges();
    AcquireSRWLockShared(&g_sr_lock);
    const auto it = g_sr_range.find(bypass_id);
    const std::int64_t r = it != g_sr_range.end() ? it->second : -1;
    ReleaseSRWLockShared(&g_sr_lock);
    return r > 0 ? r : types::ModDefineFixed(types::ModDefine::kWormholeBaseRange);
}

// Longest range of the owner's stations in the system; -1 if none.
std::int64_t OwnStationRangeIn(std::uint32_t system_id, std::uint32_t owner) {
    if (system_id == 0xffffffffu) return -1;
    EnsureStationRanges();
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(system_id);
    if (it != g_st_by_system.end()) ids = it->second;
    ReleaseSRWLockShared(&g_st_lock);
    std::int64_t best = -1;
    AcquireSRWLockShared(&g_sr_lock);
    for (std::uint32_t id : ids) {
        const auto o = g_sr_owner.find(id);
        const auto r = g_sr_range.find(id);
        if (o == g_sr_owner.end() || r == g_sr_range.end() || o->second != owner) continue;
        if (r->second > best) best = r->second;
    }
    ReleaseSRWLockShared(&g_sr_lock);
    return best;
}

std::int64_t OwnerMaxStationRange(std::uint32_t country_id) {
    EnsureStationRanges();
    std::int64_t best = -1;
    AcquireSRWLockShared(&g_sr_lock);
    for (const auto& kv : g_sr_owner) {
        if (kv.second != country_id) continue;
        const auto r = g_sr_range.find(kv.first);
        if (r != g_sr_range.end() && r->second > best) best = r->second;
    }
    ReleaseSRWLockShared(&g_sr_lock);
    return best;
}

// ---- AI: ask for the trade deal "Wormhole Station Access" (user decision 2026-12-11) ----
// The AI composes a trade deal proposal (AI::Diplomacy::TryAction 0x140c9e5c0, type action_offer_trade_deal) through
// three fillers, the first that returns true wins: wars 0x140ca32f0, samples 0x140ca1c00, resources 0x140ca2600; no
// filler ever adds a tradable action. The first filler is hooked: for a wormhole AI (flag ftl_type_wormhole) whose
// stations reach a system of the other country, the deal gets trade_action_ftl_wormhole_access on the other side (it
// gives, the AI receives) if its potential holds (0x14088d000(action, giver, receiver)), the minimum length
// (deal + 0x249, MIN_TRADE_DEAL_LENGTH_YEARS) and the AI's payment (Deal::BalanceWithResources 0x140bb1910(deal,
// stockpile %, income %), fixed point; the LEAVE_WAR_* defines 1.0 / 0.75). The game then checks the deal and the
// other side's acceptance and sends it. Deal: + 0x18 side A (country id + 0x20 of the deal), + 0x130 side B (+ 0x138);
// side + 0xa0 tradable actions (CPdxArray: + 0x08 data, + 0x14 count). Tradable action database *0x1433573f0: + 0x58
// items, + 0x64 count, item key string + 0x20 (length + 0x30, capacity + 0x38).
using AiFillFn = bool(__fastcall*)(std::uintptr_t deal);
using ActionPotentialFn = bool(__fastcall*)(std::uintptr_t action, std::uint32_t giver, std::uint32_t receiver);
using PtrPushFn = void(__fastcall*)(std::uintptr_t vec, std::uintptr_t* elem);
using DealBalanceFn = bool(__fastcall*)(std::uintptr_t deal, std::int64_t stockpile, std::int64_t income);
AiFillFn g_orig_ai_fill_war = nullptr;
ActionPotentialFn g_action_potential = nullptr;
PtrPushFn g_ptr_push = nullptr;
DealBalanceFn g_deal_balance = nullptr;
std::uintptr_t g_tradable_db_var = 0;
std::atomic<std::uintptr_t> g_wh_access_action{0};
std::atomic<long long> g_ai_access_asked{0}, g_ai_access_unpaid{0};
bool CountryIsWormholeFtl(std::uintptr_t country);  // flag ftl_type_wormhole, defined in the sensors section

std::uintptr_t SafeFindTradableAction(const char* key) {
    __try {
        const std::uintptr_t db = *reinterpret_cast<const std::uintptr_t*>(g_tradable_db_var);
        if (db == 0) return 0;
        const std::uintptr_t items = *reinterpret_cast<const std::uintptr_t*>(db + 0x58);
        const int n = *reinterpret_cast<const int*>(db + 0x64);
        const std::size_t klen = std::strlen(key);
        for (int i = 0; i < n && i < 4096 && items != 0; ++i) {
            const std::uintptr_t it = *reinterpret_cast<const std::uintptr_t*>(items + static_cast<std::uintptr_t>(i) * 8);
            if (it == 0 || *reinterpret_cast<const std::uint8_t*>(it + 0x71) != 0) continue;
            const auto len = *reinterpret_cast<const std::uint64_t*>(it + 0x30);
            const auto cap = *reinterpret_cast<const std::uint64_t*>(it + 0x38);
            const char* s = cap > 15 ? *reinterpret_cast<const char* const*>(it + 0x20) : reinterpret_cast<const char*>(it + 0x20);
            if (len == klen && s != nullptr && std::memcmp(s, key, klen) == 0) return it;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return 0;
}

// Systems of `other` that the AI's own stations reach (straight distance within the station's range), up to `cap`.
int AiStationsReachCount(std::uint32_t ai, std::uintptr_t other, int cap) {
    std::vector<std::pair<game::Pos, std::int64_t>> stations;
    EnsureStations();
    std::vector<std::pair<std::uint32_t, std::uint32_t>> ids;  // system, bypass
    AcquireSRWLockShared(&g_st_lock);
    for (const auto& kv : g_st_by_system) {
        for (std::uint32_t id : kv.second) ids.emplace_back(kv.first, id);
    }
    ReleaseSRWLockShared(&g_st_lock);
    for (const auto& e : ids) {
        const std::uintptr_t b = game::BypassFromId(e.second);
        if (b == 0 || StationOwnerId(b) != ai) continue;
        game::Pos p{};
        if (game::SystemPositionById(e.first, &p)) stations.emplace_back(p, StationRange(e.second));
    }
    if (stations.empty()) return 0;
    int found = 0;
    const int n = static_cast<int>(SafeReadPtr(other + 0x3394) & 0xffffffffu);
    const std::uintptr_t sys = SafeReadPtr(other + 0x3388);
    for (int i = 0; i < n && i < 4096 && sys != 0 && found < cap; ++i) {
        game::Pos q{};
        if (!game::SystemPositionById(static_cast<std::uint32_t>(SafeReadPtr(sys + static_cast<std::uintptr_t>(i) * 4) & 0xffffffffu), &q)) continue;
        for (const auto& s : stations) {
            const std::int64_t dx = q.x - s.first.x, dy = q.y - s.first.y;
            if (dx * dx + dy * dy <= s.second * s.second) {
                ++found;
                break;
            }
        }
    }
    return found;
}
bool AiStationsReachCountry(std::uint32_t ai, std::uintptr_t other) { return AiStationsReachCount(ai, other, 1) > 0; }

// Deal::Side::Value 0x1406fe010(side, receiver country, giver country, years, giver's own view, ?, text): what the
// side's items are worth; acceptance 0x140707980 = Value(received) - Value(given), clamped to ACCEPTANCE_DEAL_BREAKER /
// _ALWAYS (-1000 / 1000). A tradable action is worth its ai_weight to both sides, so Wormhole Station Access gains
// nothing for the receiver. Hooked: when the receiver values it (giver's own view = 0) and is a wormhole country, the
// item adds kAccessValuePerSystem per system of the giver its stations reach (at most kAccessValueMaxSystems).
// Side: + 0x08 country id, + 0xa0 tradable actions (+ 0xa8 data, + 0xb4 count).
constexpr int kAccessValuePerSystem = 5;
constexpr int kAccessValueMaxSystems = 6;
using DealSideValueFn = int(__fastcall*)(std::uintptr_t side, std::uintptr_t receiver, std::uintptr_t giver, int years,
                                         std::uint64_t giver_view, std::uint64_t p6, std::uintptr_t text);
DealSideValueFn g_orig_deal_side_value = nullptr;
std::atomic<long long> g_ai_access_valued{0};

bool SafeSideHasAction(std::uintptr_t side, std::uintptr_t action) {
    __try {
        const std::uintptr_t data = *reinterpret_cast<const std::uintptr_t*>(side + 0xa8);
        const int n = *reinterpret_cast<const int*>(side + 0xb4);
        for (int i = 0; i < n && i < 256 && data != 0; ++i) {
            if (*reinterpret_cast<const std::uintptr_t*>(data + static_cast<std::uintptr_t>(i) * 8) == action) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

int __fastcall HookDealSideValue(std::uintptr_t side, std::uintptr_t receiver, std::uintptr_t giver, int years,
                                 std::uint64_t giver_view, std::uint64_t p6, std::uintptr_t text) {
    int v = g_orig_deal_side_value(side, receiver, giver, years, giver_view, p6, text);
    if ((giver_view & 0xff) != 0 || side == 0 || receiver == 0) return v;
    std::uintptr_t action = g_wh_access_action.load(std::memory_order_acquire);
    if (action == 0) {  // the database is loaded after the hooks are installed
        action = SafeFindTradableAction("trade_action_ftl_wormhole_access");
        if (action == 0) return v;
        g_wh_access_action.store(action, std::memory_order_release);
    }
    if (!SafeSideHasAction(side, action)) return v;
    if (!CountryIsWormholeFtl(receiver)) return v;
    const auto rid = static_cast<std::uint32_t>(SafeReadPtr(receiver + 0x20) & 0xffffffffu);
    const auto gid = static_cast<std::uint32_t>(SafeReadPtr(side + 0x08) & 0xffffffffu);
    const std::uintptr_t g = game::CountryFromId(gid);
    if (g == 0 || gid == rid) return v;
    const int reach = AiStationsReachCount(rid, g, kAccessValueMaxSystems);
    if (reach <= 0) return v;
    const int bonus = reach * kAccessValuePerSystem;
    if (g_ai_access_valued.fetch_add(1, std::memory_order_relaxed) < 20) {
        FTL_LOG("ai deal: 0x%08x values access from 0x%08x: %d + %d (%d systems in reach)", rid, gid, v, bonus, reach);
    }
    return v + bonus;
}

// Puts the access item on the giver's side (side + 0xa0; side A + 0x18 = the AI, side B + 0x130 = the other country),
// sets the length and balances the payment; 1 = done, -1 = not paid (undone), 0 = potential failed.
int SafeAddAccessToDeal(std::uintptr_t deal, std::uintptr_t action, std::uint32_t giver, std::uint32_t receiver,
                        std::uintptr_t giver_side) {
    __try {
        if (!g_action_potential(action, giver, receiver)) return 0;
        const std::uintptr_t vec = deal + giver_side + 0xa0;
        std::uintptr_t a = action;
        g_ptr_push(vec, &a);
        int years = 10;  // MIN_TRADE_DEAL_LENGTH_YEARS
        std::memcpy(reinterpret_cast<void*>(deal + 0x249), &years, sizeof(years));
        if (g_deal_balance(deal, 100000, 75000)) return 1;
        // not paid: undo (BalanceWithResources writes nothing then)
        *reinterpret_cast<int*>(vec + 0x14) -= 1;
        years = 0;
        std::memcpy(reinterpret_cast<void*>(deal + 0x249), &years, sizeof(years));
        return -1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// At most one ask per pair (AI, other country) every kAccessAskCooldownDays game days, so the vanilla fillers (war
// help, samples, resources) keep their turns. Days: g_day_counter (DailyUpdate); cleared when the game date goes back
// (another save loaded).
constexpr long long kAccessAskCooldownDays = 5 * 365;
extern std::atomic<long long> g_day_counter;
std::int64_t SafeGameDate();
SRWLOCK g_access_ask_lock = SRWLOCK_INIT;
std::unordered_map<std::uint64_t, long long> g_access_ask_day;
std::int64_t g_access_ask_date = -1;
std::atomic<long long> g_ai_access_cooldown{0}, g_ai_access_offered{0};

bool AccessAskAllowed(std::uint32_t ai, std::uint32_t other) {
    const long long today = g_day_counter.load(std::memory_order_relaxed);
    const std::int64_t date = SafeGameDate();
    const std::uint64_t key = (static_cast<std::uint64_t>(ai) << 32) | other;
    AcquireSRWLockExclusive(&g_access_ask_lock);
    if (date < g_access_ask_date) g_access_ask_day.clear();
    g_access_ask_date = date;
    const auto it = g_access_ask_day.find(key);
    const bool ok = it == g_access_ask_day.end() || today - it->second >= kAccessAskCooldownDays;
    ReleaseSRWLockExclusive(&g_access_ask_lock);
    return ok;
}

void AccessAskDone(std::uint32_t ai, std::uint32_t other) {
    const std::uint64_t key = (static_cast<std::uint64_t>(ai) << 32) | other;
    AcquireSRWLockExclusive(&g_access_ask_lock);
    g_access_ask_day[key] = g_day_counter.load(std::memory_order_relaxed);
    ReleaseSRWLockExclusive(&g_access_ask_lock);
}

bool __fastcall HookAiFillWar(std::uintptr_t deal) {
    if (deal != 0 && g_action_potential != nullptr && g_ptr_push != nullptr && g_deal_balance != nullptr) {
        const auto ai = static_cast<std::uint32_t>(SafeReadPtr(deal + 0x20) & 0xffffffffu);
        const auto other_id = static_cast<std::uint32_t>(SafeReadPtr(deal + 0x138) & 0xffffffffu);
        const std::uintptr_t country = game::CountryFromId(ai);
        const std::uintptr_t other = game::CountryFromId(other_id);
        std::uintptr_t action = g_wh_access_action.load(std::memory_order_acquire);
        if (action == 0 && country != 0) {
            action = SafeFindTradableAction("trade_action_ftl_wormhole_access");
            if (action != 0) g_wh_access_action.store(action, std::memory_order_release);
        }
        if (action != 0 && country != 0 && other != 0 && ai != other_id) {
            // 1) A wormhole AI asks the other country for access (the other gives, side B).
            if (CountryIsWormholeFtl(country)) {
                if (!AccessAskAllowed(ai, other_id)) {
                    g_ai_access_cooldown.fetch_add(1, std::memory_order_relaxed);
                } else if (AiStationsReachCountry(ai, other)) {
                    const int r = SafeAddAccessToDeal(deal, action, other_id, ai, 0x130);
                    if (r == 1) {
                        AccessAskDone(ai, other_id);
                        if (g_ai_access_asked.fetch_add(1, std::memory_order_relaxed) < 20) {
                            FTL_LOG("ai deal: country 0x%08x asks 0x%08x for Wormhole Station Access", ai, other_id);
                        }
                        return true;
                    }
                    if (r < 0) g_ai_access_unpaid.fetch_add(1, std::memory_order_relaxed);
                }
            }
            // 2) The AI offers access to a wormhole country whose stations reach its systems (the AI gives, side A);
            //    the payment is balanced by the game (the receiver pays, it values the item, see HookDealSideValue).
            if (CountryIsWormholeFtl(other)) {
                if (!AccessAskAllowed(other_id, ai)) {
                    g_ai_access_cooldown.fetch_add(1, std::memory_order_relaxed);
                } else if (AiStationsReachCountry(other_id, country)) {
                    const int r = SafeAddAccessToDeal(deal, action, ai, other_id, 0x18);
                    if (r == 1) {
                        AccessAskDone(other_id, ai);
                        if (g_ai_access_offered.fetch_add(1, std::memory_order_relaxed) < 20) {
                            FTL_LOG("ai deal: country 0x%08x offers Wormhole Station Access to 0x%08x", ai, other_id);
                        }
                        return true;
                    }
                    if (r < 0) g_ai_access_unpaid.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }
    return g_orig_ai_fill_war(deal);
}


// Hash of the owner's station ranges (path cache stamp: a generator upgrade changes the paths).
std::uint64_t OwnerStationRangeHash(std::uint32_t country_id) {
    EnsureStationRanges();
    std::uint64_t h = 0;
    AcquireSRWLockShared(&g_sr_lock);
    for (const auto& kv : g_sr_owner) {
        if (kv.second != country_id) continue;
        const auto r = g_sr_range.find(kv.first);
        if (r != g_sr_range.end()) h += (static_cast<std::uint64_t>(kv.first) * 0x9E3779B97F4A7C15ULL) ^ static_cast<std::uint64_t>(r->second);
    }
    ReleaseSRWLockShared(&g_sr_lock);
    return h;
}

bool CountryOwnsStation(std::uint32_t owner) {
    if (owner == 0xffffffffu) return false;
    EnsureStations();
    bool found = false;
    AcquireSRWLockShared(&g_st_lock);
    for (const auto& kv : g_st_by_system) {
        for (std::uint32_t id : kv.second) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b != 0 && StationOwnerId(b) == owner) {
                found = true;
                break;
            }
        }
        if (found) break;
    }
    ReleaseSRWLockShared(&g_st_lock);
    return found;
}


// Signature = size of the bypass handle table (it grows when bypasses are created;
// not the registration count: while loading, the game registers and connects the
// bypasses one by one) + the hyperlane total, checked every 4096th call per thread
// (hyperlanes change rarely: events, generation).
long long NeighborSignature() {
    thread_local unsigned calls = 0;
    if ((++calls & 4095u) == 1u) {
        g_lane_total.store(HyperlaneTotal(), std::memory_order_relaxed);
    }
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    const long long bypasses = table ? static_cast<long long>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    return bypasses * 1000003LL + g_lane_total.load(std::memory_order_relaxed) +
           g_own_range_registrations.load(std::memory_order_acquire) * 1000000007LL +
           g_station_registrations.load(std::memory_order_acquire) * 998244353LL +
           static_cast<long long>(game::GalaxyGeneration() & 0x7fffffffffffLL);
}

// System of a bypass from its owner's coordinate (as RegisterBypassInSystem does),
// so the result does not depend on whether the bypass is registered yet.
std::uint32_t BypassOwnerSystemId(std::uintptr_t b) {
    const auto owner = SafeReadPtr(b + 0x60);
    const std::uintptr_t coord = game::SpatialObjectCoordinate(static_cast<std::uint32_t>(owner & 0xffffffffu),
                                                               static_cast<std::uint32_t>(owner >> 32));
    if (coord == 0) return 0xffffffffu;
    return static_cast<std::uint32_t>(SafeReadPtr(coord + 0x20) & 0xffffffffu);
}

std::int64_t StoredLinkRange();

void BuildNeighbors(NeighborCache& c) {
    struct Item {
        std::uint32_t id;
        game::Pos pos;
        int island;
        std::uint32_t sys;
    };
    BuildIslands(g_islands);
    std::vector<Item> items;
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    if (table != 0) {
        const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
        const std::uintptr_t entries = SafeReadPtr(table + 0x18);
        for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
            const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (b == 0 || SafeReadPtr(b + 0x50) != c.type) continue;
            const std::uint32_t sys = BypassOwnerSystemId(b);
            Item it{static_cast<std::uint32_t>(SafeReadPtr(b + 8)), {}, IslandOfLocked(sys), sys};
            if (game::SystemPositionById(sys, &it.pos)) items.push_back(it);
        }
    }
    const std::int64_t warp_r = types::LinkRange(c.type);
    c.own_range = types::ClassifyBypassType(c.type) == types::BypassClass::kWarpOwnRange;
    const std::int64_t r = warp_r;
    std::unordered_map<std::int64_t, std::vector<int>> grid;
    auto cell_of = [r](std::int64_t v) { return v >= 0 ? v / r : -((-v + r - 1) / r); };
    auto key = [](std::int64_t cx, std::int64_t cy) { return cx * 1000003LL + cy; };
    for (int i = 0; i < static_cast<int>(items.size()); ++i) {
        grid[key(cell_of(items[i].pos.x), cell_of(items[i].pos.y))].push_back(i);
    }
    c.neighbors.clear();
    long long cross_island = 0;
    const std::int64_t nd_near = StoredLinkRange();
    for (const Item& a : items) {
        NeighborList& out = c.neighbors[a.id];
        std::vector<std::pair<std::uint32_t, std::int64_t>> found;
        const std::int64_t cx = cell_of(a.pos.x);
        const std::int64_t cy = cell_of(a.pos.y);
        for (std::int64_t gx = cx - 1; gx <= cx + 1; ++gx) {
            for (std::int64_t gy = cy - 1; gy <= cy + 1; ++gy) {
                const auto it = grid.find(key(gx, gy));
                if (it == grid.end()) continue;
                for (int j : it->second) {
                    const Item& b = items[j];
                    if (b.id == a.id) continue;
                    if (!SameIslandLocked(a.island, b.island)) {
                        ++cross_island;
                        continue;
                    }
                    const std::int64_t dx = b.pos.x - a.pos.x;
                    const std::int64_t dy = b.pos.y - a.pos.y;
                    const std::int64_t d2 = dx * dx + dy * dy;
                    if (d2 <= r * r) found.emplace_back(b.id, d2);
                }
            }
        }
        std::sort(found.begin(), found.end());
        out.ids.reserve(found.size());
        out.d2.reserve(found.size());
        out.dist.reserve(found.size());
        for (const auto& f : found) {
            out.ids.push_back(f.first);
            out.d2.push_back(f.second);
            out.dist.push_back(static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(f.second))));
            if (f.second <= nd_near * nd_near) out.stored.push_back(f.first);
        }
    }
    g_neighbor_rebuilds.fetch_add(1, std::memory_order_relaxed);
    int main_island = -1;
    for (int i = 0; i < static_cast<int>(g_islands.size.size()); ++i) {
        if (main_island < 0 || g_islands.size[i] > g_islands.size[main_island]) main_island = i;
    }
    int pocket_anchors = 0;
    for (const Item& a : items) pocket_anchors += (a.island >= 0 && a.island != main_island) ? 1 : 0;
}

// Calls fn(ids, count) with the neighbour ids of `id` under the shared lock (no
// copy), rebuilding the cache first if it is stale.
template <typename Fn>
void WithNeighbors(std::uintptr_t type, std::uint32_t id, Fn&& fn) {
    const long long sig = NeighborSignature();
    for (int attempt = 0; attempt < 2; ++attempt) {
        AcquireSRWLockShared(&g_nb_lock);
        for (const NeighborCache& c : g_nb_caches) {
            if (c.type == type && c.signature == sig) {
                const auto it = c.neighbors.find(id);
                if (it != c.neighbors.end()) fn(it->second.ids.data(), it->second.ids.size());
                ReleaseSRWLockShared(&g_nb_lock);
                return;
            }
        }
        ReleaseSRWLockShared(&g_nb_lock);
        AcquireSRWLockExclusive(&g_nb_lock);
        NeighborCache* cache = nullptr;
        for (NeighborCache& c : g_nb_caches) {
            if (c.type == type) cache = &c;
        }
        if (cache == nullptr) {
            g_nb_caches.emplace_back();
            cache = &g_nb_caches.back();
            cache->type = type;
        }
        if (cache->signature != sig) {
            BuildNeighbors(*cache);
            cache->signature = sig;
        }
        ReleaseSRWLockExclusive(&g_nb_lock);
    }
}

// Same as WithNeighbors, with the whole list (ids, squared distances, distances).
template <typename Fn>
void WithNeighborList(std::uintptr_t type, std::uint32_t id, Fn&& fn) {
    const long long sig = NeighborSignature();
    for (int attempt = 0; attempt < 2; ++attempt) {
        AcquireSRWLockShared(&g_nb_lock);
        for (const NeighborCache& c : g_nb_caches) {
            if (c.type == type && c.signature == sig) {
                const auto it = c.neighbors.find(id);
                if (it != c.neighbors.end()) fn(it->second);
                ReleaseSRWLockShared(&g_nb_lock);
                return;
            }
        }
        ReleaseSRWLockShared(&g_nb_lock);
        WithNeighbors(type, id, [](const std::uint32_t*, std::size_t) {});  // builds the cache
    }
}

// ---- Links by rules (user decision 2026-12-19: "neighbour links up to 30") ----
// The game stores for every bypass its links (+0x40 ids, +0x4c count; all links +0x28 / +0x34) and copies them into the
// path search exits (BuildBypassExits), the route pair (ResolveBypassPair), BFS "systems by jumps", AI claims / war
// planning, auto orders, ForEachNeighbour (the author's research notes "Читатели списка связей байпаса"). Stored links of
// warp anchors and wormhole stations: only the neighbour links (systems within NEIGHBOR_DISTANCE) - the mod's
// neighbour rule, so the game's BFS / claims / auto orders count jumps of up to NEIGHBOR_DISTANCE. Longer links (up to
// the anchor type's link range / WORMHOLE_MAX_RANGE) are generated where a fleet needs them: the path search exits
// (AppendGeneratedExits), the route pair, the AI fleet target BFS (ForEachLink).
std::atomic<long long> g_gen_exit_calls{0}, g_gen_exits{0};

std::int64_t StoredLinkRange() {
    const std::int64_t nd = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    return nd > 0 ? nd : 0;
}

bool RuleLinked(std::uintptr_t b) {
    const types::BypassClass c = types::ClassifyBypassType(game::BypassType(b));
    return c == types::BypassClass::kWarpNode || c == types::BypassClass::kWormholeStation;
}

// Squared distance of a station-anchor link (-1: not linkable: same system or another hyperlane island).
std::int64_t StationAnchorD2(std::uintptr_t station, std::uintptr_t anchor) {
    if (station == 0 || anchor == 0 || station == anchor) return -1;
    const std::uint32_t ss = BypassOwnerSystemId(station);
    const std::uint32_t as = game::BypassSystemId(anchor) != 0xffffffffu ? game::BypassSystemId(anchor)
                                                                      : BypassOwnerSystemId(anchor);
    if (ss == as) return -1;
    game::Pos a{}, b{};
    if (!game::SystemPositionById(ss, &a) || !game::SystemPositionById(as, &b)) return -1;
    AcquireSRWLockShared(&g_nb_lock);
    const bool same = SameIslandLocked(IslandOfLocked(ss), IslandOfLocked(as));
    ReleaseSRWLockShared(&g_nb_lock);
    if (!same) return -1;
    const std::int64_t dx = b.x - a.x, dy = b.y - a.y;
    return dx * dx + dy * dy;
}

// Warp anchor (warp node, not an own-range type) of a system, 0 if none.
std::uintptr_t AnchorOfSystem(std::uint32_t sys_id) {
    const std::uintptr_t s = game::SystemFromId(sys_id);
    if (s == 0) return 0;
    const std::uintptr_t ids = SafeReadPtr(s + 0x670);
    const int n = static_cast<int>(SafeReadPtr(s + 0x67c) & 0xffffffffu);
    for (int i = 0; i < n && i < 256 && ids != 0; ++i) {
        const std::uintptr_t b =
            game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu));
        if (b != 0 && types::ClassifyBypassType(game::BypassType(b)) == types::BypassClass::kWarpNode) return b;
    }
    return 0;
}

// Wormhole station bypass ids, sorted; rebuilt when the stations change.
const std::vector<std::uint32_t>& SortedStationIds() {
    thread_local std::vector<std::uint32_t> ids;
    thread_local long long sig = -1;
    const long long now = StationSignature();
    if (now != sig) {
        EnsureStations();
        ids.clear();
        AcquireSRWLockShared(&g_st_lock);
        for (const auto& kv : g_st_by_system) ids.insert(ids.end(), kv.second.begin(), kv.second.end());
        ReleaseSRWLockShared(&g_st_lock);
        std::sort(ids.begin(), ids.end());
        sig = now;
    }
    return ids;
}

// Calls fn(id) for the active links of `b` that are not stored: longer than NEIGHBOR_DISTANCE, at most `range`
// (anchor -> anchor of its type within the type's link range, anchor <-> station within WORMHOLE_MAX_RANGE).
template <typename Fn>
void ForEachGeneratedLink(std::uintptr_t b, std::int64_t range, bool stations, Fn&& fn) {
    if (b == 0) return;
    const std::int64_t nd = StoredLinkRange();
    if (range <= nd) return;
    const std::int64_t nd2 = nd * nd;
    const std::int64_t r2 = range < 3037000499LL ? range * range : INT64_MAX;
    const std::uintptr_t type = game::BypassType(b);
    const types::BypassClass cls = types::ClassifyBypassType(type);
    if (cls == types::BypassClass::kWarpNode) {
        const auto self = static_cast<std::uint32_t>(SafeReadPtr(b + 8) & 0xffffffffu);
        WithNeighborList(type, self, [&](const NeighborList& l) {
            for (std::size_t k = 0; k < l.ids.size(); ++k) {
                if (l.d2[k] <= nd2 || l.d2[k] > r2) continue;
                const std::uintptr_t c = game::BypassFromId(l.ids[k]);
                if (c == 0 || (SafeReadPtr(c + 0x68) & 0xff) == 0) continue;
                fn(l.ids[k]);
            }
        });
        // anchor -> wormhole stations (only for the searches that can use stations)
        if (!stations) return;
        const std::vector<std::uint32_t>& st = SortedStationIds();
        if (st.empty()) return;
        const std::int64_t mw = MaxWormholeRange();
        for (std::uint32_t id : st) {
            const std::uintptr_t s = game::BypassFromId(id);
            if (s == 0 || (SafeReadPtr(s + 0x68) & 0xff) == 0) continue;
            const std::int64_t d2 = StationAnchorD2(s, b);
            if (d2 <= nd2 || d2 > r2 || d2 > mw * mw) continue;
            fn(id);
        }
    } else if (cls == types::BypassClass::kWormholeStation) {
        // station -> anchors: the neighbours of the anchor of the station's system
        const std::uintptr_t a = AnchorOfSystem(BypassOwnerSystemId(b));
        if (a == 0) return;
        const std::int64_t mw = MaxWormholeRange();
        const std::int64_t m2 = r2 < mw * mw ? r2 : mw * mw;
        WithNeighborList(game::BypassType(a), static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu),
                         [&](const NeighborList& l) {
                             for (std::size_t k = 0; k < l.ids.size(); ++k) {
                                 if (l.d2[k] <= nd2 || l.d2[k] > m2) continue;
                                 const std::uintptr_t c = game::BypassFromId(l.ids[k]);
                                 if (c == 0 || (SafeReadPtr(c + 0x68) & 0xff) == 0) continue;
                                 fn(l.ids[k]);
                             }
                         });
    }
}

// All active links of `b` up to `range`: the stored ones, then the generated ones.
template <typename Fn>
void ForEachLink(std::uintptr_t b, std::int64_t range, bool stations, Fn&& fn) {
    if (b == 0) return;
    const int n = static_cast<int>(SafeReadPtr(b + 0x4c) & 0xffffffffu);
    const std::uintptr_t links = SafeReadPtr(b + 0x40);
    for (int j = 0; j < n && j < 65536 && links != 0; ++j) {
        fn(static_cast<std::uint32_t>(SafeReadPtr(links + 4 * static_cast<std::uintptr_t>(j)) & 0xffffffffu));
    }
    if (RuleLinked(b)) ForEachGeneratedLink(b, range, stations, fn);
}

// Generated links of the system whose exits were built last on this thread (per bypass: its active link list object
// b + 0x38 and the generated ids, sorted). The search edge checks (0x140f89580 and the other search families) accept a
// bypass exit only if some bypass of the system has it in its active link list (contains 0x1406f3040): the hook of
// that function also accepts these ids.
struct GenLinks {
    std::uintptr_t list = 0;
    const std::vector<std::uint32_t>* ids = nullptr;  // sorted, owned by t_gen_cache
};
thread_local GenLinks t_gen[8];
thread_local int t_gen_n = 0;
std::atomic<long long> g_gen_contains{0};

using LinkContainsFn = std::uint64_t(__fastcall*)(std::uintptr_t list, const std::uint32_t* id);
LinkContainsFn g_orig_link_contains = nullptr;
std::uintptr_t g_link_contains_addr = 0;

std::uint64_t __fastcall HookLinkContains(std::uintptr_t list, const std::uint32_t* id) {
    const std::uint64_t r = g_orig_link_contains(list, id);
    if ((r & 0xff) != 0 || t_gen_n == 0 || id == nullptr) return r;
    for (int k = 0; k < t_gen_n; ++k) {
        if (t_gen[k].list != list) continue;
        if (t_gen[k].ids != nullptr && std::binary_search(t_gen[k].ids->begin(), t_gen[k].ids->end(), *id)) {
            thread_local int pending = 0;
            if (++pending >= 4096) {
                g_gen_contains.fetch_add(pending, std::memory_order_relaxed);
                pending = 0;
            }
            return 1;
        }
        break;
    }
    return r;
}

// BuildBypassExits' insert into the thread's exit array: insert(array, position, ids, count).
using ExitInsertFn = void*(__fastcall*)(std::uintptr_t array, int pos, const std::uint32_t* ids, int count);
ExitInsertFn g_exit_insert = nullptr;

bool SafeExitInsert(std::uintptr_t tls, const std::uint32_t* ids, int count) {
    __try {
        const int at = *reinterpret_cast<const int*>(tls + kTlsExitCount);
        g_exit_insert(tls + kTlsExitData - 0x08, at, ids, count);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Adds to the exits of `system` (after the game's BuildBypassExits) the generated links of its anchors / stations up
// to `range`; the exit filters then apply the fleet's rules as before.
void AppendGeneratedExits(std::uintptr_t system, std::int64_t range, bool stations) {
    if (g_exit_insert == nullptr || system == 0 || range <= StoredLinkRange()) return;
    const std::uintptr_t tls = game::ExeTlsBlock();
    if (tls == 0) return;
    // per-thread cache of the generated lists: (bypass id, range in whole units, stations) -> sorted ids; cleared when the
    // bypasses / stations change or every 30 days (the activity of a bypass is read when a list is built)
    struct GenCache {
        long long sig = -1;
        std::int64_t date = -1;
        std::unordered_map<std::uint64_t, std::vector<std::uint32_t>> lists;
    };
    thread_local GenCache cache;
    const long long sig = NeighborSignature() * 31 + StationSignature();
    const std::int64_t date = SafeGameDate() / 30;  // a month: a daily clear made nearly every lookup a miss
    if (cache.sig != sig || cache.date != date) {
        cache.lists.clear();
        cache.sig = sig;
        cache.date = date;
    }
    const std::int64_t units = range / types::kFixedOne;
    const std::uint64_t range_key = static_cast<std::uint64_t>(units < 0x3fffffff ? units : 0x3fffffff);
    const std::uintptr_t ids = SafeReadPtr(system + 0x670);
    const int n = static_cast<int>(SafeReadPtr(system + 0x67c) & 0xffffffffu);
    long long added = 0;
    for (int i = 0; i < n && i < 256 && ids != 0; ++i) {
        const auto bid = static_cast<std::uint32_t>(SafeReadPtr(ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu);
        const std::uintptr_t b = game::BypassFromId(bid);
        if (b == 0 || !RuleLinked(b)) continue;
        const std::uint64_t key = (static_cast<std::uint64_t>(bid) << 32) | (range_key << 1) | (stations ? 1u : 0u);
        auto it = cache.lists.find(key);
        if (it == cache.lists.end()) {
            std::vector<std::uint32_t> v;
            ForEachGeneratedLink(b, range, stations, [&](std::uint32_t id) { v.push_back(id); });
            std::sort(v.begin(), v.end());
            it = cache.lists.emplace(key, std::move(v)).first;
        }
        const std::vector<std::uint32_t>& v = it->second;
        if (v.empty()) continue;
        if (t_gen_n < 8) {
            GenLinks& g = t_gen[t_gen_n++];
            g.list = b + 0x38;
            g.ids = &v;
        }
        if (SafeExitInsert(tls, v.data(), static_cast<int>(v.size()))) added += static_cast<long long>(v.size());
    }
    if (added > 0) {
        thread_local long long calls = 0, exits = 0;
        ++calls;
        exits += added;
        if (calls >= 4096) {
            g_gen_exit_calls.fetch_add(calls, std::memory_order_relaxed);
            g_gen_exits.fetch_add(exits, std::memory_order_relaxed);
            calls = exits = 0;
        }
    }
}

// Warp exit filter on the neighbour cache: for each exit of the system's warp bypass
// the squared distance and the distance are already known (binary search in the sorted
// list), so neither the bypass, its class nor any position is looked up per exit.
// Exits not in that list (vanilla bypasses, other warp types) go through KeepExit.
int SafeCompactWithList(std::uintptr_t tls, const ExitArray& a, const Rules& rules, const NeighborList& list,
                        bool list_own_range, std::uintptr_t list_type, const game::Pos* from, int* out_of_range,
                        ExitTimes* times) {
    int removed = 0;
    __try {
        const std::int64_t r2 = rules.warp_range * rules.warp_range;
        const bool list_usable = types::BypassUsableBy(list_type, rules.ftl, rules.jump);  // ftl_overhaul_users
        const std::uint32_t* ids = list.ids.data();
        const std::size_t n = list.ids.size();
        int w = 0;
        for (int i = 0; i < a.count; ++i) {
            const std::uint32_t id = a.data[i];
            const std::uint32_t* pos = std::lower_bound(ids, ids + n, id);
            bool keep;
            std::int64_t time = -1;
            if (pos != ids + n && *pos == id) {
                const std::size_t k = static_cast<std::size_t>(pos - ids);
                keep = list_usable && (list_own_range || list.d2[k] <= r2);
                if (keep && rules.warp_speed > 0) time = EdgeTime(list.dist[k], list_type, rules);
                if (!keep) ++*out_of_range;
            } else {
                std::int64_t d2 = -1;
                bool own_range = false;
                keep = KeepExit(game::BypassFromId(id), rules, from, out_of_range, &d2, &own_range);
                if (keep && d2 >= 0 && rules.warp_speed > 0) {
                    time = EdgeTime(static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(d2))), game::BypassType(game::BypassFromId(id)), rules);
                }
            }
            if (keep) {
                if (w < kMaxExitTimes) {
                    times->time[w] = time;
                    times->id[w] = id;
                }
                a.data[w++] = id;
            } else {
                ++removed;
            }
        }
        times->count = w < kMaxExitTimes ? w : kMaxExitTimes;
        *reinterpret_cast<int*>(tls + kTlsExitCount) = w;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    return removed;
}

int FilterWarpExitsCached(std::uintptr_t system, std::uintptr_t tls, const ExitArray& a, const Rules& rules,
                          int* out_of_range) {
    // The system's warp bypass (anchor or node) whose list produced the exits.
    const std::uintptr_t sys_ids = SafeReadPtr(system + 0x670);
    const int sys_n = static_cast<int>(SafeReadPtr(system + 0x67c) & 0xffffffffu);
    std::uintptr_t type = 0;
    std::uint32_t self = 0;
    for (int i = 0; i < sys_n && sys_ids != 0; ++i) {
        const auto id = static_cast<std::uint32_t>(SafeReadPtr(sys_ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu);
        const std::uintptr_t b = game::BypassFromId(id);
        if (b == 0) continue;
        const std::uintptr_t t = SafeReadPtr(b + 0x50);
        if (t != 0 && SafeBypassConnectionValue(b) == types::kConnectionWarp) {
            type = t;
            self = id;
            break;
        }
    }
    if (type == 0) return -2;
    const long long sig = NeighborSignature();
    game::Pos from{};
    const bool have_from = game::SystemPositionById(game::SystemId(system), &from);
    int result = -2;
    AcquireSRWLockShared(&g_nb_lock);
    for (const NeighborCache& c : g_nb_caches) {
        if (c.type != type || c.signature != sig) continue;
        const auto it = c.neighbors.find(self);
        if (it != c.neighbors.end()) {
            result = SafeCompactWithList(tls, a, rules, it->second, c.own_range, c.type, have_from ? &from : nullptr, out_of_range,
                                         &t_exit_times);
            if (result < 0) result = -2;  // exception: let the generic filter try
        }
        break;
    }
    ReleaseSRWLockShared(&g_nb_lock);
    return result;
}

// ---- A* for warp / jump / wormhole fleet searches: edge reweighting (user decision 2026-12-14) ----
// The vanilla fleet searches are Dijkstra (h = 0; the author's research notes "Поиск пути"): a warp fleet expanded ~300
// systems for one jump. PathEdgeCost 0x140f8a220(out, from, to, edge, params) is hooked: inside a target search
// (dispatcher copies, HookSearch 5..7) of a warp / jump / wormhole fleet it returns c + h(to) - h(from); Dijkstra then
// expands in A* order (g + h) and finds the same shortest path; HookSearch adds h(start) to the found cost. Every FTL
// type (2026-12-14: hyperspace too - one algorithm, only the edges and the estimate's numbers differ).
// h must be consistent (h(u) <= c(u,v) + h(v)):
//   F(d) = ceil(d / R) x C + slope(d) x 0.999 - R: the fleet's jump range (wormholes: the largest station range), C: the
//   least cost of one jump (bypass base 1e5; jump drives + their fixed windup / winddown), slope: the distance part of a
//   jump (warp: flight + windup / winddown by distance; jump drive: flight; wormholes: 0); every anchor / station edge
//   is at most R long; 0.999 absorbs the integer rounding.
//   Teleports (systems with a bypass that is no anchor / station: gateways, L-gates, natural wormholes, gate links,
//   own-range warp types, relays) may jump farther than R almost free: h = min(F(D), F(dE) + F(dT)), D = distance to
//   the target, dE = to the nearest teleport system, dT = from the target to its nearest teleport system.
// Danger x2 and storms only raise costs. Searches without one target and the country caches keep h = 0.
std::uintptr_t g_main_search_addr = 0;  // main dispatcher search copy (4.6.2 0x140f831c0)
using PathEdgeCostFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge,
                                                  std::uintptr_t params);
PathEdgeCostFn g_orig_path_edge_cost = nullptr;
std::atomic<long long> g_heur_searches{0}, g_heur_edges{0}, g_heur_negative{0};

struct HeurRules {
    std::int64_t range = 0;   // fixed point
    std::int64_t per_jump = 0;
    Rules rules{};
    int kind = 0;             // 1 warp, 2 jump drive, 3 wormhole, 4 hyperspace
    std::uintptr_t anchor_type = 0;
    std::int64_t lane_ratio = 1000000;  // hyperspace: least stored length / straight distance (x 1e6)
};
thread_local HeurRules t_heur_rules;
thread_local std::unordered_map<std::uint32_t, std::int64_t> t_heur_cache;
thread_local std::int64_t t_heur_dt = -1;  // target -> nearest teleport (fixed point), -1 = none

SRWLOCK g_tele_lock = SRWLOCK_INIT;

std::uint32_t g_tele_count = 0xffffffffu;
std::int64_t g_tele_date = -2;
std::uintptr_t g_anchor_type_ptr = 0;

// Teleport systems per FTL kind (0 hyperspace, 1 warp, 2 jump drive, 3 wormholes: only bypasses the fleet may use,
// ftl_overhaul_users) and each system's distance to the nearest one; rebuilt when the bypass table size or the day
// changes. The anchor type is kept for the warp slope.
struct TeleSet {
    std::vector<game::Pos> pos;
    std::unordered_map<std::uint32_t, std::int64_t> dist;
};
std::shared_ptr<const std::array<TeleSet, 5>> g_tele4;
thread_local std::shared_ptr<const std::array<TeleSet, 5>> t_heur_tele4;
thread_local int t_heur_kind_index = 0;

std::shared_ptr<const std::array<TeleSet, 5>> TeleportSystems() {
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    const auto count = table ? static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0u;
    const std::int64_t date = SafeGameDate();
    AcquireSRWLockShared(&g_tele_lock);
    if (g_tele4 && g_tele_count == count && g_tele_date == date) {
        auto r = g_tele4;
        ReleaseSRWLockShared(&g_tele_lock);
        return r;
    }
    ReleaseSRWLockShared(&g_tele_lock);
    auto sets = std::make_shared<std::array<TeleSet, 5>>();
    std::array<std::unordered_set<std::uint32_t>, 5> seen;
    std::unordered_map<std::string, int> by_type;
    std::uintptr_t anchor_type = 0;
    const Ftl kinds[4] = {Ftl::kHyper, Ftl::kWarp, Ftl::kWarp, Ftl::kWormhole};
    const bool jumps[4] = {false, false, true, false};
    const std::uintptr_t entries = table ? SafeReadPtr(table + 0x18) : 0;
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (b == 0 || (SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
        const std::uintptr_t type = SafeReadPtr(b + 0x50);
        const types::BypassClass cls = types::ClassifyBypassType(type);
        if (cls == types::BypassClass::kWarpNode) {
            if (anchor_type == 0) anchor_type = type;
            continue;
        }
        if (cls == types::BypassClass::kWormholeStation) {
            // country searches (set 4): a station links far almost free
            const std::uint32_t ssys = BypassOwnerSystemId(b);
            game::Pos sp{};
            if (ssys != 0xffffffffu && seen[4].insert(ssys).second && game::SystemPositionById(ssys, &sp)) (*sets)[4].pos.push_back(sp);
            continue;
        }
        const std::uint32_t sys = game::BypassSystemId(b);
        if (sys == 0xffffffffu) continue;
        game::Pos p{};
        bool have = false;
        if (seen[4].insert(sys).second && game::SystemPositionById(sys, &p)) (*sets)[4].pos.push_back(p);
        for (int k = 0; k < 4; ++k) {
            if (!types::BypassUsableBy(type, kinds[k], jumps[k]) || !seen[k].insert(sys).second) continue;
            if (!have) {
                if (!game::SystemPositionById(sys, &p)) break;
                have = true;
                ++by_type[game::BypassTypeKey(type)];
            }
            (*sets)[k].pos.push_back(p);
        }
    }
    ForEachSystem([&](std::uintptr_t sysp) {
        const auto id = static_cast<std::uint32_t>(SafeReadPtr(sysp + 8) & 0xffffffffu);
        game::Pos p{};
        if (!game::SystemPositionById(id, &p)) return;
        for (int k = 0; k < 5; ++k) {
            if ((*sets)[k].pos.empty()) continue;
            std::int64_t best2 = -1;
            for (const game::Pos& e : (*sets)[k].pos) {
                const std::int64_t dx = e.x - p.x, dy = e.y - p.y;
                const std::int64_t d2 = dx * dx + dy * dy;
                if (best2 < 0 || d2 < best2) best2 = d2;
            }
            (*sets)[k].dist[id] = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(best2)));
        }
    });
    static std::atomic<int> logs{0};
    if (logs.fetch_add(1, std::memory_order_relaxed) < 3) {
        std::string types_text;
        for (const auto& kv : by_type) types_text += kv.first + " " + std::to_string(kv.second) + ", ";
        FTL_LOG("path heuristic: teleport systems hyper %zu, warp %zu, jump %zu, wormhole %zu; types: %s", (*sets)[0].pos.size(),
                (*sets)[1].pos.size(), (*sets)[2].pos.size(), (*sets)[3].pos.size(), types_text.c_str());
    }
    AcquireSRWLockExclusive(&g_tele_lock);
    g_tele4 = sets;
    g_tele_count = count;
    g_tele_date = date;
    if (anchor_type != 0) g_anchor_type_ptr = anchor_type;
    ReleaseSRWLockExclusive(&g_tele_lock);
    return sets;
}

std::int64_t AnchorCostFromLength(std::int64_t len);

// Longest hyperlane of the galaxy (system + 0x650 lanes, 0x20 each, length + 0x10; fixed point as the positions -
// checked in the log), cached per galaxy and hyperlane total. 0 = unknown.
SRWLOCK g_lmax_lock = SRWLOCK_INIT;
std::int64_t g_lmax = 0;
std::uint64_t g_lmax_key = 0;

// The hyperlane length the game stores (+ 0x10) is a little shorter than the straight distance (2400000 vs 2400870):
// the estimate uses the straight distance, so it needs the least ratio length / straight distance of the galaxy and
// the longest hyperlane by straight distance (R). Ratio x 1e6.
std::int64_t g_lane_ratio = 0;

std::int64_t HyperMaxLane() {
    const std::uint64_t key = game::GalaxyGeneration() * 1000003ULL + static_cast<std::uint64_t>(g_lane_total.load(std::memory_order_relaxed));
    AcquireSRWLockShared(&g_lmax_lock);
    if (g_lmax_key == key && g_lmax > 0) {
        const std::int64_t r = g_lmax;
        ReleaseSRWLockShared(&g_lmax_lock);
        return r;
    }
    ReleaseSRWLockShared(&g_lmax_lock);
    std::int64_t lmax = 0, ratio = 1000000;
    ForEachSystem([&](std::uintptr_t sys) {
        const int n = static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu);
        const std::uintptr_t data = SafeReadPtr(sys + 0x650);
        game::Pos a{};
        const auto self = static_cast<std::uint32_t>(SafeReadPtr(sys + 8) & 0xffffffffu);
        if (!game::SystemPositionById(self, &a)) return;
        for (int k = 0; k < n && k < 4096 && data != 0; ++k) {
            const auto len = static_cast<std::int64_t>(SafeReadPtr(data + static_cast<std::uintptr_t>(k) * 0x20 + 0x10));
            const auto nb = static_cast<std::uint32_t>(SafeReadPtr(data + static_cast<std::uintptr_t>(k) * 0x20 + 8) & 0xffffffffu);
            game::Pos b{};
            if (!game::SystemPositionById(nb, &b)) continue;
            const std::int64_t dx = b.x - a.x, dy = b.y - a.y;
            const auto d = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
            if (d > lmax) lmax = d;
            if (d > 0 && len >= 0) {
                const std::int64_t r = len * 1000000 / d;
                if (r < ratio) ratio = r;
            }
        }
    });
    if (ratio < 0) ratio = 0;
    FTL_LOG("path heuristic: longest hyperlane %lld (straight, fixed point), least length / straight ratio %lld / 1000000",
            static_cast<long long>(lmax), static_cast<long long>(ratio));
    AcquireSRWLockExclusive(&g_lmax_lock);
    g_lmax = lmax;
    g_lane_ratio = ratio;
    g_lmax_key = key;
    ReleaseSRWLockExclusive(&g_lmax_lock);
    return lmax;
}

std::int64_t HeurF(std::int64_t d) {
    const HeurRules& hr = t_heur_rules;
    if (d <= 0) return 0;
    const std::int64_t n = hr.range > 0 ? (d + hr.range - 1) / hr.range : 1;
    std::int64_t slope = 0;
    if (hr.kind == 1 && hr.anchor_type != 0) slope = EdgeTime(d, hr.anchor_type, hr.rules);
    else if (hr.kind == 2 && hr.rules.warp_speed > 0) slope = d * 100000 / hr.rules.warp_speed;
    else if (hr.kind == 4) {
        // the length part of a hyperlane cost: by the fleet's speed, else the vanilla formula
        const std::int64_t len = d / 1000 * hr.lane_ratio / 1000;  // the stored length of a lane this long, at least
        slope = hr.rules.hyper_speed > 0 ? len * 100000 / hr.rules.hyper_speed
                                          : AnchorCostFromLength(len) - *reinterpret_cast<const std::int64_t*>(g_edge_cost_base_var) - 100000;
    }
    return n * hr.per_jump + slope / 1000 * 999;
}

std::int64_t HeurDist(std::int64_t ax, std::int64_t ay, std::int64_t bx, std::int64_t by) {
    const std::int64_t dx = bx - ax, dy = by - ay;
    return static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
}

std::int64_t HeurH(std::uintptr_t system) {
    const std::uint32_t id = game::SystemId(system);
    const auto it = t_heur_cache.find(id);
    if (it != t_heur_cache.end()) return it->second;
    game::Pos p{};
    std::int64_t h = 0;
    if (game::SystemPositionById(id, &p)) {
        h = HeurF(HeurDist(p.x, p.y, t_heur.tx, t_heur.ty));
        if (t_heur_dt >= 0 && t_heur_tele4) {
            const TeleSet& ts = (*t_heur_tele4)[t_heur_kind_index];
            const auto de = ts.dist.find(id);
            std::int64_t d = -1;
            if (de != ts.dist.end()) {
                d = de->second;
            } else {  // a system not in the table (rare): the slow way
                for (const game::Pos& e : ts.pos) {
                    const std::int64_t x = HeurDist(p.x, p.y, e.x, e.y);
                    if (d < 0 || x < d) d = x;
                }
            }
            if (d >= 0) {
                const std::int64_t ht = HeurF(d) + HeurF(t_heur_dt);
                if (ht < h) h = ht;
            }
        }
    }
    t_heur_cache.emplace(id, h);
    return h;
}

void HeurBegin(const Rules* rules, std::uintptr_t from, std::uintptr_t to) {
    t_heur.on = false;
    if (rules == nullptr || from == 0 || to == 0 || g_orig_path_edge_cost == nullptr) return;
    if (types::ModDefineFixed(types::ModDefine::kPathHeuristic) <= 0) return;
    HeurRules hr;
    hr.rules = *rules;
    if (rules->ftl == Ftl::kWarp && rules->jump) {
        if (rules->warp_range <= 0) return;
        hr.kind = 2;
        hr.range = rules->warp_range;
        hr.per_jump = 100000 + (rules->jump_k > 0 ? rules->jump_k : 0);
    } else if (rules->ftl == Ftl::kWarp) {
        if (rules->warp_range <= 0 || rules->warp_speed <= 0) return;
        hr.kind = 1;
        hr.range = rules->warp_range;
        hr.per_jump = 100000;
    } else if (rules->ftl == Ftl::kWormhole) {
        hr.kind = 3;
        // the owner's longest station range (the same value the exit filter checks), not the largest possible one
        hr.range = rules->warp_range > 0 && rules->warp_range < MaxWormholeRange() ? rules->warp_range : MaxWormholeRange();
        hr.per_jump = 100000 + rules->wh_open_own;  // the cheapest opening: into an own system
        if (hr.range <= 0) return;
    } else {
        // hyperspace: a hyperlane costs base + 1e5 + length x 1e5 / divisor (EdgeCost); R = the longest hyperlane
        if (g_edge_cost_base_var == 0) return;
        hr.kind = 4;
        hr.range = HyperMaxLane();
        AcquireSRWLockShared(&g_lmax_lock);
        hr.lane_ratio = g_lane_ratio;
        ReleaseSRWLockShared(&g_lmax_lock);
        // per jump: the fleet's windup + winddown + 1 (SafeFleetEdgeCost), else the vanilla define cost
        hr.per_jump = rules->hyper_speed > 0 ? rules->hyper_windup + rules->hyper_winddown + 100000
                                             : *reinterpret_cast<const std::int64_t*>(g_edge_cost_base_var) + 100000;
        if (hr.range <= 0 || hr.per_jump < 0) return;
    }
    game::Pos tp{};
    if (!game::SystemPositionById(game::SystemId(to), &tp)) return;
    t_heur_tele4 = TeleportSystems();
    t_heur_kind_index = hr.kind == 4 ? 0 : hr.kind;  // 1 warp, 2 jump, 3 wormhole, 0 hyper
    AcquireSRWLockShared(&g_tele_lock);
    hr.anchor_type = g_anchor_type_ptr;
    ReleaseSRWLockShared(&g_tele_lock);
    if (hr.kind == 1 && hr.anchor_type == 0) return;
    t_heur_rules = hr;
    t_heur_cache.clear();
    t_heur_dt = -1;
    for (const game::Pos& e : (*t_heur_tele4)[t_heur_kind_index].pos) {
        const std::int64_t d = HeurDist(tp.x, tp.y, e.x, e.y);
        if (t_heur_dt < 0 || d < t_heur_dt) t_heur_dt = d;
    }
    t_heur.tx = tp.x;
    t_heur.ty = tp.y;
    t_heur.on = true;
    t_heur.h_start = HeurH(from);
    g_heur_searches.fetch_add(1, std::memory_order_relaxed);
}

// ---- A* for the country path cache A (length) - 2026-12-14 ----
// Cache A (Country::PathCache 0x14083c920 -> Dijkstra 0x140841cf0) answers "path length from system A to system B"
// for a country (empire distance, outpost cost, AI): one target, edge costs EdgeCost (no fleet: hyperlanes; a hidden
// anchor like a hyperlane of the same length; other bypasses by their type). PathCacheFor sets the target; HookStepTime
// adds h(to) - h(from). The search stores every sub-path of the found path in the cache (Dijkstra::Expand 0x14084d920:
// g[j] - g[i]): the hook of Expand turns each node's g back into the true cost (g' + h(start) - h(node)) first.
// h = min(F(D), F(dE) + F(dT)): F(d) = ceil(d / R) x C + the length part of a hyperlane cost for d x the least
// length / straight ratio; R = the longest hyperlane (straight), at least NEIGHBOR_DISTANCE (anchor links of these
// searches); C = HYPERLANE_WINDUP + 1e5; teleports: every system with a bypass that is no anchor (stations too).
thread_local std::unordered_map<std::uint32_t, std::int64_t> t_cheur_cache;
thread_local std::int64_t t_cheur_dt = -1;
thread_local std::int64_t t_cheur_r = 0, t_cheur_c = 0, t_cheur_ratio = 1000000;
std::atomic<long long> g_cheur_searches{0};

std::int64_t CountryHeurF(std::int64_t d) {
    if (d <= 0) return 0;
    const std::int64_t n = t_cheur_r > 0 ? (d + t_cheur_r - 1) / t_cheur_r : 1;
    const std::int64_t len = d / 1000 * t_cheur_ratio / 1000;
    const std::int64_t slope = AnchorCostFromLength(len) - t_cheur_c;
    return n * t_cheur_c + (slope > 0 ? slope / 1000 * 999 : 0);
}

std::int64_t CountryHeurH(std::uintptr_t system) {
    const std::uint32_t id = game::SystemId(system);
    const auto it = t_cheur_cache.find(id);
    if (it != t_cheur_cache.end()) return it->second;
    game::Pos p{};
    std::int64_t h = 0;
    if (game::SystemPositionById(id, &p)) {
        h = CountryHeurF(HeurDist(p.x, p.y, t_cheur.tx, t_cheur.ty));
        if (t_cheur_dt >= 0 && t_heur_tele4) {
            const TeleSet& ts = (*t_heur_tele4)[4];
            const auto de = ts.dist.find(id);
            std::int64_t d = -1;
            if (de != ts.dist.end()) {
                d = de->second;
            } else {
                for (const game::Pos& e : ts.pos) {
                    const std::int64_t x = HeurDist(p.x, p.y, e.x, e.y);
                    if (d < 0 || x < d) d = x;
                }
            }
            if (d >= 0) {
                const std::int64_t ht = CountryHeurF(d) + CountryHeurF(t_cheur_dt);
                if (ht < h) h = ht;
            }
        }
    }
    t_cheur_cache.emplace(id, h);
    return h;
}

// System an edge of `system` leads to (hyperlane: its neighbour; bypass: the exit bypass's system), 0xffffffff unknown.
std::uint32_t StepTargetSystem(std::uintptr_t system, int edge) {
    const int lanes = static_cast<int>(SafeReadPtr(system + 0x65c) & 0xffffffffu);
    if (edge >= 0 && edge < lanes) {
        const std::uintptr_t data = SafeReadPtr(system + 0x650);
        return data ? static_cast<std::uint32_t>(SafeReadPtr(data + static_cast<std::uintptr_t>(edge) * 0x20 + 8) & 0xffffffffu)
                    : 0xffffffffu;
    }
    const std::uint32_t id = SafeTlsExitId(edge - lanes);
    const std::uintptr_t b = game::BypassFromId(id);
    if (b == 0) return 0xffffffffu;
    if (types::ClassifyBypassType(game::BypassType(b)) == types::BypassClass::kWormholeStation) return BypassOwnerSystemId(b);
    return game::BypassSystemId(b);
}

bool CountrySeesByDistance(std::uintptr_t country);
// Starts A* for a cache A search a -> b (false: not possible, plain Dijkstra).
bool CountryHeurBegin(std::uintptr_t country, std::uintptr_t a, std::uintptr_t b) {
    if (types::ModDefineFixed(types::ModDefine::kPathHeuristic) <= 0 || g_edge_cost_base_var == 0 || t_conquest.on) return false;
    game::Pos tp{};
    if (a == 0 || b == 0 || !game::SystemPositionById(game::SystemId(b), &tp)) return false;
    std::int64_t r = HyperMaxLane();
    const std::int64_t nd = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    if (CountrySeesByDistance(country) && nd > r) r = nd;
    if (r <= 0) return false;
    t_cheur_r = r;
    t_cheur_c = static_cast<std::int64_t>(SafeReadPtr(g_edge_cost_base_var)) + 100000;
    AcquireSRWLockShared(&g_lmax_lock);
    t_cheur_ratio = g_lane_ratio > 0 ? g_lane_ratio : 1000000;
    ReleaseSRWLockShared(&g_lmax_lock);
    t_heur_tele4 = TeleportSystems();
    t_cheur_dt = -1;
    for (const game::Pos& e : (*t_heur_tele4)[4].pos) {
        const std::int64_t d = HeurDist(tp.x, tp.y, e.x, e.y);
        if (t_cheur_dt < 0 || d < t_cheur_dt) t_cheur_dt = d;
    }
    t_cheur_cache.clear();
    t_cheur.tx = tp.x;
    t_cheur.ty = tp.y;
    t_cheur.on = true;
    t_cheur.h_start = CountryHeurH(a);
    g_cheur_searches.fetch_add(1, std::memory_order_relaxed);
    return true;
}

// Dijkstra::Expand(out, target node, ?, list, ...): nodes {System*, parent, g}; g back to the true cost first.
using DijkstraExpandFn = void(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                           std::uintptr_t, std::uintptr_t, std::uintptr_t);
DijkstraExpandFn g_orig_dijkstra_expand = nullptr;

void SafeTrueNodeCosts(std::uintptr_t node) {
    __try {
        for (int i = 0; i < 100000 && node != 0; ++i) {
            const std::uintptr_t sys = *reinterpret_cast<const std::uintptr_t*>(node);
            auto* g = reinterpret_cast<std::int64_t*>(node + 0x10);
            if (sys != 0) *g = *g + t_cheur.h_start - CountryHeurH(sys);
            node = *reinterpret_cast<const std::uintptr_t*>(node + 8);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall HookDijkstraExpand(std::uintptr_t a1, std::uintptr_t node, std::uintptr_t a3, std::uintptr_t a4,
                                   std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7, std::uintptr_t a8) {
    if (t_cheur.on && !t_active.on && node != 0) SafeTrueNodeCosts(node);
    g_orig_dijkstra_expand(a1, node, a3, a4, a5, a6, a7, a8);
}

std::int64_t* __fastcall HookPathEdgeCost(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge,
                                          std::uintptr_t params) {
    std::int64_t* r = g_orig_path_edge_cost(out, from, to, edge, params);
    if (t_edge_kind >= 0) g_kind_edges[t_edge_kind].fetch_add(1, std::memory_order_relaxed);
    if (t_heur.on && out != nullptr && from != 0 && to != 0 && *out < kForbiddenEdgeCost) {
        const std::int64_t raw = *out;
        const std::int64_t hf = HeurH(from), ht = HeurH(to);
        const std::int64_t c = raw + ht - hf;
        if (c < 0) {
            // inconsistent estimate (must not happen): the edge stays at 0, the path may be not the shortest
            if (g_heur_negative.fetch_add(1, std::memory_order_relaxed) < 20) {
                FTL_LOG("path heuristic: negative edge (kind %d) 0x%08x -> 0x%08x edge %d: cost %lld, h %lld -> %lld",
                        t_heur_rules.kind, game::SystemId(from), game::SystemId(to), edge, static_cast<long long>(raw),
                        static_cast<long long>(hf), static_cast<long long>(ht));
            }
        }
        *out = c > 0 ? c : 0;
        g_heur_edges.fetch_add(1, std::memory_order_relaxed);
    }
    return r;
}

// ---- Links between wormhole stations and anchors ----
// A station may link (both ways) with every anchor whose system is within WORMHOLE_MAX_RANGE of the station's system, in
// the same hyperlane island; stored are only the links within NEIGHBOR_DISTANCE, the longer ones are generated (Links by
// rules). A wormhole fleet jumps station -> anchor (out of the station system) or anchor -> station (into it).
bool StationAnchorLinkOk(std::uintptr_t station, std::uintptr_t anchor) {
    if (station == 0 || anchor == 0 || station == anchor) return false;
    const std::uint32_t ss = BypassOwnerSystemId(station);
    const std::uint32_t as = game::BypassSystemId(anchor) != 0xffffffffu ? game::BypassSystemId(anchor)
                                                                      : BypassOwnerSystemId(anchor);
    if (ss == as) return false;
    game::Pos a{}, b{};
    if (!game::SystemPositionById(ss, &a) || !game::SystemPositionById(as, &b)) return false;
    const std::int64_t dx = b.x - a.x, dy = b.y - a.y;
    if (dx * dx + dy * dy > MaxWormholeRange() * MaxWormholeRange()) return false;
    AcquireSRWLockShared(&g_nb_lock);
    const bool same = SameIslandLocked(IslandOfLocked(ss), IslandOfLocked(as));
    ReleaseSRWLockShared(&g_nb_lock);
    return same;
}

// Stored station <-> anchor links (within NEIGHBOR_DISTANCE): the stored list of the anchor of the station's system
// (same island, not the station's own system - as StationAnchorLinkOk). Anchor -> stations: the inverse, cached until
// the stations or the bypasses change.
void AppendStationAnchors(std::uintptr_t station, std::uintptr_t list, bool include_inactive) {
    const std::uintptr_t a = AnchorOfSystem(BypassOwnerSystemId(station));
    if (a == 0) return;
    std::vector<std::uint32_t> ids;
    WithNeighborList(game::BypassType(a), static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu),
                     [&](const NeighborList& l) { ids = l.stored; });
    for (std::uint32_t id : ids) {
        const std::uintptr_t b = game::BypassFromId(id);
        if (b == 0 || types::ClassifyBypassType(game::BypassType(b)) != types::BypassClass::kWarpNode) continue;
        if (!include_inactive && (SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
        g_append_id(list, &id);
    }
}

SRWLOCK g_anchor_st_lock = SRWLOCK_INIT;
long long g_anchor_st_sig = -1;
std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> g_anchor_st;  // anchor id -> station ids (sorted)

void AppendAnchorStations(std::uintptr_t anchor, std::uintptr_t list) {
    const long long sig = NeighborSignature() * 31 + StationSignature();
    AcquireSRWLockShared(&g_anchor_st_lock);
    const bool fresh = g_anchor_st_sig == sig;
    ReleaseSRWLockShared(&g_anchor_st_lock);
    if (!fresh) {
        std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> m;
        for (std::uint32_t sid : SortedStationIds()) {
            const std::uintptr_t st = game::BypassFromId(sid);
            if (st == 0) continue;
            const std::uintptr_t a = AnchorOfSystem(BypassOwnerSystemId(st));
            if (a == 0) continue;
            WithNeighborList(game::BypassType(a), static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu),
                             [&](const NeighborList& l) {
                                 for (std::uint32_t id : l.stored) m[id].push_back(sid);
                             });
        }
        AcquireSRWLockExclusive(&g_anchor_st_lock);
        g_anchor_st.swap(m);
        g_anchor_st_sig = sig;
        ReleaseSRWLockExclusive(&g_anchor_st_lock);
    }
    const auto self = static_cast<std::uint32_t>(SafeReadPtr(anchor + 8) & 0xffffffffu);
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_anchor_st_lock);
    const auto it = g_anchor_st.find(self);
    if (it != g_anchor_st.end()) ids = it->second;
    ReleaseSRWLockShared(&g_anchor_st_lock);
    for (std::uint32_t id : ids) g_append_id(list, &id);
}

void __fastcall HookGetConnections(std::uintptr_t bypass, std::uintptr_t list, std::uintptr_t flag) {
    // Wormhole station: its stored links (anchors within NEIGHBOR_DISTANCE, same island).
    if (bypass != 0 && SafeBypassConnectionValue(bypass) == types::kConnectionWormhole) {
        if (g_append_id != nullptr) AppendStationAnchors(bypass, list, (flag & 0xff) != 0);
        return;
    }
    if (bypass == 0 || SafeBypassConnectionValue(bypass) != types::kConnectionWarp || g_append_id == nullptr) {
        g_orig_get_connections(bypass, list, flag);
        return;
    }
    const std::uintptr_t type = SafeReadPtr(bypass + 0x50);
    const auto self = static_cast<std::uint32_t>(SafeReadPtr(bypass + 8));
    const bool include_inactive = (flag & 0xff) != 0;
    long long appended = 0;
    // warp anchors (not own-range types): only the neighbour links (Links by rules)
    const bool rule_linked = types::ClassifyBypassType(type) == types::BypassClass::kWarpNode;
    const std::int64_t nd = StoredLinkRange();
    (void)nd;
    WithNeighborList(type, self, [&](const NeighborList& l) {
        const std::vector<std::uint32_t>& ids = rule_linked ? l.stored : l.ids;
        for (std::size_t k = 0; k < ids.size(); ++k) {
            const std::uintptr_t b = game::BypassFromId(ids[k]);
            if (b == 0 || b == bypass || SafeReadPtr(b + 0x50) != type) continue;
            if (!include_inactive && (SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
            g_append_id(list, &ids[k]);
            ++appended;
        }
    });
    g_warp_links.fetch_add(appended, std::memory_order_relaxed);
    // Anchors (not own-range types) are also linked with the wormhole stations within range.
    if (types::ClassifyBypassType(type) == types::BypassClass::kWarpNode) AppendAnchorStations(bypass, list);
}

// CanConnect(a, b, include_inactive): vanilla answers "yes" for values > 5 after its
// own checks (a != b, b active, same type). For warp add: systems within the
// largest warp range. Runs in the game's worker threads (daily rebuild): reads only.
using CanConnectFn = bool(__fastcall*)(std::uintptr_t a, std::uintptr_t b, char include_inactive);
CanConnectFn g_orig_can_connect = nullptr;

bool __fastcall HookCanConnect(std::uintptr_t a, std::uintptr_t b, char include_inactive) {
    if (a != 0 && b != 0) {
        const int ca = SafeBypassConnectionValue(a);
        const int cb = SafeBypassConnectionValue(b);
        if (ca == types::kConnectionWormhole || cb == types::kConnectionWormhole) {
            // station <-> anchor only (vanilla would refuse: different types)
            const std::int64_t nd = StoredLinkRange();
            if (ca == types::kConnectionWormhole && cb == types::kConnectionWarp &&
                types::ClassifyBypassType(game::BypassType(b)) == types::BypassClass::kWarpNode) {
                const std::int64_t d2 = StationAnchorD2(a, b);
                return d2 >= 0 && d2 <= nd * nd;
            }
            if (cb == types::kConnectionWormhole && ca == types::kConnectionWarp &&
                types::ClassifyBypassType(game::BypassType(a)) == types::BypassClass::kWarpNode) {
                const std::int64_t d2 = StationAnchorD2(b, a);
                return d2 >= 0 && d2 <= nd * nd;
            }
            return false;
        }
    }
    const bool ok = g_orig_can_connect(a, b, include_inactive);
    if (!ok || a == 0 || b == 0 || SafeBypassConnectionValue(a) != types::kConnectionWarp) return ok;
    game::Pos pa{}, pb{};
    if (!game::SystemPositionById(game::BypassSystemId(a), &pa) ||
        !game::SystemPositionById(game::BypassSystemId(b), &pb)) {
        return false;
    }
    const std::int64_t dx = pb.x - pa.x;
    const std::int64_t dy = pb.y - pa.y;
    // warp anchors: the stored links only (NEIGHBOR_DISTANCE; Links by rules); own-range types: their range
    const std::uintptr_t ta = game::BypassType(a);
    const std::int64_t r = types::ClassifyBypassType(ta) == types::BypassClass::kWarpNode ? StoredLinkRange() : types::LinkRange(ta);
    const std::int64_t d2 = dx * dx + dy * dy;
    const bool in_range = d2 <= r * r;
    (in_range ? g_warp_links : g_warp_links_far).fetch_add(1, std::memory_order_relaxed);
    if (!in_range) return false;
    AcquireSRWLockShared(&g_nb_lock);
    const bool same =
        SameIslandLocked(IslandOfLocked(game::BypassSystemId(a)), IslandOfLocked(game::BypassSystemId(b)));
    ReleaseSRWLockShared(&g_nb_lock);
    return same;
}

// ---- create_bypass in ambient object scope ----
// The effect's allowed scopes come from the virtual function in slot +0x88 of its
// class table (constant mask; 1 = megastructure, 1024 = ambient object, 0 = any).
// All three "Wrong scope for effect" checks read that slot. The table belongs to
// create_bypass only (one reference, in its creator), so its slot is replaced with
// a function that also allows ambient objects. The effect itself only needs a
// spatial object as owner and registers the bypass in the owner's system.
constexpr std::uintptr_t kEffectScopeSlot = 0x88;
constexpr std::uint64_t kScopeMegastructure = 1;
constexpr std::uint64_t kScopeAmbientObject = 1024;
constexpr std::uint64_t kScopeShip = 8;  // wormhole stations are immobile ships (owner type 0)

std::uint64_t __fastcall CreateBypassScopes(std::uintptr_t /*effect*/) {
    return kScopeMegastructure | kScopeAmbientObject | kScopeShip;
}

bool PatchCreateBypassScopes() {
    // Creator +0x31: 48 8D 05 disp32  LEA RAX,[rip+disp] = class table
    const std::uintptr_t creator = Addr("CreateBypassEffect::Create");
    const auto* c = reinterpret_cast<const unsigned char*>(creator);
    if (c[0x31] != 0x48 || c[0x32] != 0x8D || c[0x33] != 0x05) {
        FTL_LOG("create_bypass: unexpected bytes at creator+0x31");
        return false;
    }
    const std::uintptr_t vtable = sig::RipTarget(creator + 0x34, creator + 0x38);
    auto* slot = reinterpret_cast<std::uintptr_t*>(vtable + kEffectScopeSlot);
    // The original slot must be "MOV EAX,1; RET".
    const auto* f = reinterpret_cast<const unsigned char*>(*slot);
    static const unsigned char kMovEax1Ret[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    if (std::memcmp(f, kMovEax1Ret, sizeof(kMovEax1Ret)) != 0) {
        FTL_LOG("create_bypass: scope slot is not 'return 1' (%p): not patched", reinterpret_cast<void*>(*slot));
        return false;
    }
    DWORD old = 0;
    if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &old)) {
        FTL_LOG("create_bypass: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    *slot = reinterpret_cast<std::uintptr_t>(&CreateBypassScopes);
    VirtualProtect(slot, sizeof(*slot), old, &old);
    FTL_LOG("create_bypass: table rva 0x%llx, scope slot patched: megastructure + ambient object + ship",
            static_cast<unsigned long long>(vtable - sig::ModuleBase()));
    return true;
}

// ---- RegisterBypassInSystem(bypass): put warp anchors on the system edge ----
// Called when a bypass is created (create_bypass, spawn_*) and when caches are
// rebuilt (game start / load). For our warp anchors held by an ambient object
// (owner type not megastructure 6 / natural wormhole 7) the holder is moved to the
// system's outer radius (system + 0x1220, fixed point; +0x1218 = inner radius, the
// range vanilla random_pos uses). Deterministic: integer math, direction from the
// system id; idempotent (same position every time).
using RegisterBypassFn = void(__fastcall*)(std::uintptr_t bypass);
RegisterBypassFn g_orig_register_bypass = nullptr;
std::atomic<long long> g_anchors_placed{0};

// Unit vectors x 100000 for 8 directions.
const std::int64_t kDir[8][2] = {{100000, 0},  {70711, 70711},   {0, 100000},  {-70711, 70711},
                                 {-100000, 0}, {-70711, -70711}, {0, -100000}, {70711, -70711}};

void SafePlaceAnchor(std::uintptr_t bypass) {
    __try {
        const std::uint32_t owner_type = *reinterpret_cast<const std::uint32_t*>(bypass + 0x60);
        const std::uint32_t owner_id = *reinterpret_cast<const std::uint32_t*>(bypass + 0x64);
        if (owner_type == 6 || owner_type == 7) return;  // megastructure / natural wormhole: keep
        const std::uint32_t system_id = game::BypassSystemId(bypass);
        const std::uintptr_t system = game::SystemFromId(system_id);
        if (system == 0) return;
        const std::uintptr_t coord = game::SpatialObjectCoordinate(owner_type, owner_id);
        if (coord == 0) return;
        const std::int64_t outer = *reinterpret_cast<const std::int64_t*>(system + 0x1220);
        [[maybe_unused]] const std::int64_t inner = *reinterpret_cast<const std::int64_t*>(system + 0x1218);
        if (outer <= 0 || outer > 5000 * types::kFixedOne) return;
        const std::int64_t* d = kDir[system_id % 8];
        auto* x = reinterpret_cast<std::int64_t*>(coord + 8);
        auto* y = reinterpret_cast<std::int64_t*>(coord + 0x10);
        [[maybe_unused]] const std::int64_t old_x = *x;
        [[maybe_unused]] const std::int64_t old_y = *y;
        *x = outer * d[0] / 100000;
        *y = outer * d[1] / 100000;
        g_anchors_placed.fetch_add(1, std::memory_order_relaxed);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("anchor: exception while placing");
    }
}

// Wormhole gate links (natural wormholes, owner type 7) are spawned by the script at a random
// spot of the system; the DLL moves each one to the wormhole gate (megastructure
// ftl_wormhole_gate) of its system, so the fleets jump at the gate. Megastructures: table
// read by a small lookup function (signature below), type object at mega + 0x178 (the
// is_megastructure_type trigger compares it), its key string at type + 0x28 (database
// objects; + 0x20 also checked). Coordinates are copied (integers): deterministic.
void SafeCopyStdString(std::uintptr_t str, char* out, std::size_t cap);
std::uintptr_t g_mega_table_var = 0;

bool SafeIsGateType(std::uintptr_t type) {
    char key[64];
    for (std::uintptr_t off : {0x28, 0x20}) {
        SafeCopyStdString(type + off, key, sizeof(key));
        if (std::strcmp(key, "ftl_wormhole_gate") == 0) return true;
    }
    return false;
}

void SafePlaceGateLink(std::uintptr_t bypass) {
    __try {
        if (g_mega_table_var == 0 || *reinterpret_cast<const std::uint32_t*>(bypass + 0x60) != 7) return;
        const std::uint32_t wh_id = *reinterpret_cast<const std::uint32_t*>(bypass + 0x64);
        const std::uint32_t system_id = game::BypassSystemId(bypass);
        const std::uintptr_t wh = game::SpatialObjectCoordinate(7, wh_id);
        const std::uintptr_t table = *reinterpret_cast<const std::uintptr_t*>(g_mega_table_var);
        if (wh == 0 || table == 0 || system_id == 0xffffffffu) return;
        const auto count = *reinterpret_cast<const std::uint32_t*>(table + 0x20);
        const std::uintptr_t entries = *reinterpret_cast<const std::uintptr_t*>(table + 0x18);
        for (std::uint32_t i = 0; i < count && i < 100000 && entries != 0; ++i) {
            const std::uintptr_t mega = *reinterpret_cast<const std::uintptr_t*>(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (mega == 0) continue;
            const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(mega + 0x178);
            if (type == 0 || !SafeIsGateType(type)) continue;
            const std::uintptr_t gc = game::SpatialObjectCoordinate(6, *reinterpret_cast<const std::uint32_t*>(mega + 8));
            if (gc == 0 || *reinterpret_cast<const std::uint32_t*>(gc + 0x20) != system_id) continue;
            const std::int64_t x = *reinterpret_cast<const std::int64_t*>(gc + 8);
            const std::int64_t y = *reinterpret_cast<const std::int64_t*>(gc + 0x10);
            *reinterpret_cast<std::int64_t*>(wh + 8) = x;
            *reinterpret_cast<std::int64_t*>(wh + 0x10) = y;
            return;
        }
        FTL_LOG("wormhole gate: no gate found in system 0x%08x for link wormhole 0x%08x", system_id, wh_id);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("wormhole gate: exception while placing a link wormhole");
    }
}

bool ResolveMegaTable() {
    const sig::Match m = sig::Find(
        "40 53 48 83 EC 40 4C 8B 05 ?? ?? ?? ?? 48 8B DA 44 8B 51 20 4C 8B C9 4D 85 C0 74 27 41 8B C2 25 FF FF FF 00 41 3B 40 20");
    FTL_LOG("sig %-26s matches=%d rva=0x%llx", "MegastructureLookup", m.count,
            static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
    if (m.count != 1) return false;
    g_mega_table_var = sig::RipTarget(m.address + 9, m.address + 13);
    return true;
}

// neighbour update around a station bypass that appeared / disappeared / moved (defined with the
// neighbour hooks)
void MarkNeighboursAround(std::uint32_t system_id, std::uint32_t owner_id);

void __fastcall HookRegisterBypass(std::uintptr_t bypass) {
    g_orig_register_bypass(bypass);
    if (bypass == 0) return;
    const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(bypass));
    if (cls == types::BypassClass::kWormholeStation) {
        // placement is the script's (ftl_create_wormhole_station / _at_edge); the DLL keeps the ship where it is
        g_station_registrations.fetch_add(1, std::memory_order_release);
        MarkNeighboursAround(game::BypassSystemId(bypass), StationOwnerId(bypass));
    }
    if (cls == types::BypassClass::kWormholeGateLink) {
        SafePlaceGateLink(bypass);
        return;
    }
    if (cls == types::BypassClass::kWarpOwnRange) {
        // a rebuilt bypass may reuse a freed slot of the bypass table: count it so the neighbour
        // cache is rebuilt and the new bypass gets its links
        g_own_range_registrations.fetch_add(1, std::memory_order_release);
        return;
    }
    if (cls != types::BypassClass::kWarpNode) return;
    g_warp_registrations.fetch_add(1, std::memory_order_release);
    SafePlaceAnchor(bypass);
}

// ---- Galaxy map: no icons for hidden warp anchors ----
// BuildBypassIcons(map, ?, entry, ...) draws one icon per bypass of the system
// *entry[0] (system + 0x670 ids, + 0x67c count); the only other system field it
// reads is + 0x1598. The system list itself is shared with the path searches
// (worker threads), so it is never changed: for systems with hidden anchors the
// function gets a private copy of the system object with a filtered list, by
// swapping entry[0] (a UI-thread structure) for the duration of the call.
using BuildIconsFn = void(__fastcall*)(std::uintptr_t, int, std::uintptr_t*, std::uintptr_t, std::uintptr_t,
                                       std::uintptr_t);
BuildIconsFn g_orig_build_icons = nullptr;
constexpr std::size_t kSystemCopySize = 0x15a0;  // covers + 0x670 / + 0x67c / + 0x1598
constexpr std::uint32_t kOwnerAmbient = 1;
std::atomic<long long> g_icons_hidden{0};

bool IsHiddenAnchor(std::uint32_t bypass_id) {
    const std::uintptr_t b = game::BypassFromId(bypass_id);
    if (b == 0) return false;
    const std::uintptr_t type = SafeReadPtr(b + 0x50);
    if (type == 0) return false;
    const types::BypassClass cls = types::ClassifyBypassType(type);
    if (cls != types::BypassClass::kWarpNode) return false;
    return (SafeReadPtr(b + 0x60) & 0xffffffffu) == kOwnerAmbient;  // + 0x60 = owner type (uint32)
}

struct SystemCopy {
    alignas(16) unsigned char bytes[kSystemCopySize] = {};
    std::uint32_t ids[256] = {};
};
thread_local SystemCopy* t_system_copy = nullptr;

// Fills the copy; returns the number of hidden ids (0 = nothing to hide), -1 on error.
int SafeMakeFilteredCopy(std::uintptr_t system, SystemCopy* copy) {
    __try {
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(system + 0x670);
        const int n = *reinterpret_cast<const int*>(system + 0x67c);
        if (ids == nullptr || n <= 0 || n > 256) return 0;
        int kept = 0;
        for (int i = 0; i < n; ++i) {
            if (!IsHiddenAnchor(ids[i])) copy->ids[kept++] = ids[i];
        }
        if (kept == n) return 0;
        // Only the three fields the icon builder reads; the rest of the buffer stays zero.
        *reinterpret_cast<std::uint32_t*>(copy->bytes + 0x1598) = *reinterpret_cast<const std::uint32_t*>(system + 0x1598);
        *reinterpret_cast<std::uint32_t**>(copy->bytes + 0x670) = copy->ids;
        *reinterpret_cast<int*>(copy->bytes + 0x67c) = kept;
        return n - kept;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

void __fastcall HookBuildIcons(std::uintptr_t map, int a2, std::uintptr_t* entry, std::uintptr_t a4,
                               std::uintptr_t a5, std::uintptr_t a6) {
    const std::uintptr_t system = entry ? SafeReadPtr(reinterpret_cast<std::uintptr_t>(entry)) : 0;
    if (system == 0) {
        g_orig_build_icons(map, a2, entry, a4, a5, a6);
        return;
    }
    if (t_system_copy == nullptr) t_system_copy = new SystemCopy();  // zero-initialised
    const int hidden = SafeMakeFilteredCopy(system, t_system_copy);
    if (hidden <= 0) {
        g_orig_build_icons(map, a2, entry, a4, a5, a6);
        return;
    }
    g_icons_hidden.fetch_add(hidden, std::memory_order_relaxed);
    entry[0] = reinterpret_cast<std::uintptr_t>(t_system_copy->bytes);
    g_orig_build_icons(map, a2, entry, a4, a5, a6);
    entry[0] = system;
}

// ---- CountryKnowsBypass(country, bypass) -> bool ----
// Vanilla answers from the country's per-bypass knowledge bytes (country + 0x1d0), filled by the game's
// own check 0x1406ef480 when it rebuilds the cache. Measured 2026-12-06 (4.6.1): every country, hyper
// ones too, gets the byte for every hidden warp anchor (requires_exploration = no, always_active,
// country_can_use = always), unexplored systems included, and the anchors are in every country's
// usable_bypasses (+0x3930); right after loading the byte array is empty until the first rebuild.
// For hidden anchors this hook answers the DLL's anchor knowledge (CountryKnowsAnchors) / active state.
std::atomic<long long> g_anchor_known{0};

bool SafeBypassActive(std::uintptr_t bypass) {
    __try {
        return *reinterpret_cast<const unsigned char*>(bypass + 0x68) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool IsHiddenAnchorPtr(std::uintptr_t b) {
    // Direct reads: the game passes valid bypass objects to CountryKnowsBypass.
    if (*reinterpret_cast<const std::uint32_t*>(b + 0x60) != kOwnerAmbient) return false;  // owner type
    const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(b + 0x50);
    return type != 0 && types::ClassifyBypassType(type) == types::BypassClass::kWarpNode;
}

// The warp anchors are known only to warp / wormhole countries, countries with the flag
// ftl_knows_warp_anchors and countries with a warp / subspace / wormhole drive technology (defined with
// the FTL technologies).
bool CountryKnowsAnchors(std::uintptr_t country);

bool __fastcall HookKnowsBypass(std::uintptr_t country, std::uintptr_t bypass) {
    if (bypass != 0) {
        if (IsHiddenAnchorPtr(bypass)) {
            g_anchor_known.fetch_add(1, std::memory_order_relaxed);
            // known = active, and only to countries that can use anchors (user decision 2026-12-06; the bypass
            // type's prerequisites only gate using it, not knowing - the neighbour rule asks knowing)
            return SafeBypassActive(bypass) && CountryKnowsAnchors(country);
        }
        // Wormhole stations: known when active (the country cache is rebuilt only daily; the
        // owner check is done by the exit filter).
        if (SafeBypassConnectionValue(bypass) == types::kConnectionWormhole) return SafeBypassActive(bypass);
    }
    return g_orig_knows_bypass(country, bypass);
}

// ---- GetJumpWindup / GetJumpWinddown(segment, ?) -> ticks ----
// Segment (as GetSegmentTravelTime): +0x08 coordinate "from" (space +0x28), +0x30
// target system, +0x34 fleet id, +0x38 method (1 = bypass), +0x3c entry bypass id.
// For warp jumps (entry = our warp bypass, warp fleet): 1.9 formula, distance between
// the systems x WARP_WINDUP / WARP_WINDDOWN per unit x (1 + ship_warp_*_mult).
using JumpPhaseFn = std::uint64_t(__fastcall*)(std::uintptr_t seg, std::uintptr_t x);
JumpPhaseFn g_orig_windup = nullptr;
JumpPhaseFn g_orig_winddown = nullptr;

// Returns the distance (fixed point) and fills the fleet info, or -1 if not a warp jump.
std::int64_t SafeWarpJumpDistance(std::uintptr_t seg, types::FleetFtlInfo* info) {
    __try {
        if (!SegmentIsWarpJump(seg)) return -1;
        const std::uintptr_t fleet = game::FleetFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x34));
        if (fleet != 0) {
            *info = types::FleetFtl(fleet);
            if (info->ok && info->type != Ftl::kWarp) return -1;  // not a warp fleet
        }
        if (fleet == 0 || !info->ok) {
            // Segment without a fleet (some estimates): base warp values, no modifiers.
            info->ok = true;
            info->type = Ftl::kWarp;
            info->windup_k = types::ModDefineFixed(types::ModDefine::kWarpWindupPerUnit);
            info->winddown_k = types::ModDefineFixed(types::ModDefine::kWarpWinddownPerUnit);
        }
        game::Pos a{}, b{};
        const std::uint32_t from_space = *reinterpret_cast<const std::uint32_t*>(seg + 0x28);
        if (from_space != 0xffffffffu) {
            if (!game::SystemPositionById(from_space, &a)) return -1;
        } else {
            a.x = *reinterpret_cast<const std::int64_t*>(seg + 0x10);
            a.y = *reinterpret_cast<const std::int64_t*>(seg + 0x18);
        }
        if (!game::SystemPositionById(*reinterpret_cast<const std::uint32_t*>(seg + 0x30), &b)) return -1;
        const std::int64_t dx = b.x - a.x;
        const std::int64_t dy = b.y - a.y;
        return static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx + dy * dy)));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

std::uint64_t WarpPhaseTicks(std::int64_t dist, std::int64_t k) {
    const std::int64_t ticks = dist * k / (types::kFixedOne * types::kFixedOne);
    return static_cast<std::uint64_t>(ticks < 1 ? 1 : ticks);
}



// ---- Wormhole opening time (1.9 capacity) and station queue ----
// Opening a wormhole needs (200 + fleet size) x 1.3 (target system not owned by the fleet's
// owner) capacity; the station adds 1.3 x (1 + country_wormhole_open_speed_mult) per micro
// update. A station opens N wormholes at a time: N = the define WORMHOLE_STATION_QUEUE (0 = no
// queue at all) + the station ship's modifier ship_wormhole_queue_add. A fleet that starts winding
// up through a station waits for the first of its N channels to free up - the N-th largest
// remaining windup of the owner's wormhole fleets winding up through the same station (each new
// fleet takes the earliest free channel, so the N largest finish times are the channel ends).
// BeginJump stores the result once (move + 0x154), so the queue is computed from the game state
// only (same on every machine).
// capacity / rate / queue: defines WORMHOLE_BASE_CAPACITY, WORMHOLE_FOREIGN_CAPACITY_MULT,
// WORMHOLE_OPEN_RATE, WORMHOLE_STATION_QUEUE (NFTLOverhaul), ship modifier ship_wormhole_queue_add

// System whose station opens the wormhole of a jump from -> to (own station in `from` first);
// 0xffffffff if none.
std::uint32_t WormholeStationSystem(std::uint32_t from, std::uint32_t to, std::uint32_t owner) {
    if (OwnStationIn(from, owner)) return from;
    if (OwnStationIn(to, owner)) return to;
    return 0xffffffffu;
}

struct WindupQueueInfo {
    std::uint64_t wait = 0;
    int fleets = 0;
    int slots = 0;
};

// Wormholes the owner's station in the system opens at once: WORMHOLE_STATION_QUEUE + the station ship's
// ship_wormhole_queue_add (several own stations in one system: the largest); 0 = no queue.
int StationQueueSlots(std::uint32_t system_id, std::uint32_t owner) {
    const int base = static_cast<int>(types::ModDefineFixed(types::ModDefine::kWormholeStationQueue) / types::kFixedOne);
    if (base <= 0) return 0;
    int extra = 0;
    EnsureStations();
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(system_id);
    if (it != g_st_by_system.end()) {
        for (std::uint32_t id : it->second) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b == 0 || StationOwnerId(b) != owner) continue;
            const std::uint64_t holder = SafeReadPtr(b + 0x60);
            const std::uintptr_t ship = (holder & 0xffffffffu) == 0 ? game::ShipFromId(static_cast<std::uint32_t>(holder >> 32)) : 0;
            if (ship != 0) extra = std::max(extra, types::ShipWormholeQueueAdd(ship));
        }
    }
    ReleaseSRWLockShared(&g_st_lock);
    return base + extra;
}

// Wait of a new fleet at the station in `station_sys` with `slots` channels: the slots-th largest
// remaining windup of the owner's wormhole fleets winding up through it (0 if fewer fleets).
WindupQueueInfo SafeWormholeQueue(std::uintptr_t self, std::uint32_t owner, std::uint32_t station_sys, int slots) {
    WindupQueueInfo q;
    q.slots = slots;
    std::vector<std::uint64_t> remaining;
    const std::uintptr_t table = SafeReadPtr(game::FleetTableVar());
    if (table == 0) return q;
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t f = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (f == 0 || f == self || game::FleetOwnerId(f) != owner) continue;
        const std::uintptr_t move = f + kFleetMove;
        if (types::FleetFtl(f).type != Ftl::kWormhole) continue;
        const int phase = static_cast<int>(SafeReadPtr(move + kMovePhase) & 0xffffffffu);
        const int count_steps = static_cast<int>(SafeReadPtr(move + kMoveStepCount) & 0xffffffffu);
        std::uintptr_t step = SafeReadPtr(move + kMoveStep);
        const std::uintptr_t steps = SafeReadPtr(move + 0x100);
        const std::uint32_t from = static_cast<std::uint32_t>(SafeReadPtr(move + kMovePos + 0x20) & 0xffffffffu);
        std::uint32_t to = step ? static_cast<std::uint32_t>(SafeReadPtr(step + 0x20) & 0xffffffffu) : 0xffffffffu;
        // While winding up, the current step can still be the one inside the own system (to the
        // system's anchor): the jump target is the next step.
        if (to == from && step != 0 && steps != 0 && step + 0x30 < steps + static_cast<std::uintptr_t>(count_steps) * 0x30) {
            step += 0x30;
            to = static_cast<std::uint32_t>(SafeReadPtr(step + 0x20) & 0xffffffffu);
        }
        const int method = step ? static_cast<int>(SafeReadPtr(step + 0x28) & 0xffffffffu) : -1;
        [[maybe_unused]] const auto elapsed0 = static_cast<int>(SafeReadPtr(move + 0x150) & 0xffffffffu);
        [[maybe_unused]] const auto total0 = static_cast<int>(SafeReadPtr(move + 0x154) & 0xffffffffu);
        static std::atomic<int> diag{0};
        if (phase != 0 || count_steps == 0 || step == 0 || method != 1 || from == to) continue;
        if (WormholeStationSystem(from, to, owner) != station_sys) continue;
        const auto elapsed = static_cast<std::int64_t>(SafeReadPtr(move + 0x150) & 0xffffffffu);
        const auto total = static_cast<std::int64_t>(SafeReadPtr(move + 0x154) & 0xffffffffu);
        remaining.push_back(total > elapsed ? static_cast<std::uint64_t>(total - elapsed) : 0);
        ++q.fleets;
    }
    if (slots > 0 && remaining.size() >= static_cast<std::size_t>(slots)) {
        std::nth_element(remaining.begin(), remaining.begin() + (slots - 1), remaining.end(), std::greater<std::uint64_t>());
        q.wait = remaining[static_cast<std::size_t>(slots - 1)];
    }
    return q;
}

// Windup ticks of a wormhole jump, or -1 if `seg` is not one.
std::int64_t WormholeWindup(std::uintptr_t seg) {
    if ((SafeReadPtr(seg + 0x38) & 0xffffffffu) != 1) return -1;  // not a bypass segment
    const std::uintptr_t fleet = game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x34) & 0xffffffffu));
    if (fleet == 0 || types::FleetFtl(fleet).type != Ftl::kWormhole) return -1;
    const std::uintptr_t entry = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x3c) & 0xffffffffu));
    const types::BypassClass entry_cls = entry ? types::ClassifyBypassType(game::BypassType(entry)) : types::BypassClass::kVanilla;
    if (entry_cls != types::BypassClass::kWarpNode && entry_cls != types::BypassClass::kWormholeStation) return -1;
    const std::uint32_t owner = game::FleetOwnerId(fleet);
    const std::uint32_t from = entry_cls == types::BypassClass::kWormholeStation ? BypassOwnerSystemId(entry)
                                                                                : game::BypassSystemId(entry);
    const std::uint32_t to = static_cast<std::uint32_t>(SafeReadPtr(seg + 0x30) & 0xffffffffu);
    const std::uint32_t station = WormholeStationSystem(from, to, owner);
    if (station == 0xffffffffu) return -1;
    std::int64_t required = types::ModDefineFixed(types::ModDefine::kWormholeBaseCapacity) +
                            game::FleetWormholeSize(fleet) * types::kFixedOne;
    if (game::SystemOwnerId(to) != owner) {  // outside own borders
        required = required / 1000 * types::ModDefineFixed(types::ModDefine::kWormholeForeignMult) / 100;
    }
    const std::int64_t mult = game::CountryModifier(owner, "country_wormhole_open_speed_mult");
    const std::int64_t base_rate = types::ModDefineFixed(types::ModDefine::kWormholeOpenRate);
    std::int64_t rate = base_rate + base_rate / 1000 * mult / 100;  // x (1 + mult)
    if (rate < 1000) rate = 1000;
    const std::int64_t open = (required + rate - 1) / rate;
    const int slots = StationQueueSlots(station, owner);
    const WindupQueueInfo q = slots > 0 ? SafeWormholeQueue(fleet, owner, station, slots) : WindupQueueInfo{};
    static SRWLOCK log_lock = SRWLOCK_INIT;
    static std::unordered_map<std::uintptr_t, std::uint64_t> log_seen;  // fleet -> last logged state
    const std::uint64_t state = (static_cast<std::uint64_t>(to) << 40) ^ (static_cast<std::uint64_t>(q.fleets) << 32) ^
                                (q.wait & 0xffffffffu) ^ (static_cast<std::uint64_t>(from) << 20);
    AcquireSRWLockExclusive(&log_lock);
    std::uint64_t& last = log_seen[fleet];
    [[maybe_unused]] const bool fresh = last != state;
    last = state;
    if (log_seen.size() > 4096) log_seen.clear();
    ReleaseSRWLockExclusive(&log_lock);
    return open + static_cast<std::int64_t>(q.wait);
}

std::uint64_t __fastcall HookWindup(std::uintptr_t seg, std::uintptr_t x) {
    if (seg != 0) {
        const std::int64_t wh = WormholeWindup(seg);
        if (wh >= 0) return static_cast<std::uint64_t>(wh);
    }
    types::FleetFtlInfo info{};
    const std::int64_t dist = seg ? SafeWarpJumpDistance(seg, &info) : -1;
    if (dist < 0) {
        const std::uint64_t r = g_orig_windup(seg, x);
        return r;
    }
    const std::uint64_t t = info.jump ? static_cast<std::uint64_t>(info.windup_k > 0 ? info.windup_k / types::kFixedOne : 0)
                                      : WarpPhaseTicks(dist, info.windup_k);
    return t;
}

std::uint64_t __fastcall HookWinddown(std::uintptr_t seg, std::uintptr_t x) {
    types::FleetFtlInfo info{};
    const std::int64_t dist = seg ? SafeWarpJumpDistance(seg, &info) : -1;
    if (dist < 0) {
        const std::uint64_t r = g_orig_winddown(seg, x);
        return r;
    }
    const std::uint64_t t = info.jump ? static_cast<std::uint64_t>(info.winddown_k > 0 ? info.winddown_k / types::kFixedOne : 0)
                                      : WarpPhaseTicks(dist, info.winddown_k);
    return t;
}



// ---- Path arrow colour ----
// PathArrowPoints (+0x87) calls BuildFleetRoute(list, from, to, obj, fleet, flags), which fills
// a list of route nodes (0x30 bytes: +0x28 method, +0x2c entry/exit bypass id; data at
// list +0x10, count at list +0x1c). PathArrowPoints gives a node with method 1 the bypass
// arrow (kind 3) and every other node the kind of the order (move / task). For the arrow
// only, a warp jump is shown as an ordinary flight: method 1 -> 0 on warp-node nodes.
// The list is local to PathArrowPoints; the only other reader drops its first node.
using FleetRouteFn = void(__fastcall*)(std::uintptr_t list, std::uintptr_t from, std::uintptr_t to,
                                       std::uintptr_t obj, std::uintptr_t fleet, int flags);
FleetRouteFn g_orig_fleet_route = nullptr;
std::uintptr_t g_fleet_route_addr = 0;
std::uintptr_t g_arrow_route_ret = 0;  // return address of the CALL in PathArrowPoints
std::atomic<long long> g_arrow_recoloured{0};

int RecolourWarpArrowNodes(std::uintptr_t list) {
    int changed = 0;
    __try {
        const std::uintptr_t data = SafeReadPtr(list + 0x10);
        const int count = static_cast<int>(SafeReadPtr(list + 0x1c) & 0xffffffffu);
        if (data == 0 || count <= 0 || count > 100000) return 0;
        for (int i = 0; i < count; ++i) {
            const std::uintptr_t node = data + static_cast<std::uintptr_t>(i) * 0x30;
            auto* method = reinterpret_cast<int*>(node + 0x28);
            if (*method != 1) continue;
            const std::uintptr_t b = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(node + 0x2c));
            const types::BypassClass bc = b ? types::ClassifyBypassType(game::BypassType(b)) : types::BypassClass::kVanilla;
            if (bc != types::BypassClass::kWarpNode && bc != types::BypassClass::kWormholeStation) continue;
            *method = 0;
            ++changed;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return changed;
}

// ---- Entry / exit bypass of a wormhole step ----
// BuildFleetRoute picks the bypass pair of each bypass step with ResolveBypassPair, which
// knows no fleet. For wormhole fleets the own station is used: as entry when it is in X,
// as exit when it is in Y (1.9: the wormhole opens at the station).
using ResolvePairFn = void(__fastcall*)(std::uintptr_t x, std::uintptr_t y, std::uintptr_t* entry, std::uintptr_t* exit);
ResolvePairFn g_orig_resolve_pair = nullptr;
std::atomic<int> g_log_pair{0};

// Active connection of `b` into system `y_id`; 0 if none.
// (stored and generated links: Links by rules)
std::uintptr_t SafeLinkInto(std::uintptr_t b, std::uint32_t y_id, types::BypassClass want, std::uint32_t owner) {
    std::uintptr_t found = 0;
    ForEachLink(b, INT64_MAX, true, [&](std::uint32_t id) {
        if (found != 0) return;
        const std::uintptr_t c = game::BypassFromId(id);
        if (c == 0 || game::BypassSystemId(c) != y_id) return;
        if (types::ClassifyBypassType(game::BypassType(c)) != want) return;
        if (want == types::BypassClass::kWormholeStation && StationOwnerId(c) != owner) return;
        found = c;
    });
    return found;
}

bool WormholePair(std::uintptr_t x, std::uintptr_t y, std::uint32_t owner, std::uintptr_t* entry, std::uintptr_t* exit) {
    const std::uint32_t y_id = game::SystemId(y);
    const std::uintptr_t ids = SafeReadPtr(x + 0x670);
    const int n = static_cast<int>(SafeReadPtr(x + 0x67c) & 0xffffffffu);
    // 0) a linked wormhole gate in X whose partner is in Y (the jump happens at the gates);
    // 1) own station in X -> anchor in Y; 2) anchor in X -> own station in Y.
    for (int i = 0; i < n && i < 256 && ids != 0; ++i) {
        const std::uintptr_t b =
            game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu));
        if (b == 0 || types::ClassifyBypassType(game::BypassType(b)) != types::BypassClass::kWormholeGateLink) continue;
        const std::uintptr_t c = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(b + 0x18) & 0xffffffffu));
        if (c != 0 && c != b && game::BypassSystemId(c) == y_id) {
            *entry = b;
            *exit = c;
            return true;
        }
    }
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < n && i < 256 && ids != 0; ++i) {
            const std::uintptr_t b =
                game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu));
            if (b == 0 || (SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
            const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(b));
            std::uintptr_t c = 0;
            if (pass == 0 && cls == types::BypassClass::kWormholeStation && StationOwnerId(b) == owner) {
                c = SafeLinkInto(b, y_id, types::BypassClass::kWarpNode, owner);
            } else if (pass == 1 && cls == types::BypassClass::kWarpNode) {
                c = SafeLinkInto(b, y_id, types::BypassClass::kWormholeStation, owner);
            }
            if (c != 0) {
                *entry = b;
                *exit = c;
                return true;
            }
        }
    }
    return false;
}

// Whether a fleet of type `ftl` may enter / leave through bypass `b` (ftl_overhaul_users; hyperdrive
// fleets have no drive range for warp nodes). The exit filter already chose the systems; this only
// keeps BuildFleetRoute from naming a bypass of the pair the fleet cannot use.
bool PairBypassUsable(std::uintptr_t b, Ftl ftl, bool jump = false) {
    if (b == 0) return false;
    const std::uintptr_t type = game::BypassType(b);
    if (!types::BypassUsableBy(type, ftl, jump)) return false;
    return !(ftl == Ftl::kHyper && types::ClassifyBypassType(type) == types::BypassClass::kWarpNode);
}

// The game picks the first bypass of X with a link into Y (anchors of neighbour systems are linked, so a hyperdrive
// fleet's relay step became an anchor step): the first pair the fleet may use instead.
bool UsablePair(std::uintptr_t x, std::uintptr_t y, Ftl ftl, std::uintptr_t* entry, std::uintptr_t* exit, bool jump = false) {
    const std::uint32_t y_id = game::SystemId(y);
    const std::uintptr_t ids = SafeReadPtr(x + 0x670);
    const int n = static_cast<int>(SafeReadPtr(x + 0x67c) & 0xffffffffu);
    for (int i = 0; i < n && i < 256 && ids != 0; ++i) {
        const std::uintptr_t b =
            game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(ids + 4 * static_cast<std::uintptr_t>(i)) & 0xffffffffu));
        if (b == 0 || (SafeReadPtr(b + 0x68) & 0xff) == 0 || !PairBypassUsable(b, ftl, jump)) continue;
        std::uintptr_t found = 0;
        ForEachLink(b, INT64_MAX, ftl == Ftl::kWormhole, [&](std::uint32_t id) {
            if (found != 0) return;
            const std::uintptr_t c = game::BypassFromId(id);
            if (c == 0 || game::BypassSystemId(c) != y_id || !PairBypassUsable(c, ftl, jump)) return;
            found = c;
        });
        if (found != 0) {
            *entry = b;
            *exit = found;
            return true;
        }
    }
    return false;
}
std::atomic<long long> g_pairs_fixed{0};

void __fastcall HookResolvePair(std::uintptr_t x, std::uintptr_t y, std::uintptr_t* entry, std::uintptr_t* exit) {
    const std::uintptr_t fleet = t_route_fleet;
    if (fleet != 0 && x != 0 && y != 0 && entry != nullptr && exit != nullptr &&
        types::FleetFtl(fleet).type == Ftl::kWormhole) {
        if (WormholePair(x, y, game::FleetOwnerId(fleet), entry, exit)) {
            static thread_local std::uint64_t last_pair = 0;
            const std::uint64_t pair_key = (static_cast<std::uint64_t>(game::SystemId(x)) << 32) | game::SystemId(y);
            [[maybe_unused]] const bool new_pair = pair_key != last_pair;
            last_pair = pair_key;
            return;
        }
    }
    if (fleet != 0 && x != 0 && y != 0 && types::FleetFtl(fleet).type == Ftl::kWormhole &&
        g_log_pair.fetch_add(1, std::memory_order_relaxed) < 30) {
    }
    if (entry != nullptr) *entry = 0;
    if (exit != nullptr) *exit = 0;
    g_orig_resolve_pair(x, y, entry, exit);
    if (x == 0 || y == 0 || entry == nullptr || exit == nullptr) return;
    // without a fleet (e.g. the relay lane colour of the map, 0x141066ef0: a lane is "connected" only
    // if the pair is two relays): the rules of a search without a fleet (hyperspace; a conquest path
    // of a warp / wormhole country: its rules)
    const types::FleetFtlInfo fi = fleet != 0 ? types::FleetFtl(fleet) : types::FleetFtlInfo{};
    const Ftl ftl = fleet != 0 ? fi.type : (t_conquest.on ? t_conquest.rules.ftl : Ftl::kHyper);
    const bool jump = fleet != 0 && fi.jump;
    if (ftl == Ftl::kWormhole) return;  // its own pair rule above
    if (PairBypassUsable(*entry, ftl, jump) && PairBypassUsable(*exit, ftl, jump)) return;
    std::uintptr_t e = 0, x2 = 0;
    if (!UsablePair(x, y, ftl, &e, &x2, jump)) return;  // none: keep the game's choice
    [[maybe_unused]] const std::uintptr_t old_entry = *entry;
    *entry = e;
    *exit = x2;
    g_pairs_fixed.fetch_add(1, std::memory_order_relaxed);
    static std::atomic<int> logs{0};
}

// ---- Diagnostics: "Fleet %s is in interstellar space without MIA; sending MIA return home" ----
// (fleet_movement.cpp, Movement::Update 0x140f58190 in 4.6.2: the fleet's position is in no system, the movement is not
// in FTL (phase != 4) and the fleet flag 0x200 is set -> Fleet::GoMIA 0x140d986f0(fleet, 1, 0)). Seen several times
// with the mod (user 2026-12-14): the DLL logs the fleet's FTL type and movement state at that call.
using FleetGoMiaFn = void(__fastcall*)(std::uintptr_t fleet, int a2, int a3);
FleetGoMiaFn g_orig_go_mia = nullptr;
std::uintptr_t g_mia_interstellar_ret = 0;
std::atomic<int> g_log_mia{0};

void __fastcall HookFleetGoMia(std::uintptr_t fleet, int a2, int a3) {
    if (fleet != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_mia_interstellar_ret &&
        g_log_mia.fetch_add(1, std::memory_order_relaxed) < 40) {
        const std::uintptr_t move = fleet + kFleetMove;
        const types::FleetFtlInfo fi = types::FleetFtl(fleet);
        const std::uintptr_t pos = move + kMovePos;
        const std::uintptr_t step = SafeReadPtr(move + kMoveStep);
        FTL_LOG("interstellar MIA: fleet %p owner 0x%08x ftl %s%s, phase %u, pos (%lld, %lld) space 0x%08x, step copy "
                "method %u bypass 0x%08x -> 0x%08x, steps %u, current step target 0x%08x",
                reinterpret_cast<void*>(fleet), game::FleetOwnerId(fleet), fi.ok ? types::Name(fi.type) : "?",
                fi.jump ? " jump" : "", static_cast<unsigned>(SafeReadPtr(move + kMovePhase) & 0xffffffffu),
                static_cast<long long>(SafeReadPtr(pos + 8)) / types::kFixedOne,
                static_cast<long long>(SafeReadPtr(pos + 0x10)) / types::kFixedOne,
                static_cast<unsigned>(SafeReadPtr(pos + 0x20) & 0xffffffffu),
                static_cast<unsigned>(SafeReadPtr(move + kMoveStepMethod) & 0xffffffffu),
                static_cast<unsigned>(SafeReadPtr(move + kMoveEntryBypass) & 0xffffffffu),
                static_cast<unsigned>(SafeReadPtr(move + kMoveExitBypass) & 0xffffffffu),
                static_cast<unsigned>(SafeReadPtr(move + kMoveStepCount) & 0xffffffffu),
                step != 0 ? static_cast<unsigned>(SafeReadPtr(step + kStepTargetSpace) & 0xffffffffu) : 0xffffffffu);
    }
    g_orig_go_mia(fleet, a2, a3);
}

// ---- Jump points by direction (user decisions 2026-12-07) ----
// A jump through a hidden warp anchor leaves the system and comes out of the target system on its outer edge
// (system + 0x1220) on the side of the other system (departure: towards the target system; arrival: towards the
// system jumped from), instead of at the anchor (one point for every direction). Ends at a wormhole station stay
// at the station; a jump caught by an inhibitor comes out on the side it started from (the same rule: the arrival
// side is the departure system); an FTL magnet still pulls the arrival point next to itself (MagnetArrival runs
// after). The system view uses the galaxy's axes (as the vanilla hyperlane entry points). Integer math:
// deterministic.
using StepCoordFn = std::uintptr_t(__fastcall*)(std::uintptr_t step, std::uintptr_t out, char flag);
StepCoordFn g_orig_step_coord = nullptr;

// Point on the outer edge of `system_id` towards `other_id` (local coordinates); false if unknown.
bool EdgePointTowards(std::uint32_t system_id, std::uint32_t other_id, std::int64_t* x, std::int64_t* y) {
    if (system_id == other_id || system_id == 0xffffffffu || other_id == 0xffffffffu) return false;
    const std::uintptr_t system = game::SystemFromId(system_id);
    if (system == 0) return false;
    const auto outer = static_cast<std::int64_t>(SafeReadPtr(system + 0x1220));
    if (outer <= 0 || outer > 5000 * types::kFixedOne) return false;
    game::Pos a{}, b{};
    if (!game::SystemPositionById(system_id, &a) || !game::SystemPositionById(other_id, &b)) return false;
    const std::int64_t dx = b.x - a.x, dy = b.y - a.y;
    const auto len = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
    if (len <= 0) return false;
    *x = outer * dx / len;
    *y = outer * dy / len;
    return true;
}

// Wormhole fleets and own stations (user decision 2026-12-13, as 1.9: the fleet goes to its station, the wormhole
// opens there): a jump whose end in a system is a hidden anchor, while the fleet's owner has a wormhole station in that
// system, starts / ends next to the station (kStationJumpOffset towards the other system) instead of on the edge.
// The queue stays with the station of the pair (WormholePair: the sender's station first). Station: the lowest bypass
// id of the owner's stations in the system (deterministic). Local coordinates of the station ship: bypass + 0x60
// owner (type, id) -> SpatialObjectCoordinate.
std::uint32_t CaughtJumpTo(std::uint32_t fleet_id);
constexpr std::int64_t kStationJumpOffset = 12;

bool OwnStationPoint(std::uint32_t system_id, std::uint32_t owner, std::uint32_t other_id, std::int64_t* x, std::int64_t* y) {
    if (system_id == 0xffffffffu || owner == 0xffffffffu) return false;
    EnsureStations();
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(system_id);
    if (it != g_st_by_system.end()) ids = it->second;
    ReleaseSRWLockShared(&g_st_lock);
    std::uint32_t best = 0xffffffffu;
    std::uintptr_t best_b = 0;
    for (std::uint32_t id : ids) {
        const std::uintptr_t b = game::BypassFromId(id);
        if (b == 0 || StationOwnerId(b) != owner || (SafeReadPtr(b + 0x68) & 0xff) == 0) continue;
        if (id < best) {
            best = id;
            best_b = b;
        }
    }
    if (best_b == 0) return false;
    const auto o = SafeReadPtr(best_b + 0x60);
    const std::uintptr_t oc = game::SpatialObjectCoordinate(static_cast<std::uint32_t>(o & 0xffffffffu), static_cast<std::uint32_t>(o >> 32));
    if (oc == 0 || static_cast<std::uint32_t>(SafeReadPtr(oc + 0x20) & 0xffffffffu) != system_id) return false;
    const auto sx = static_cast<std::int64_t>(SafeReadPtr(oc + 8));
    const auto sy = static_cast<std::int64_t>(SafeReadPtr(oc + 0x10));
    std::int64_t ox = 0, oy = 0;
    game::Pos a{}, b2{};
    if (other_id != 0xffffffffu && game::SystemPositionById(system_id, &a) && game::SystemPositionById(other_id, &b2)) {
        const std::int64_t dx = b2.x - a.x, dy = b2.y - a.y;
        const auto len = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
        if (len > 0) {
            ox = kStationJumpOffset * types::kFixedOne * dx / len;
            oy = kStationJumpOffset * types::kFixedOne * dy / len;
        }
    }
    *x = sx + ox;
    *y = sy + oy;
    return true;
}

// Wormhole fleet of the step / segment (+0x34 fleet id): its owner, 0xffffffff otherwise.
std::uint32_t WormholeFleetOwner(std::uintptr_t seg) {
    const std::uintptr_t fleet = game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x34) & 0xffffffffu));
    if (fleet == 0 || types::FleetFtl(fleet).type != Ftl::kWormhole) return 0xffffffffu;
    return game::FleetOwnerId(fleet);
}

// Arrival: a bypass step whose exit is a hidden warp anchor (no station end); the departure system is the system
// of the entry bypass.
void SafeDirectionalArrival(std::uintptr_t step, std::uintptr_t out) {
    __try {
        if (*reinterpret_cast<const int*>(step + 0x38) != 1) return;
        const std::uintptr_t exit = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(step + 0x40));
        if (exit == 0 || !IsHiddenAnchorPtr(exit)) return;
        const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(step + 0x3c));
        if (entry == 0) return;
        const std::uint32_t system_id = *reinterpret_cast<const std::uint32_t*>(out + 0x20);
        const std::uint32_t from_id = game::BypassSystemId(entry);
        std::int64_t x = 0, y = 0;
        const std::uint32_t wh_owner = WormholeFleetOwner(step);
        const auto step_fleet = static_cast<std::uint32_t>(SafeReadPtr(step + 0x34) & 0xffffffffu);
        // a jump caught by an inhibitor comes out on the edge (inhibitor rule), not at an own station there
        if (wh_owner != 0xffffffffu && CaughtJumpTo(step_fleet) != system_id &&
            OwnStationPoint(system_id, wh_owner, from_id, &x, &y)) {
            *reinterpret_cast<std::int64_t*>(out + 8) = x;
            *reinterpret_cast<std::int64_t*>(out + 0x10) = y;
            return;
        }
        if (!EdgePointTowards(system_id, from_id, &x, &y)) return;
        *reinterpret_cast<std::int64_t*>(out + 8) = x;
        *reinterpret_cast<std::int64_t*>(out + 0x10) = y;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// A jump caught by an inhibitor (defined with the inhibitor catch): the inhibitor system the fleet is redirected to,
// 0xffffffff if none; t_catch_fleet = the fleet whose caught jump is being rebuilt on this thread.
std::uint32_t CaughtJumpTo(std::uint32_t fleet_id);
thread_local std::uint32_t t_catch_fleet = 0xffffffffu;

// A caught jump starts where the fleet is: the redirected route must not send it to another edge point first
// (it turned back and forth: the order to the old target came back before it reached the new point, the next start
// was caught again).
bool SafeCaughtDeparture(std::uintptr_t seg, std::uintptr_t out, std::uint32_t fleet_id) {
    __try {
        const std::uintptr_t fleet = game::FleetFromId(fleet_id);
        if (fleet == 0) return false;
        const std::uintptr_t pos = fleet + kFleetMove + kMovePos;
        const std::uint32_t system_id = *reinterpret_cast<const std::uint32_t*>(out + 0x20);
        if (*reinterpret_cast<const std::uint32_t*>(pos + 0x20) != system_id) return false;
        const std::int64_t x = *reinterpret_cast<const std::int64_t*>(pos + 8);
        const std::int64_t y = *reinterpret_cast<const std::int64_t*>(pos + 0x10);
        *reinterpret_cast<std::int64_t*>(out + 8) = x;
        *reinterpret_cast<std::int64_t*>(out + 0x10) = y;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Departure: the approach point of a bypass step whose entry is a hidden warp anchor (segment: +0x30 target system,
// +0x34 fleet id, +0x38 method, +0x3c entry bypass id, +0x40 exit bypass id; out: the point in the departure system).
void SafeDirectionalDeparture(std::uintptr_t seg, std::uintptr_t out) {
    if ((SafeReadPtr(seg + 0x38) & 0xffffffffu) == 1) {
        const auto fleet_id = static_cast<std::uint32_t>(SafeReadPtr(seg + 0x34) & 0xffffffffu);
        const auto to = static_cast<std::uint32_t>(SafeReadPtr(seg + 0x30) & 0xffffffffu);
        if (fleet_id != 0xffffffffu && (t_catch_fleet == fleet_id || (to != 0xffffffffu && CaughtJumpTo(fleet_id) == to))) {
            if (SafeCaughtDeparture(seg, out, fleet_id)) return;
        }
    }
    __try {
        if (*reinterpret_cast<const int*>(seg + 0x38) != 1) return;
        const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x3c));
        if (entry == 0 || !IsHiddenAnchorPtr(entry)) return;
        const std::uint32_t system_id = *reinterpret_cast<const std::uint32_t*>(out + 0x20);
        if (system_id != game::BypassSystemId(entry)) return;  // the point is not in the anchor's system
        std::uint32_t to_id = *reinterpret_cast<const std::uint32_t*>(seg + 0x30);
        if (to_id == system_id || to_id == 0xffffffffu) {
            const std::uintptr_t exit = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(seg + 0x40));
            to_id = exit != 0 ? game::BypassSystemId(exit) : 0xffffffffu;
        }
        std::int64_t x = 0, y = 0;
        const std::uint32_t wh_owner = WormholeFleetOwner(seg);
        if (wh_owner != 0xffffffffu && OwnStationPoint(system_id, wh_owner, to_id, &x, &y)) {
            *reinterpret_cast<std::int64_t*>(out + 8) = x;
            *reinterpret_cast<std::int64_t*>(out + 0x10) = y;
            return;
        }
        if (!EdgePointTowards(system_id, to_id, &x, &y)) return;
        *reinterpret_cast<std::int64_t*>(out + 8) = x;
        *reinterpret_cast<std::int64_t*>(out + 0x10) = y;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// The vanilla "one jump to a hyperlane neighbour: take the hyperlane" rewrite must not
// happen for warp / wormhole fleets (they cannot use hyperlanes): the one-node flag is cleared.
using StepApproachFn = std::uintptr_t(__fastcall*)(std::uintptr_t seg, std::uintptr_t out, char single);
StepApproachFn g_orig_step_approach = nullptr;

std::uintptr_t __fastcall HookStepApproach(std::uintptr_t seg, std::uintptr_t out, char single) {
    if (single != 0 && seg != 0 && (SafeReadPtr(seg + 0x38) & 0xffffffffu) == 1) {
        const std::uintptr_t fleet =
            game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(seg + 0x34) & 0xffffffffu));
        if (fleet != 0 && types::FleetFtl(fleet).type != Ftl::kHyper) {
            single = 0;
        }
    }
    const std::uintptr_t r = g_orig_step_approach(seg, out, single);
    if (seg != 0 && out != 0) SafeDirectionalDeparture(seg, out);
    static std::atomic<int> logs{0};
    if (seg != 0 && out != 0 && (SafeReadPtr(seg + 0x38) & 0xffffffffu) == 1 && logs.load() < 20) {
        const auto e1 = static_cast<std::uint32_t>(SafeReadPtr(seg + 0x3c) & 0xffffffffu);
        const auto e2 = static_cast<std::uint32_t>(SafeReadPtr(seg + 0x40) & 0xffffffffu);
        for (std::uint32_t id : {e1, e2}) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b == 0 || types::ClassifyBypassType(game::BypassType(b)) != types::BypassClass::kWormholeGateLink) continue;
            const auto owner = SafeReadPtr(b + 0x60);
            [[maybe_unused]] const std::uintptr_t oc = game::SpatialObjectCoordinate(static_cast<std::uint32_t>(owner & 0xffffffffu),
                                                                    static_cast<std::uint32_t>(owner >> 32));
            logs.fetch_add(1);
        }
    }
    return r;
}

bool MagnetPoint(std::uintptr_t fleet, std::uint32_t system_id, std::int64_t px, std::int64_t py, std::int64_t* ox,
                 std::int64_t* oy);
std::atomic<long long> g_magnet_arrivals{0};

void SafeSetXY(std::uintptr_t coord, std::int64_t x, std::int64_t y) {
    __try {
        *reinterpret_cast<std::int64_t*>(coord + 8) = x;
        *reinterpret_cast<std::int64_t*>(coord + 0x10) = y;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// FTL magnet for bypass jumps (vanilla handles only hyperlane arrivals): the arrival point of a
// jump through a bypass with ftl_overhaul_magnetic = yes (any fleet) into a system with a hostile
// magnet is FTL_MAGNET_DISTANCE from the magnet. Step layout as the movement's step copy: +0x38
// method (1 bypass), +0x3c entry bypass id.
void MagnetArrival(std::uintptr_t step, std::uintptr_t out) {
    if ((SafeReadPtr(step + 0x38) & 0xffffffffu) != 1) return;
    const std::uintptr_t entry = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(step + 0x3c) & 0xffffffffu));
    if (entry == 0 || !types::BypassMagnetic(game::BypassType(entry))) return;
    const std::uintptr_t fleet = game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(step + 0x34) & 0xffffffffu));
    if (fleet == 0) return;
    [[maybe_unused]] const Ftl ftl = types::FleetFtl(fleet).type;
    const auto system_id = static_cast<std::uint32_t>(SafeReadPtr(out + 0x20) & 0xffffffffu);
    if (system_id == 0xffffffffu) return;
    const auto px = static_cast<std::int64_t>(SafeReadPtr(out + 8));
    const auto py = static_cast<std::int64_t>(SafeReadPtr(out + 0x10));
    std::int64_t mx = 0, my = 0;
    if (!MagnetPoint(fleet, system_id, px, py, &mx, &my)) return;
    SafeSetXY(out, mx, my);
    static std::atomic<int> logs{0};
    g_magnet_arrivals.fetch_add(1, std::memory_order_relaxed);
}

std::uintptr_t __fastcall HookStepCoord(std::uintptr_t step, std::uintptr_t out, char flag) {
    const std::uintptr_t r = g_orig_step_coord(step, out, flag);
    if (step != 0 && out != 0) {
        SafeDirectionalArrival(step, out);
        MagnetArrival(step, out);
    }
    return r;
}


// ---- FTL inhibitors and warp / wormhole jumps (user design 2026-12-04) ----
// 4.6.1 inhibitors (starbase module ftl_inhibitor, planetary_ftl_inhibitor buildings) only block
// leaving a system by hyperlane: System + 0x12e0 = ids of the countries whose inhibitors work in
// the system (count + 0x12ec, RecalcInhibitorOwners 0x140974340); hostile = Country::IsHostile
// (0x140820c40, called by the hyperlane check 0x140f7a7d0 at +0x161). Bypass jumps ignore them.
// For warp / wormhole fleets the DLL pulls a jump to the inhibitor (1.9 subspace snare style):
// a jump whose straight line passes within INHIBITOR_RADIUS units of a system with an inhibitor
// of a hostile country ends in that system instead (the route is rebuilt to it; the fleet stops
// there; leaving an inhibitor system is not caught). Several: the smallest distance / radius,
// exact ties by a hash of the fleet id, the date and the system ids (deterministic). Wormhole
// fleets: only inhibitors within the wormhole range of the station end of the jump (so the fleet
// can jump back); the others are ignored. Country types with ignore_ftl_inhibitors (country type
// + 0x80 bit 49) are never caught.
// catch radius: define INHIBITOR_RADIUS (NFTLOverhaul)
double InhibitorRadiusUnits() {
    return static_cast<double>(types::ModDefineFixed(types::ModDefine::kInhibitorRadius)) / types::kFixedOne;
}
using IsHostileFn = bool(__fastcall*)(std::uintptr_t a, std::uintptr_t b);
IsHostileFn g_is_hostile = nullptr;
struct InhibitorSystem {
    std::uint32_t system;
    game::Pos pos;
    std::vector<std::uint32_t> owners;
    std::vector<double> radius;  // per owner, map units: its inhibitor ships' components
                                 // (ftl_overhaul_inhibitor_radius), else the define INHIBITOR_RADIUS
};
SRWLOCK g_inh_lock = SRWLOCK_INIT;
std::int64_t g_inh_date = -1;
std::uint64_t g_inh_gen = 0;
std::vector<InhibitorSystem> g_inh_systems;
std::atomic<long long> g_inh_catches{0};
std::atomic<long long> g_inh_rebuilds{0};
std::atomic<int> g_log_inh{0};

std::int64_t SafeGameDate();  // defined after g_game_state_var

void SafeReadInhibitorOwners(std::uintptr_t sys, std::vector<std::uint32_t>* out) {
    __try {
        const int n = *reinterpret_cast<const int*>(sys + 0x12ec);
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(sys + 0x12e0);
        for (int i = 0; i < n && i < 256 && ids != nullptr; ++i) {
            bool dup = false;  // one entry per inhibitor source: the same country can repeat
            for (std::uint32_t o : *out) dup = dup || o == ids[i];
            if (!dup) out->push_back(ids[i]);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out->clear();
    }
}

// systems with inhibitors, rebuilt once per game day (deterministic: game data only)
std::vector<InhibitorSystem> InhibitorSystems() {
    const std::int64_t date = SafeGameDate();
    const std::uint64_t gen = game::GalaxyGeneration();
    AcquireSRWLockShared(&g_inh_lock);
    if (date == g_inh_date && gen == g_inh_gen) {
        std::vector<InhibitorSystem> copy = g_inh_systems;
        ReleaseSRWLockShared(&g_inh_lock);
        return copy;
    }
    ReleaseSRWLockShared(&g_inh_lock);
    std::vector<InhibitorSystem> list;
    [[maybe_unused]] const long long rebuilds = g_inh_rebuilds.fetch_add(1, std::memory_order_relaxed);
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    const auto n = table ? static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    const std::uintptr_t entries = table ? SafeReadPtr(table + 0x18) : 0;
    for (std::uint32_t i = 0; i < n && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (sys != 0 && (SafeReadPtr(sys + 0x12a4) & 0xffffffffu) != 0) {
        }
        if (sys == 0 || (SafeReadPtr(sys + 0x12ec) & 0xffffffffu) == 0) continue;
        InhibitorSystem e{};
        e.system = game::SystemId(sys);
        if (!game::SystemPositionById(e.system, &e.pos)) continue;
        SafeReadInhibitorOwners(sys, &e.owners);
        if (e.owners.empty()) continue;
        // inhibitor ships of the system (ftl_inhibitor_presence, sys + 0x12c8 ids, count + 0x12d4)
        std::vector<std::pair<std::uint32_t, std::int64_t>> ship_radius;  // owner -> radius
        const int ns = static_cast<int>(SafeReadPtr(sys + 0x12d4) & 0xffffffffu);
        const std::uintptr_t ids = SafeReadPtr(sys + 0x12c8);
        for (int k = 0; k < ns && k < 256 && ids != 0; ++k) {
            const auto sid = static_cast<std::uint32_t>(SafeReadPtr(ids + static_cast<std::uintptr_t>(k) * 4) & 0xffffffffu);
            const std::uintptr_t ship = game::ShipFromId(sid);
            if (ship == 0) continue;
            const std::int64_t r = types::ShipInhibitorRadius(ship);
            if (r > 0) ship_radius.emplace_back(game::ShipOwnerId(sid), r);
        }
        const double def = static_cast<double>(types::ModDefineFixed(types::ModDefine::kInhibitorRadius)) / types::kFixedOne;
        for (std::uint32_t o : e.owners) {
            std::int64_t best = -1;
            for (const auto& sr : ship_radius) {
                if (sr.first == o && sr.second > best) best = sr.second;
            }
            e.radius.push_back(best > 0 ? static_cast<double>(best) / types::kFixedOne : def);
            // log each (system, owner) when its radius / source changes
            static std::atomic<int> logs{0};
            static SRWLOCK seen_lock = SRWLOCK_INIT;
            static std::unordered_map<std::uint64_t, std::int64_t> seen;
            const std::uint64_t k = (static_cast<std::uint64_t>(e.system) << 32) | o;
            const std::int64_t v = (best > 0 ? best : -1);
            AcquireSRWLockExclusive(&seen_lock);
            const auto it = seen.find(k);
            [[maybe_unused]] const bool changed = it == seen.end() || it->second != v;
            seen[k] = v;
            ReleaseSRWLockExclusive(&seen_lock);
        }
        list.push_back(std::move(e));
    }
    AcquireSRWLockExclusive(&g_inh_lock);
    g_inh_systems = list;
    g_inh_date = date;
    g_inh_gen = gen;
    ReleaseSRWLockExclusive(&g_inh_lock);
    return list;
}

bool SafeIgnoresInhibitors(std::uintptr_t country) {
    __try {
        const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(country + 0x2f28);
        return type != 0 && ((*reinterpret_cast<const std::uint64_t*>(type + 0x80) >> 49) & 1) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Country type key (type = country + 0x2f28; key std::string at type + 0x20, size + 0x30,
// capacity + 0x38) -> out; false on error.
bool SafeCountryTypeKey(std::uintptr_t country, char* out, std::size_t cap) {
    out[0] = 0;
    __try {
        const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(country + 0x2f28);
        if (type == 0) return false;
        const std::uint64_t n = *reinterpret_cast<const std::uint64_t*>(type + 0x30);
        const std::uint64_t c = *reinterpret_cast<const std::uint64_t*>(type + 0x38);
        const char* data = c > 15 ? *reinterpret_cast<const char* const*>(type + 0x20) : reinterpret_cast<const char*>(type + 0x20);
        if (n == 0 || n >= cap) return false;
        std::memcpy(out, data, static_cast<std::size_t>(n));
        out[n] = 0;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out[0] = 0;
        return false;
    }
}

// Space monsters and leviathans (vanilla country types): inhibitors do not catch them passing
// by (user decision); a jump into an inhibitor / magnet system still counts.
bool IsMonsterCountry(std::uintptr_t country) {
    char key[64];
    if (!SafeCountryTypeKey(country, key, sizeof(key))) return false;
    static const char* const kPrefixes[] = {"guardian", "tiyanki", "amoeba", "crystal", "drone", "cloud",
                                            "feral_prethoryn", "gray_goo", "vluur", "voidspawn", "behemoth",
                                            "abandoned_hatchery", "ldragon", "origin_dragon", "clutch_of_whelps",
                                            "formless", "grave_guardian", "swarm", "portal_holder", "mechanocalibrator"};
    for (const char* p : kPrefixes) {
        if (std::strncmp(key, p, std::strlen(p)) == 0) return std::strcmp(key, "amoeba_faction") != 0 &&
                                                              std::strcmp(key, "crystal_faction") != 0 &&
                                                              std::strcmp(key, "drone_faction") != 0;
    }
    return false;
}

// Radius of the largest inhibitor of a country hostile to `country` in the system; 0 if none.
double HostileInhibitorRadius(const InhibitorSystem& e, std::uintptr_t country) {
    if (g_is_hostile == nullptr) return 0;
    double best = 0;
    for (std::size_t i = 0; i < e.owners.size(); ++i) {
        const std::uintptr_t c = game::CountryFromId(e.owners[i]);
        if (c == 0 || c == country || !g_is_hostile(c, country)) continue;
        const double r = i < e.radius.size() ? e.radius[i] : InhibitorRadiusUnits();
        if (r > best) best = r;
    }
    return best;
}

bool HostileInhibitor(const InhibitorSystem& e, std::uintptr_t country) {
    if (g_is_hostile == nullptr) return false;
    for (std::uint32_t id : e.owners) {
        const std::uintptr_t c = game::CountryFromId(id);
        if (c != 0 && c != country && g_is_hostile(c, country)) return true;
    }
    return false;
}

// distance from p to the segment a-b, in map units (double: same binary on every machine)
double SegmentDistanceUnits(const game::Pos& a, const game::Pos& b, const game::Pos& p) {
    const double k = static_cast<double>(types::kFixedOne);
    const double ax = a.x / k, ay = a.y / k, bx = b.x / k, by = b.y / k, px = p.x / k, py = p.y / k;
    const double dx = bx - ax, dy = by - ay;
    const double len2 = dx * dx + dy * dy;
    double t = len2 > 0 ? ((px - ax) * dx + (py - ay) * dy) / len2 : 0;
    t = t < 0 ? 0 : (t > 1 ? 1 : t);
    const double cx = ax + t * dx - px, cy = ay + t * dy - py;
    return std::sqrt(cx * cx + cy * cy);
}

// The inhibitor system that catches the jump from -> to, or 0xffffffff.
// One rule for every jump through a bypass with ftl_overhaul_inhibitable = yes (any fleet): the straight
// line from -> to passes within the catch radius of a hostile inhibitor, and the inhibitor's system is
// within the reach of the jump (reach > 0: within `reach` of the system `reach_center`; warp: the fleet's
// jump range from the departure system, own-range types: their range, wormholes: the station's range
// from the station's system; reach <= 0: no reach limit).
std::uint32_t CatchingInhibitor(std::uintptr_t fleet, std::uintptr_t country, std::uint32_t from, std::uint32_t to,
                                const std::vector<InhibitorSystem>& inh, std::uint32_t reach_center, std::int64_t reach) {
    game::Pos a{}, b{};
    if (!game::SystemPositionById(from, &a) || !game::SystemPositionById(to, &b)) return 0xffffffffu;
    game::Pos c{};
    const bool limited = reach > 0 && game::SystemPositionById(reach_center, &c);
    const double reach_units = static_cast<double>(reach) / types::kFixedOne;
    std::uint32_t best = 0xffffffffu;
    double best_ratio = 2;
    std::uint64_t best_hash = 0;
    const std::uint64_t base = ((SafeReadPtr(fleet + 0x30) & 0xffffffffu) << 32) ^ static_cast<std::uint64_t>(SafeGameDate());
    for (const InhibitorSystem& e : inh) {
        if (e.system == from || e.system == to) continue;
        const double radius = HostileInhibitorRadius(e, country);  // the largest hostile one, 0 if none
        if (radius <= 0) continue;
        const double d = SegmentDistanceUnits(a, b, e.pos);
        if (d > radius) continue;
        if (limited) {
            const double k = static_cast<double>(types::kFixedOne);
            const double rx = (e.pos.x - c.x) / k, ry = (e.pos.y - c.y) / k;
            if (std::sqrt(rx * rx + ry * ry) > reach_units) continue;  // beyond the jump's reach
        }
        const double ratio = d / radius;
        std::uint64_t h = (base ^ e.system) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 29;
        if (ratio < best_ratio || (ratio == best_ratio && h < best_hash)) {
            best = e.system;
            best_ratio = ratio;
            best_hash = h;
        }
    }
    return best;
}

// A coordinate inside a system (the route target): a copy of a waypoint coordinate (vtable +0,
// x +8, y +0x10, z +0x18, space +0x20 = system id, ...) at the system's centre (local 0, 0).
bool SafeMakeSystemTarget(std::uintptr_t templ, std::uint32_t system_id, unsigned char* out, std::size_t size) {
    __try {
        std::memcpy(out, reinterpret_cast<const void*>(templ), size);
        *reinterpret_cast<std::int64_t*>(out + 8) = 0;
        *reinterpret_cast<std::int64_t*>(out + 0x10) = 0;
        *reinterpret_cast<std::int64_t*>(out + 0x18) = 0;
        *reinterpret_cast<std::uint32_t*>(out + 0x20) = system_id;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeCopyBytes(std::uintptr_t src, unsigned char* out, std::size_t size) {
    __try {
        std::memcpy(out, reinterpret_cast<const void*>(src), size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeWriteU32(std::uintptr_t at, std::uint32_t v) {
    __try {
        *reinterpret_cast<std::uint32_t*>(at) = v;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void __fastcall HookFleetRoute(std::uintptr_t list, std::uintptr_t from, std::uintptr_t to, std::uintptr_t obj,
                               std::uintptr_t fleet, int flags) {
    const std::uintptr_t saved_fleet = t_route_fleet;
    t_route_fleet = fleet;
    g_orig_fleet_route(list, from, to, obj, fleet, flags);
    t_route_fleet = saved_fleet;
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) != g_arrow_route_ret && list != 0 && fleet != 0 &&
        IsFleetObject(fleet) && types::FleetFtl(fleet).type == Ftl::kWormhole) {
    }
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) != g_arrow_route_ret || list == 0) return;
    const int n = RecolourWarpArrowNodes(list);
    if (n > 0) {
        g_arrow_recoloured.fetch_add(n, std::memory_order_relaxed);
    }
}

// ---- Warp range circle ----
// RangeCircles walks the selected fleets of the player; a fleet for which
// JumpDriveAllowed(fleet) is true gets a circle of JumpDriveRange(fleet, &out) (fixed
// point) around its system. Only for these two calls a warp fleet answers "allowed" with
// its warp range, so the map shows the warp range like the jump drive range.
using JumpAllowedFn = bool(__fastcall*)(std::uintptr_t fleet);
using JumpRangeFn = std::int64_t*(__fastcall*)(std::uintptr_t fleet, std::int64_t* out);
JumpAllowedFn g_orig_jump_allowed = nullptr;
JumpRangeFn g_orig_jump_range = nullptr;
std::uintptr_t g_jump_allowed_addr = 0, g_jump_range_addr = 0;
std::uintptr_t g_circle_allowed_ret = 0, g_circle_range_ret = 0;

std::int64_t WarpCircleRange(std::uintptr_t fleet) {
    if (fleet == 0) return 0;
    const types::FleetFtlInfo info = types::FleetFtl(fleet);
    if (!info.ok) return 0;
    // Wormhole fleets: no circle around the fleet; the wormhole ranges are drawn around the
    // player's stations (see "Wormhole station circles").
    if (info.type != Ftl::kWarp || info.warp_range <= 0) return 0;
    if (info.jump) return 0;  // jump drive fleets: the vanilla circle of the Jump order range
    return info.warp_range;
}

// Systems of the player's selected fleets seen by the current RangeCircles::Update (its
// fleet loop calls JumpDriveAllowed for each of them; UI thread only).
bool g_rc_collect = false;
std::vector<std::uint32_t> g_rc_selected_systems;

std::uint32_t SafeFleetSystemId(std::uintptr_t fleet) {
    __try {
        using GetFn = std::uintptr_t(__fastcall*)(std::uintptr_t);
        const std::uintptr_t holder = fleet + 0x38;
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(holder);
        const std::uintptr_t coord = reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 8))(holder);
        return coord ? *reinterpret_cast<const std::uint32_t*>(coord + 0x20) : 0xffffffffu;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffffffffu;
    }
}

// Move order fallback (CanMoveTo 0x140df91f0 in 4.6.2): when the fleet has no normal path to the target and its
// jump drive is allowed, the game posts the Jump order instead (with its cooldown and penalty). Jump drive fleets of
// the mod (warp subtype) move normally within their range; without a normal path the order is refused as for the
// other fleets (user report 2026-12-12: a fleet sent to an enemy system jumped by itself). Hyperspace mode: vanilla.
std::uintptr_t g_move_jump_fallback_ret = 0;
std::atomic<long long> g_move_jump_fallback_refused{0};

bool __fastcall HookJumpAllowed(std::uintptr_t fleet) {
    if (g_move_jump_fallback_ret != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_move_jump_fallback_ret &&
        fleet != 0) {
        const types::FleetFtlInfo info = types::FleetFtl(fleet);
        if (info.ok && info.type == Ftl::kWarp && info.jump) {
            if (g_move_jump_fallback_refused.fetch_add(1, std::memory_order_relaxed) < 10) {
                FTL_LOG("move order: jump drive fleet %p has no normal path, no Jump order instead", reinterpret_cast<void*>(fleet));
            }
            return false;
        }
    }
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_circle_allowed_ret) {
        if (g_rc_collect && fleet != 0) {
            const std::uint32_t sys = SafeFleetSystemId(fleet);
            if (sys != 0xffffffffu) g_rc_selected_systems.push_back(sys);
        }
        if (WarpCircleRange(fleet) > 0) return true;
    }
    return g_orig_jump_allowed(fleet);
}

std::int64_t* __fastcall HookJumpRange(std::uintptr_t fleet, std::int64_t* out) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_circle_range_ret && out != nullptr) {
        const std::int64_t r = WarpCircleRange(fleet);
        if (r > 0) {
            *out = r;
            return out;
        }
    }
    return g_orig_jump_range(fleet, out);
}

// ---- FTL mode of the game (setup setting "ftl_mode") ----
// 0 all, 1 hyperspace (default), 2 warp, 3 wormholes, 4 warp and hyperspace. Stored in a padding byte
// of the galaxy setup (+0x12c: no game code touches 0x129..0x12f), copied by the copy
// constructor and ApplyGalaxySetup, saved and sent to the clients by the setup's own
// Write / ReadKey (save file and galaxy_configuration_command use the same pair), and
// given to the scripts by check_galaxy_setup_value / get_galaxy_setup_value
// (setting = ftl_mode). Without the DLL the key is skipped ("Unexpected token").
constexpr std::uintptr_t kSetupFtlMode = 0x12c;
constexpr int kFtlModeCount = 5;
constexpr int kFtlModeDefault = 1;  // hyperspace
int g_ftl_mode_token = -1;
int g_ftl_mode_default = kFtlModeDefault;  // stellaris_ftl.ini [ftl] mode= (until the setup screen has a widget)
// Second setting "ftl_reverse_eng" (byte +0x12d): 0 no (default), 1 yes. In the modes "all" and
// "warp and hyperspace" FTL technologies of other branches can be reverse-engineered.
constexpr std::uintptr_t kSetupFtlRevEng = 0x12d;
int g_ftl_reveng_token = -1;

using SetupCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);
using SetupCopyFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, std::uintptr_t other);
using ApplySetupFn = void(__fastcall*)(std::uintptr_t game_state, std::uintptr_t src);
using SetupWriteFn = void(__fastcall*)(std::uintptr_t self, std::uintptr_t writer);
using SetupReadKeyFn = void(__fastcall*)(std::uintptr_t self, std::uintptr_t reader, int token);
using SetupValueTypeFn = std::uint64_t(__fastcall*)(int token);
using SetupGetIntFn = std::uint64_t(__fastcall*)(std::uintptr_t self, int token);
using TokenFromStringFn = int(__fastcall*)(std::uintptr_t name_obj, char flag);
using WriteKeyFn = void(__fastcall*)(std::uintptr_t writer, int token);
using WriteIntFn = void(__fastcall*)(std::uintptr_t writer, int value);
using WriteSepFn = void(__fastcall*)(std::uintptr_t writer, int what);
using ParseIntFn = int(__fastcall*)(std::uintptr_t lexer, std::uintptr_t fmt, int* out);
using ReadErrorFn = void(__fastcall*)(std::uintptr_t reader);

SetupCtorFn g_orig_setup_ctor = nullptr;
SetupCopyFn g_orig_setup_copy = nullptr;
ApplySetupFn g_orig_apply_setup = nullptr;
SetupWriteFn g_orig_setup_write = nullptr;
SetupReadKeyFn g_orig_setup_read = nullptr;
SetupValueTypeFn g_orig_setup_value_type = nullptr;
SetupGetIntFn g_orig_setup_get_int = nullptr;
WriteKeyFn g_write_key = nullptr;
WriteIntFn g_write_int = nullptr;
WriteSepFn g_write_sep = nullptr;
ParseIntFn g_parse_int = nullptr;
std::uintptr_t g_parse_int_fmt = 0;
ReadErrorFn g_read_error = nullptr;
std::atomic<int> g_log_mode{0};

int ClampMode(int v) {
    return v < 0 || v >= kFtlModeCount ? kFtlModeDefault : v;
}

std::uint8_t SafeReadMode(std::uintptr_t setup) {
    __try {
        return static_cast<std::uint8_t>(ClampMode(*reinterpret_cast<const std::uint8_t*>(setup + kSetupFtlMode)));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return static_cast<std::uint8_t>(kFtlModeDefault);
    }
}

void SafeWriteMode(std::uintptr_t setup, int v) {
    __try {
        *reinterpret_cast<std::uint8_t*>(setup + kSetupFtlMode) = static_cast<std::uint8_t>(ClampMode(v));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

std::uint8_t SafeReadRevEng(std::uintptr_t setup) {
    __try {
        return *reinterpret_cast<const std::uint8_t*>(setup + kSetupFtlRevEng) == 1 ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeWriteRevEng(std::uintptr_t setup, int v) {
    __try {
        *reinterpret_cast<std::uint8_t*>(setup + kSetupFtlRevEng) = static_cast<std::uint8_t>(v == 1 ? 1 : 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

std::uintptr_t __fastcall HookSetupCtor(std::uintptr_t self) {
    const std::uintptr_t r = g_orig_setup_ctor(self);
    if (self != 0) {
        SafeWriteMode(self, g_ftl_mode_default);
        SafeWriteRevEng(self, 0);
    }
    return r;
}

std::uintptr_t __fastcall HookSetupCopy(std::uintptr_t self, std::uintptr_t other) {
    const std::uintptr_t r = g_orig_setup_copy(self, other);
    if (self != 0 && other != 0) {
        SafeWriteMode(self, SafeReadMode(other));
        SafeWriteRevEng(self, SafeReadRevEng(other));
    }
    return r;
}

void __fastcall HookApplySetup(std::uintptr_t game_state, std::uintptr_t src) {
    g_orig_apply_setup(game_state, src);
    if (game_state == 0 || src == 0) return;
    const std::uintptr_t dst = SafeReadPtr(game_state + 0x7d0);
    if (dst == 0) return;
    const int before = SafeReadMode(dst);
    SafeWriteMode(dst, SafeReadMode(src));
    SafeWriteRevEng(dst, SafeReadRevEng(src));
    if (g_log_mode.fetch_add(1, std::memory_order_relaxed) < 20) {
        FTL_LOG("ftl mode: galaxy setup applied, mode %d -> %d, reverse engineering %d", before,
                static_cast<int>(SafeReadMode(dst)), static_cast<int>(SafeReadRevEng(dst)));
    }
}

void __fastcall HookSetupWrite(std::uintptr_t self, std::uintptr_t writer) {
    g_orig_setup_write(self, writer);
    if (self == 0 || writer == 0 || g_ftl_mode_token < 0) return;
    g_write_key(writer, g_ftl_mode_token);
    g_write_int(writer, SafeReadMode(self));
    g_write_sep(writer, 0x10);
    if (g_ftl_reveng_token >= 0) {
        g_write_key(writer, g_ftl_reveng_token);
        g_write_int(writer, SafeReadRevEng(self));
        g_write_sep(writer, 0x10);
    }
}

void __fastcall HookSetupReadKey(std::uintptr_t self, std::uintptr_t reader, int token) {
    const bool rev = token == g_ftl_reveng_token && g_ftl_reveng_token >= 0;
    if ((!rev && (token != g_ftl_mode_token || g_ftl_mode_token < 0)) || self == 0 || reader == 0) {
        g_orig_setup_read(self, reader, token);
        return;
    }
    int v = 0;
    const std::uintptr_t lexer = SafeReadPtr(reader + 0x288);
    if (lexer == 0 || g_parse_int(lexer, g_parse_int_fmt, &v) == 0) {
        g_read_error(reader);
        return;
    }
    if (rev) {
        SafeWriteRevEng(self, v);
    } else {
        SafeWriteMode(self, v);
    }
    if (g_log_mode.fetch_add(1, std::memory_order_relaxed) < 20) {
        FTL_LOG("ftl mode: read %s = %d from the galaxy setup", rev ? "ftl_reverse_eng" : "ftl_mode", v);
    }
}

std::uint64_t __fastcall HookSetupValueType(int token) {
    if (token == g_ftl_mode_token && g_ftl_mode_token >= 0) return 0;  // int
    if (token == g_ftl_reveng_token && g_ftl_reveng_token >= 0) return 0;
    return g_orig_setup_value_type(token);
}

std::uint64_t __fastcall HookSetupGetInt(std::uintptr_t self, int token) {
    if (token == g_ftl_mode_token && g_ftl_mode_token >= 0 && self != 0) return SafeReadMode(self);
    if (token == g_ftl_reveng_token && g_ftl_reveng_token >= 0 && self != 0) return SafeReadRevEng(self);
    return g_orig_setup_get_int(self, token);
}

// The token id of "ftl_mode" (created as a dynamic token before the scripts load, so
// every machine gets the same id). The function takes an object with an MSVC
// std::string at +0x10 (size +0x20, capacity +0x28).
int MakeToken(const char* name) {
    const auto fn = reinterpret_cast<TokenFromStringFn>(Addr("TokenFromString"));
    if (fn == nullptr) return -1;
    alignas(16) unsigned char obj[0x40] = {};
    const std::size_t n = std::strlen(name);
    if (n >= 16) return -1;
    std::memcpy(obj + 0x10, name, n);
    *reinterpret_cast<std::uint64_t*>(obj + 0x20) = n;
    *reinterpret_cast<std::uint64_t*>(obj + 0x28) = 15;
    __try {
        return fn(reinterpret_cast<std::uintptr_t>(obj), 1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

// stellaris_ftl.ini [ftl] mode= — first in the script mod's folder
// (Documents\Paradox Interactive\Stellaris\mod\stellaris_ftl_overhaul), then next to the exe.
int ReadModeFrom(const std::wstring& ini) {
    if (GetFileAttributesW(ini.c_str()) == INVALID_FILE_ATTRIBUTES) return -1;
    FTL_LOG("ftl mode: settings file %ls", ini.c_str());
    return ClampMode(static_cast<int>(GetPrivateProfileIntW(L"ftl", L"mode", kFtlModeDefault, ini.c_str())));
}

int ReadDefaultMode() {
    PWSTR docs = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &docs)) && docs != nullptr) {
        const std::wstring ini = std::wstring(docs) +
                                 L"/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul/stellaris_ftl.ini";
        CoTaskMemFree(docs);
        const int v = ReadModeFrom(ini);
        if (v >= 0) return v;
    }
    wchar_t path[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring exe(path, len);
    const std::size_t slash = exe.find_last_of(L"/\\");
    const int v = ReadModeFrom((slash == std::wstring::npos ? std::wstring() : exe.substr(0, slash + 1)) +
                               L"stellaris_ftl.ini");
    return v >= 0 ? v : kFtlModeDefault;
}

bool ResolveFtlMode() {
    const std::uintptr_t w = Addr("GalaxySetup::Write");
    const std::uintptr_t r = Addr("GalaxySetup::ReadKey");
    const auto* wb = reinterpret_cast<const unsigned char*>(w);
    const auto* rb = reinterpret_cast<const unsigned char*>(r);
    // Write +0x2c CALL WriteKey, +0x8f CALL WriteInt, +0x9c CALL WriteSeparator
    // ReadKey +0x1ff LEA RDX,[fmt], +0x20d CALL ParseInt, +0xab0: 75 08 48 8B CF E8 (error call at +0xab5)
    if (wb[0x2c] != 0xE8 || wb[0x8f] != 0xE8 || wb[0x9c] != 0xE8 || rb[0x1ff] != 0x48 || rb[0x200] != 0x8D ||
        rb[0x201] != 0x15 || rb[0x20d] != 0xE8 || rb[0xab0] != 0x75 || rb[0xab5] != 0xE8) {
        FTL_LOG("ftl mode: unexpected bytes in GalaxySetup::Write / ReadKey");
        return false;
    }
    g_write_key = reinterpret_cast<WriteKeyFn>(CallTarget(w + 0x2c));
    g_write_int = reinterpret_cast<WriteIntFn>(CallTarget(w + 0x8f));
    g_write_sep = reinterpret_cast<WriteSepFn>(CallTarget(w + 0x9c));
    g_parse_int_fmt = sig::RipTarget(r + 0x202, r + 0x206);
    g_parse_int = reinterpret_cast<ParseIntFn>(CallTarget(r + 0x20d));
    g_read_error = reinterpret_cast<ReadErrorFn>(CallTarget(r + 0xab5));
    g_ftl_mode_default = ReadDefaultMode();
    FTL_LOG("ftl mode: write key/int/sep rva 0x%llx/0x%llx/0x%llx, parse int 0x%llx, error 0x%llx, default mode %d",
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_write_key) - sig::ModuleBase()),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_write_int) - sig::ModuleBase()),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_write_sep) - sig::ModuleBase()),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_parse_int) - sig::ModuleBase()),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_read_error) - sig::ModuleBase()),
            g_ftl_mode_default);
    return g_write_key && g_write_int && g_write_sep && g_parse_int && g_read_error && g_parse_int_fmt;
}

// ---- FTL mode on the game setup screen ----
// The screen builds each category of a tab (BuildCategory: SetupCategory::ctor, one
// widget per `setting = <token>` through a switch, Add, Finalize). Before the General
// tab's GALAXY category is finalized, a spinner "FTL mode" is added: an object built
// like the crisis type spinner (base spinner ctor + the crisis spinner's vtables, the
// primary one copied with our Refresh / Next / Prev). Refresh runs the crisis refresh
// (buttons enabled for the host only) and then shows our value; Next / Prev post a
// galaxy_configuration_command with a copy of the setup and the new mode, exactly as
// the vanilla spinners do (the host sends it to the clients).
constexpr std::size_t kSpinnerSize = 0x170;
constexpr std::size_t kCommandSize = 0x1d8;
constexpr int kVtEntries = 64;
const char* const kFtlModeCategory = "GALAXY_SETTINGS_CATEGORY_GALAXY";

using BuildCategoryFn = void(__fastcall*)(std::uintptr_t view, int tab, std::uintptr_t ctx, char mp);
using CategoryCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, std::uintptr_t name_obj, std::uintptr_t x);
using CategoryAddFn = void(__fastcall*)(std::uintptr_t cat, std::uintptr_t entry);
using CategoryFinalizeFn = void(__fastcall*)(std::uintptr_t cat);
using SpinnerCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, std::uintptr_t ctx, void* label, void* tooltip,
                                                  std::uintptr_t extra);
using WidgetFn = void(__fastcall*)(std::uintptr_t self);
using LocalizeFn = std::uintptr_t(__fastcall*)(void* out, const void* view, std::uintptr_t a, std::uintptr_t b);
using LocFreeFn = void(__fastcall*)(void* out);
using SetTextFn = void(__fastcall*)(std::uintptr_t textbox, const void* view);
using PostCommandFn = void(__fastcall*)(std::uintptr_t cmd, int flag);

BuildCategoryFn g_orig_build_category = nullptr;
CategoryCtorFn g_orig_category_ctor = nullptr;
CategoryFinalizeFn g_orig_category_finalize = nullptr;
CategoryAddFn g_category_add = nullptr;
SpinnerCtorFn g_spinner_ctor = nullptr;
WidgetFn g_crisis_refresh = nullptr;
LocalizeFn g_localize = nullptr;
LocFreeFn g_loc_free = nullptr;
SetTextFn g_set_text = nullptr;
PostCommandFn g_post_command = nullptr;
std::uintptr_t g_spinner_extra = 0;
std::uintptr_t g_crisis_vt[4] = {};  // primary, +0x08, +0x48, +0x80
std::uintptr_t g_setup_cmd_vt = 0;
std::uintptr_t g_setup_cmd_inner_vt = 0;
std::uintptr_t g_game_state_var = 0;

// game date (game state + 0xc0), -1 if unknown
std::int64_t SafeGameDate() {
    const std::uintptr_t gs = SafeReadPtr(g_game_state_var);
    return gs ? static_cast<std::int64_t>(SafeReadPtr(gs + 0xc0) & 0xffffffffu) : -1;
}
std::uintptr_t g_ftl_spinner_vt[kVtEntries] = {};
std::uintptr_t g_reveng_spinner_vt[kVtEntries] = {};

thread_local int t_setup_tab = -1;
thread_local std::uintptr_t t_setup_ctx = 0;
thread_local char t_setup_category[96] = {};

// Paradox string object: MSVC std::string at +0x10 (size +0x20, capacity +0x28).
struct GameStr {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    char buf[16] = {};
    std::uint64_t size = 0;
    std::uint64_t cap = 15;
};
static_assert(sizeof(GameStr) == 0x30, "GameStr layout");
struct StrView {
    const char* p;
    std::uint32_t len;
    std::uint8_t z;
    std::uint8_t pad[3];
};

// `text` must outlive the string when it is longer than 15 characters: then the string only
// points at it (first int 1 = not owned, the game does not free it).
void MakeGameStr(GameStr* s, const char* text) {
    const std::size_t n = std::strlen(text);
    if (n <= 15) {
        std::memcpy(s->buf, text, n);
        s->size = n;
        return;
    }
    s->a = 1;
    std::memcpy(s->buf, &text, sizeof(text));
    s->size = n;
    s->cap = n | 15;
}

// ---- FTL inhibitor catch at the start of a jump ----
// StartJump (move, waypoint) runs once per bypass jump: it rebuilds the movement route to the
// waypoint (the exit point of the next jump) and starts the windup. The player's route and order
// stay untouched (the map arrow shows them); only a caught jump goes to the inhibitor system
// instead (route rebuilt by the game to that system, the in-system leg to the star dropped, so the
// fleet stays at the exit point). On arrival (ExitTransit) the orders are cancelled, unless the
// order target is the inhibitor system itself, and the owner gets a message.
using StartJumpFn = std::uintptr_t(__fastcall*)(std::uintptr_t move, std::uintptr_t waypoint, std::uintptr_t a3,
                                                std::uintptr_t a4);
StartJumpFn g_orig_start_jump = nullptr;
using ExitTransitHookFn = void(__fastcall*)(std::uintptr_t move, std::uintptr_t step_copy);
ExitTransitHookFn g_orig_exit_transit = nullptr;
using ClearOrdersFn = void(__fastcall*)(std::uintptr_t fleet, int flags);
using ClearQueueFn = void(__fastcall*)(std::uintptr_t fleet);
using MoveStopFn = void(__fastcall*)(std::uintptr_t move);
using CreateMessageFn = std::uintptr_t(__fastcall*)(std::uintptr_t mgr, std::uintptr_t country, GameStr* type,
                                                    GameStr* text, int days);
using AddVarFn = void(__fastcall*)(std::uintptr_t msg, GameStr* name, std::uintptr_t value, std::uintptr_t vars);
using PostMessageFn = void(__fastcall*)(std::uintptr_t msg, char flag);
using StrDtorFn = void(__fastcall*)(GameStr* s);
using NameValueFn = std::uintptr_t(__fastcall*)(std::uintptr_t name_obj, GameStr* buf);
ClearOrdersFn g_clear_orders = nullptr;
ClearQueueFn g_clear_queue = nullptr;
MoveStopFn g_move_stop = nullptr;
CreateMessageFn g_create_message = nullptr;
AddVarFn g_msg_add_var = nullptr;
PostMessageFn g_post_message = nullptr;
StrDtorFn g_str_dtor = nullptr;
std::uintptr_t g_msg_mgr_var = 0;  // address of the message manager pointer

constexpr std::uintptr_t kMoveOrderTargetSystem = 0x250;  // system of the current order's target
struct CaughtJump {
    std::uint32_t inhibitor;
    std::uint32_t from;
    std::uint32_t to;
};
SRWLOCK g_caught_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, CaughtJump> g_caught;  // fleet id -> caught jump
std::atomic<long long> g_inh_cancels{0};

std::uint32_t CaughtJumpTo(std::uint32_t fleet_id) {
    std::uint32_t r = 0xffffffffu;
    AcquireSRWLockShared(&g_caught_lock);
    if (!g_caught.empty()) {
        const auto it = g_caught.find(fleet_id);
        if (it != g_caught.end()) r = it->second.inhibitor;
    }
    ReleaseSRWLockShared(&g_caught_lock);
    return r;
}

bool SafeFleetName(std::uintptr_t obj_name, GameStr* msg_name, std::uintptr_t msg, const char* var) {
    __try {
        GameStr buf{};
        const auto fn = *reinterpret_cast<NameValueFn const*>(*reinterpret_cast<const std::uintptr_t*>(obj_name) + 0x30);
        const std::uintptr_t value = fn(obj_name, &buf);
        MakeGameStr(msg_name, var);
        g_msg_add_var(msg, msg_name, value, msg + 0x50);
        if (g_str_dtor != nullptr) g_str_dtor(&buf);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// "$FLEET$ was pulled out of FTL by an inhibitor in $SYSTEM$" (common/message_types in the mod);
// shown only to a human owner (PostMessage drops it otherwise).
void SafePostInhibitorMessage(std::uintptr_t fleet, std::uint32_t system_id, const char* type_key, const char* text_key) {
    if (g_create_message == nullptr || g_msg_add_var == nullptr || g_post_message == nullptr || g_msg_mgr_var == 0) return;
    const std::uintptr_t country = game::CountryFromId(game::FleetOwnerId(fleet));
    const std::uintptr_t system = game::SystemFromId(system_id);
    if (country == 0 || system == 0) return;
    __try {
        const std::uintptr_t mgr = *reinterpret_cast<const std::uintptr_t*>(g_msg_mgr_var);
        if (mgr == 0) return;
        GameStr type{}, text{};
        MakeGameStr(&type, type_key);
        MakeGameStr(&text, text_key);
        const std::uintptr_t msg = g_create_message(mgr, country, &type, &text, 30);
        if (msg == 0) return;
        GameStr name1{}, name2{};
        SafeFleetName(fleet + 0x50, &name1, msg, "FLEET");
        SafeFleetName(system + 0x38, &name2, msg, "SYSTEM");
        const auto has_loc = *reinterpret_cast<bool(__fastcall* const*)(std::uintptr_t)>(*reinterpret_cast<const std::uintptr_t*>(msg) + 0x38);
        if (has_loc(msg)) *reinterpret_cast<std::uint32_t*>(msg + 0xc8) = system_id;
        g_post_message(msg, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

bool SafeCancelFleetOrders(std::uintptr_t fleet, std::uintptr_t move) {
    if (g_clear_orders == nullptr || g_clear_queue == nullptr || g_move_stop == nullptr) return false;
    __try {
        g_clear_orders(fleet, 7);
        g_clear_queue(fleet);
        g_move_stop(move);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// The system each fleet came from (its last bypass jump started there): a jump back to it is never
// caught (as vanilla lets a fleet leave an inhibited system by the hyperlane it came by). Kept by the
// DLL (simulation thread, the same on every machine); empty after loading a save.
SRWLOCK g_prev_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, std::uint32_t> g_prev_system;  // fleet id -> system id

// A fleet in a system with a hostile FTL inhibitor (the inhibitor's own system) may leave through
// inhibitable bypasses only back to the system it came from — as vanilla hyperlanes. Not trapped when
// the came-from system is not known (after loading a save, before the first jump) or the owner
// ignores inhibitors.
void FleetTrap(std::uintptr_t fleet, std::uint32_t* trap_system, std::uint32_t* trap_to) {
    *trap_system = 0xffffffffu;
    *trap_to = 0xffffffffu;
    if (fleet == 0 || !IsFleetObject(fleet)) return;
    const auto here = static_cast<std::uint32_t>(SafeReadPtr(fleet + kFleetMove + kMovePos + 0x20) & 0xffffffffu);
    if (here == 0xffffffffu) return;
    std::uint32_t came_from = 0xffffffffu;
    const auto fleet_id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
    AcquireSRWLockShared(&g_prev_lock);
    const auto it = g_prev_system.find(fleet_id);
    if (it != g_prev_system.end()) came_from = it->second;
    ReleaseSRWLockShared(&g_prev_lock);
    if (came_from == 0xffffffffu || came_from == here) return;
    const std::uintptr_t country = game::CountryFromId(game::FleetOwnerId(fleet));
    if (country == 0 || SafeIgnoresInhibitors(country) || IsMonsterCountry(country)) return;
    for (const InhibitorSystem& e : InhibitorSystems()) {
        if (e.system != here) continue;
        if (HostileInhibitorRadius(e, country) > 0) {
            *trap_system = here;
            *trap_to = came_from;
        }
        return;
    }
}

// Reach of a jump through `bypass` for `fleet` from `from` to `to`: *center = the system the reach is
// measured from; 0 = no limit.
std::int64_t JumpReach(std::uintptr_t fleet, std::uintptr_t bypass, std::uint32_t from, std::uint32_t to,
                       std::uint32_t* center) {
    *center = from;
    const std::uintptr_t type = game::BypassType(bypass);
    const types::BypassClass cls = types::ClassifyBypassType(type);
    if (cls == types::BypassClass::kWarpOwnRange) return types::BypassOwnRange(type);
    // a wormhole jump enters through the warp node of the far end (log: "wormhole fleet ... through
    // bypass ... (ftl_warp_anchor)"), so the fleet's FTL type decides before the node class
    if (cls == types::BypassClass::kWarpNode && types::FleetFtl(fleet).type != Ftl::kWormhole) {
        return types::FleetFtl(fleet).warp_range;
    }
    if (cls == types::BypassClass::kWormholeStation || types::FleetFtl(fleet).type == Ftl::kWormhole) {
        const std::uint32_t owner = game::FleetOwnerId(fleet);
        const std::int64_t rf = OwnStationRangeIn(from, owner);
        if (rf > 0) return rf;
        const std::int64_t rt = OwnStationRangeIn(to, owner);
        if (rt > 0) {
            *center = to;
            return rt;
        }
    }
    return 0;
}

// The bypass a starting jump goes through: the entry bypass of the current step (step copy, method 1),
// else of the first route step with method 1; 0 if none (hyperlane).
std::uintptr_t JumpEntryBypass(std::uintptr_t move) {
    if ((SafeReadPtr(move + kMoveStepMethod) & 0xffffffffu) == 1) {
        const std::uintptr_t b = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(move + kMoveEntryBypass) & 0xffffffffu));
        // the step copy may still name the bypass the game first picked for the pair (a hyperdrive
        // fleet's relay jump showed the target's warp anchor there): only a bypass the fleet may use
        const std::uintptr_t fleet = SafeReadPtr(move + kMoveFleet);
        if (b != 0 && (!IsFleetObject(fleet) || PairBypassUsable(b, types::FleetFtl(fleet).type, types::FleetFtl(fleet).jump))) return b;
    }
    const int count = static_cast<int>(SafeReadPtr(move + kMoveStepCount) & 0xffffffffu);
    const std::uintptr_t steps = SafeReadPtr(move + kMoveStep);
    for (int i = 0; i < count && i < 4 && steps != 0; ++i) {
        const std::uintptr_t s = steps + static_cast<std::uintptr_t>(i) * 0x30;
        if ((SafeReadPtr(s + 0x28) & 0xffffffffu) == 1) {
            return game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(s + 0x2c) & 0xffffffffu));
        }
    }
    return 0;
}

std::uintptr_t __fastcall HookStartJump(std::uintptr_t move, std::uintptr_t waypoint, std::uintptr_t a3, std::uintptr_t a4) {
    const std::uintptr_t fleet = SafeReadPtr(move + kMoveFleet);
    std::uint32_t inh_sys = 0xffffffffu, from = 0xffffffffu, to = 0xffffffffu;
    Ftl ftl = Ftl::kHyper;
    {
        static std::atomic<int> entry{0};
        if (entry.fetch_add(1, std::memory_order_relaxed) < 30) {
            [[maybe_unused]] const bool is_fleet = IsFleetObject(fleet);
        }
    }
    if (waypoint != 0 && IsFleetObject(fleet)) {
        ftl = types::FleetFtl(fleet).type;
        const std::uintptr_t country = game::CountryFromId(game::FleetOwnerId(fleet));
        // the bypass of this jump decides (ftl_overhaul_inhibitable), not the fleet's FTL type
        const std::uintptr_t jump_bypass = JumpEntryBypass(move);
        from = static_cast<std::uint32_t>(SafeReadPtr(move + kMovePos + 0x20) & 0xffffffffu);
        to = static_cast<std::uint32_t>(SafeReadPtr(waypoint + 0x20) & 0xffffffffu);
        const auto fleet_id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
        std::uint32_t came_from = 0xffffffffu;
        AcquireSRWLockExclusive(&g_prev_lock);
        {
            const auto it = g_prev_system.find(fleet_id);
            if (it != g_prev_system.end()) came_from = it->second;
            if (jump_bypass != 0 && from != 0xffffffffu && from != to) g_prev_system[fleet_id] = from;
            if (g_prev_system.size() > 65536) g_prev_system.clear();
        }
        ReleaseSRWLockExclusive(&g_prev_lock);
        const int inhibit_mode = jump_bypass != 0 ? types::BypassInhibitable(game::BypassType(jump_bypass)) : 0;
        if (inhibit_mode > 0 && country != 0 &&
            !SafeIgnoresInhibitors(country) && !IsMonsterCountry(country) && to != came_from) {
            const std::vector<InhibitorSystem> inh = InhibitorSystems();
            if (!inh.empty() && from != to && from != 0xffffffffu && to != 0xffffffffu) {
                std::uint32_t center = from;
                // line: no reach limit; reach: the jump's reach (a type without one: as line)
                const std::int64_t reach = inhibit_mode == 2 ? JumpReach(fleet, jump_bypass, from, to, &center) : 0;
                inh_sys = CatchingInhibitor(fleet, country, from, to, inh, center, reach);
            }
            static std::atomic<int> diag{0};
        }
    }
    if (inh_sys == 0xffffffffu) return g_orig_start_jump(move, waypoint, a3, a4);
    alignas(16) unsigned char saved[0x40] = {};
    alignas(16) unsigned char target[0x40] = {};
    if (!SafeCopyBytes(waypoint, saved, 0x30) || !SafeMakeSystemTarget(waypoint, inh_sys, target, 0x30)) {
        return g_orig_start_jump(move, waypoint, a3, a4);
    }
    const auto caught_id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
    t_catch_fleet = caught_id;  // the rebuilt route starts where the fleet is (SafeDirectionalDeparture)
    std::uintptr_t r = g_orig_start_jump(move, reinterpret_cast<std::uintptr_t>(target), a3, a4);
    t_catch_fleet = 0xffffffffu;
    const int count = static_cast<int>(SafeReadPtr(move + kMoveStepCount) & 0xffffffffu);
    const std::uintptr_t steps = SafeReadPtr(move + kMoveStep);
    const std::uint32_t arrive = count >= 2 && steps != 0
                                     ? static_cast<std::uint32_t>(SafeReadPtr(steps + 0x30 + 0x20) & 0xffffffffu)
                                     : 0xffffffffu;
    if (arrive != inh_sys) {
        // no jump to the inhibitor system: the original jump (never strand the fleet)
        r = g_orig_start_jump(move, reinterpret_cast<std::uintptr_t>(saved), a3, a4);
        return r;
    }
    // stay at the exit point: drop the in-system leg to the system's centre
    if (count > 2) SafeWriteU32(move + kMoveStepCount, 2);
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
    AcquireSRWLockExclusive(&g_caught_lock);
    g_caught[id] = CaughtJump{inh_sys, from, to};
    ReleaseSRWLockExclusive(&g_caught_lock);
    g_inh_catches.fetch_add(1, std::memory_order_relaxed);
    if (g_log_inh.fetch_add(1, std::memory_order_relaxed) < 30) {
        char type_key[64];
        SafeCountryTypeKey(game::CountryFromId(game::FleetOwnerId(fleet)), type_key, sizeof(type_key));
    }
    return r;
}

// ---- AI: the Jump order around FTL inhibitors (user decision 2026-12-09, variant A) ----
// The vanilla AI turns a fleet's move order into the Jump order (AI::TryJumpDrive 0x140d2ff60 in 4.6.2: all ships
// with jump drives, cooldown, target at least MIN_DISTANCE_TO_JUMP jumps away by Country::GetJumps, bravery
// AI_JUMP_DRIVE_BRAVERY; the order's range is checked when it is posted). When the fleet's normal route to its target
// would be caught by a hostile FTL inhibitor (the StartJump check on every bypass step) or the fleet is trapped in an
// inhibitor's system, the GetJumps call of that function answers "far" (0x7fff): the AI jumps even to a near target.
// Bravery and range stay vanilla.
thread_local std::uintptr_t t_ai_jump_fleet = 0;
std::uintptr_t g_ai_jump_ret = 0;
std::atomic<long long> g_ai_jump_forced{0};

bool AiRouteBlockedByInhibitor(std::uintptr_t fleet) {
    if (!IsFleetObject(fleet)) return false;
    const std::uintptr_t country = game::CountryFromId(game::FleetOwnerId(fleet));
    if (country == 0 || SafeIgnoresInhibitors(country) || IsMonsterCountry(country)) return false;
    std::uint32_t trap_system = 0xffffffffu, trap_to = 0xffffffffu;
    FleetTrap(fleet, &trap_system, &trap_to);
    if (trap_system != 0xffffffffu) return true;  // in a hostile inhibitor's system: only back where it came from
    const std::vector<InhibitorSystem> inh = InhibitorSystems();
    if (inh.empty()) return false;
    const std::uintptr_t move = fleet + kFleetMove;
    std::uint32_t prev = static_cast<std::uint32_t>(SafeReadPtr(move + kMovePos + 0x20) & 0xffffffffu);
    const int count = static_cast<int>(SafeReadPtr(move + kMoveStepCount) & 0xffffffffu);
    const std::uintptr_t steps = SafeReadPtr(move + kMoveStep);
    for (int i = 0; i < count && i < 64 && steps != 0; ++i) {
        const std::uintptr_t s = steps + static_cast<std::uintptr_t>(i) * 0x30;
        const auto sys = static_cast<std::uint32_t>(SafeReadPtr(s + 0x20) & 0xffffffffu);
        const auto method = static_cast<int>(SafeReadPtr(s + 0x28) & 0xffffffffu);
        if (method == 1 && sys != prev && sys != 0xffffffffu && prev != 0xffffffffu) {
            const std::uintptr_t b = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(s + 0x2c) & 0xffffffffu));
            const int mode = b != 0 ? types::BypassInhibitable(game::BypassType(b)) : 0;
            if (mode > 0) {
                std::uint32_t center = prev;
                const std::int64_t reach = mode == 2 ? JumpReach(fleet, b, prev, sys, &center) : 0;
                const std::uint32_t catcher = CatchingInhibitor(fleet, country, prev, sys, inh, center, reach);
                if (catcher != 0xffffffffu) return true;
            }
        }
        if (sys != 0xffffffffu) prev = sys;
    }
    return false;
}

using AiJumpFn = std::uint64_t(__fastcall*)(std::uintptr_t minister, std::uintptr_t fleet, char flag);
AiJumpFn g_orig_ai_jump = nullptr;

std::uint64_t __fastcall HookAiJump(std::uintptr_t minister, std::uintptr_t fleet, char flag) {
    const std::uintptr_t saved = t_ai_jump_fleet;
    t_ai_jump_fleet = fleet;
    const std::uint64_t r = g_orig_ai_jump(minister, fleet, flag);
    t_ai_jump_fleet = saved;
    return r;
}

// ---- FTL magnet (1.9 subspace snare) ----
// Ships with ftl_magnet = yes are listed in sys + 0x1298 (ids, count + 0x12a4). A fleet arriving
// in a system with a magnet of a hostile country (any FTL) comes out 50 units from the nearest
// one (direction: from the magnet to the fleet's arrival point; equal distance: lower ship id).
// pull distance: the vanilla define NGameplay.FTL_MAGNET_DISTANCE (1.9 and 4.6.1: 50)
std::atomic<long long> g_magnet_pulls{0};

struct MagnetShip {
    std::uint32_t ship;
    std::uint32_t owner;
    std::int64_t x, y;
};

void SafeReadMagnets(std::uintptr_t sys, std::uint32_t system_id, std::vector<MagnetShip>* out) {
    __try {
        const int n = *reinterpret_cast<const int*>(sys + 0x12a4);
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(sys + 0x1298);
        for (int i = 0; i < n && i < 64 && ids != nullptr; ++i) {
            const std::uint32_t sid = ids[i];
            const std::uintptr_t ship = game::ShipFromId(sid);
            if (ship == 0) continue;
            const std::uintptr_t sf = game::FleetFromId(*reinterpret_cast<const std::uint32_t*>(ship + 0xa58));
            if (sf == 0) continue;
            const std::uintptr_t pos = sf + kFleetMove + kMovePos;
            if (*reinterpret_cast<const std::uint32_t*>(pos + 0x20) != system_id) continue;
            out->push_back(MagnetShip{sid, game::ShipOwnerId(sid), *reinterpret_cast<const std::int64_t*>(pos + 8),
                                      *reinterpret_cast<const std::int64_t*>(pos + 0x10)});
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out->clear();
    }
}

// Point 50 units from the nearest hostile magnet in `system_id`, or false.
bool MagnetPoint(std::uintptr_t fleet, std::uint32_t system_id, std::int64_t px, std::int64_t py, std::int64_t* ox,
                 std::int64_t* oy) {
    if (g_is_hostile == nullptr) return false;
    const std::uintptr_t sys = game::SystemFromId(system_id);
    if (sys == 0 || (SafeReadPtr(sys + 0x12a4) & 0xffffffffu) == 0) return false;
    const std::uintptr_t country = game::CountryFromId(game::FleetOwnerId(fleet));
    if (country == 0 || SafeIgnoresInhibitors(country)) return false;
    std::vector<MagnetShip> magnets;
    SafeReadMagnets(sys, system_id, &magnets);
    const MagnetShip* best = nullptr;
    double best_d = 0;
    for (const MagnetShip& m : magnets) {
        const std::uintptr_t oc = game::CountryFromId(m.owner);
        if (oc == 0 || oc == country || !g_is_hostile(oc, country)) continue;
        const double dx = static_cast<double>(px - m.x), dy = static_cast<double>(py - m.y);
        const double d = std::sqrt(dx * dx + dy * dy);
        if (best == nullptr || d < best_d || (d == best_d && m.ship < best->ship)) {
            best = &m;
            best_d = d;
        }
    }
    if (best == nullptr) return false;
    double dx = static_cast<double>(px - best->x), dy = static_cast<double>(py - best->y);
    double len = std::sqrt(dx * dx + dy * dy);
    if (len < 1.0) {
        dx = 1.0;
        dy = 0.0;
        len = 1.0;
    }
    const double r = static_cast<double>(types::ModDefineFixed(types::ModDefine::kMagnetDistance));
    *ox = best->x + static_cast<std::int64_t>(std::llround(dx / len * r));
    *oy = best->y + static_cast<std::int64_t>(std::llround(dy / len * r));
    return true;
}

// Fleet position (and the route's arrival entry at the same spot) -> x, y.
void SafeMoveFleetTo(std::uintptr_t move, std::int64_t old_x, std::int64_t old_y, std::uint32_t system_id, std::int64_t x,
                     std::int64_t y) {
    __try {
        auto* pos = reinterpret_cast<Coord*>(move + kMovePos);
        pos->x = x;
        pos->y = y;
        const int count = *reinterpret_cast<const int*>(move + kMoveStepCount);
        const auto step = *reinterpret_cast<const std::uintptr_t*>(move + kMoveStep);
        if (count > 0 && step != 0 && *reinterpret_cast<const std::uint32_t*>(step + 0x20) == system_id) {
            auto* e = reinterpret_cast<Coord*>(step);
            const std::int64_t tol = types::kFixedOne;
            if (e->x - old_x <= tol && old_x - e->x <= tol && e->y - old_y <= tol && old_y - e->y <= tol) {
                e->x = x;
                e->y = y;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall HookExitTransit(std::uintptr_t move, std::uintptr_t step_copy) {
    g_orig_exit_transit(move, step_copy);
    const std::uintptr_t fleet = SafeReadPtr(move + kMoveFleet);
    if (fleet == 0) return;
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(fleet + 0x30) & 0xffffffffu);
    CaughtJump c{};
    bool found = false;
    AcquireSRWLockExclusive(&g_caught_lock);
    if (!g_caught.empty()) {
        auto it = g_caught.find(id);
        if (it != g_caught.end()) {
            c = it->second;
            found = true;
            g_caught.erase(it);
        }
    }
    ReleaseSRWLockExclusive(&g_caught_lock);
    const auto here = static_cast<std::uint32_t>(SafeReadPtr(move + kMovePos + 0x20) & 0xffffffffu);
    if (here == 0xffffffffu) return;
    const auto order_sys = static_cast<std::uint32_t>(SafeReadPtr(move + kMoveOrderTargetSystem) & 0xffffffffu);
    // FTL magnet: any FTL, the jump's target system
    const auto px = static_cast<std::int64_t>(SafeReadPtr(move + kMovePos + 8));
    const auto py = static_cast<std::int64_t>(SafeReadPtr(move + kMovePos + 0x10));
    std::int64_t mx = 0, my = 0;
    const bool pulled = IsFleetObject(fleet) && MagnetPoint(fleet, here, px, py, &mx, &my);
    if (pulled) {
        SafeMoveFleetTo(move, px, py, here, mx, my);
        g_magnet_pulls.fetch_add(1, std::memory_order_relaxed);
    }
    const bool caught = found && here == c.inhibitor;
    if (!pulled && !caught) {
        return;
    }
    static std::atomic<int> magnet_logs{0};
    [[maybe_unused]] std::atomic<int>& log_counter = pulled ? magnet_logs : g_log_inh;
    if (order_sys == here) {
        return;
    }
    const bool cancelled = SafeCancelFleetOrders(fleet, move);
    if (cancelled) g_inh_cancels.fetch_add(1, std::memory_order_relaxed);
    if (pulled) {
        SafePostInhibitorMessage(fleet, here, "FTL_MAGNET_PULL", "MESSAGE_FTL_MAGNET_PULL");
    } else {
        SafePostInhibitorMessage(fleet, here, "FTL_INHIBITOR_PULL", "MESSAGE_FTL_INHIBITOR_PULL");
    }
}

void SafeCopyStdString(std::uintptr_t str, char* out, std::size_t cap) {
    out[0] = 0;
    __try {
        const std::uint64_t n = *reinterpret_cast<const std::uint64_t*>(str + 0x10);
        const std::uint64_t c = *reinterpret_cast<const std::uint64_t*>(str + 0x18);
        const char* data = c > 15 ? *reinterpret_cast<const char* const*>(str) : reinterpret_cast<const char*>(str);
        const std::size_t k = n < cap - 1 ? static_cast<std::size_t>(n) : cap - 1;
        std::memcpy(out, data, k);
        out[k] = 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out[0] = 0;
    }
}

std::uintptr_t CurrentSetup() {
    const std::uintptr_t gs = SafeReadPtr(g_game_state_var);
    return gs ? SafeReadPtr(gs + 0x7d0) : 0;
}

void SafeShowValue(std::uintptr_t self, const char* prefix, int value) {
    __try {
        char key[32];
        std::snprintf(key, sizeof(key), "%s%d", prefix, value);
        const StrView v{key, static_cast<std::uint32_t>(std::strlen(key)), 0, {}};
        alignas(16) unsigned char out[0x40] = {};
        const std::uintptr_t r = g_localize(out, &v, 0, 0);
        const std::uintptr_t textbox = *reinterpret_cast<const std::uintptr_t*>(self + 0x98);
        if (r != 0 && textbox != 0) {
            const StrView t{*reinterpret_cast<const char* const*>(r), *reinterpret_cast<const std::uint32_t*>(r + 8), 0, {}};
            g_set_text(textbox, &t);
        }
        g_loc_free(out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall FtlSpinnerRefresh(std::uintptr_t self) {
    g_crisis_refresh(self);  // enables the buttons for the host, shows the crisis text
    SafeShowValue(self, "FTL_MODE_", SafeReadMode(CurrentSetup()));  // then our value
}

void __fastcall RevEngSpinnerRefresh(std::uintptr_t self) {
    g_crisis_refresh(self);
    SafeShowValue(self, "FTL_REVENG_", SafeReadRevEng(CurrentSetup()));
}

void SafePostSetting(std::uintptr_t offset, int value) {
    __try {
        const std::uintptr_t setup = CurrentSetup();
        if (setup == 0) return;
        auto* cmd = static_cast<unsigned char*>(g_alloc(kCommandSize));
        if (cmd == nullptr) return;
        const auto c = reinterpret_cast<std::uintptr_t>(cmd);
        *reinterpret_cast<std::uint32_t*>(c + 0x08) = 0xffffffffu;
        *reinterpret_cast<std::uint32_t*>(c + 0x0c) = 0;
        *reinterpret_cast<std::uint16_t*>(c + 0x10) = 0;
        *reinterpret_cast<std::uint32_t*>(c + 0x12) = 0xffffu;
        *reinterpret_cast<std::uint8_t*>(c + 0x16) = 0;
        *reinterpret_cast<std::uint32_t*>(c + 0x18) = 0;
        *reinterpret_cast<std::uintptr_t*>(c) = g_setup_cmd_vt;
        reinterpret_cast<SetupCopyFn>(Addr("GalaxySetup::copy"))(c + 0x20, setup);
        if (offset == kSetupFtlMode) {
            SafeWriteMode(c + 0x20, value);
        } else {
            SafeWriteRevEng(c + 0x20, value);
        }
        *reinterpret_cast<std::uintptr_t*>(c + 0x1b8) = g_setup_cmd_inner_vt;
        *reinterpret_cast<std::uint64_t*>(c + 0x1c0) = 0;
        *reinterpret_cast<std::uint64_t*>(c + 0x1c8) = 0;
        *reinterpret_cast<std::uint8_t*>(c + 0x1d0) = 0;
        g_post_command(c, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl mode: exception while posting the setup command");
    }
}

void __fastcall FtlSpinnerNext(std::uintptr_t /*self*/) {
    SafePostSetting(kSetupFtlMode, (SafeReadMode(CurrentSetup()) + 1) % kFtlModeCount);
}

void __fastcall FtlSpinnerPrev(std::uintptr_t /*self*/) {
    SafePostSetting(kSetupFtlMode, (SafeReadMode(CurrentSetup()) + kFtlModeCount - 1) % kFtlModeCount);
}

void __fastcall RevEngSpinnerToggle(std::uintptr_t /*self*/) {
    SafePostSetting(kSetupFtlRevEng, SafeReadRevEng(CurrentSetup()) ? 0 : 1);
}

std::uintptr_t SafeMakeSpinner(std::uintptr_t ctx, const char* label_key, const char* tip_key,
                               const std::uintptr_t* vt) {
    __try {
        auto* mem = g_alloc(kSpinnerSize);
        if (mem == nullptr) return 0;
        const auto obj = reinterpret_cast<std::uintptr_t>(mem);
        GameStr label, tip;
        MakeGameStr(&label, label_key);
        MakeGameStr(&tip, tip_key);
        g_spinner_ctor(obj, ctx, &label, &tip, g_spinner_extra);
        *reinterpret_cast<std::uintptr_t*>(obj + 0x00) = reinterpret_cast<std::uintptr_t>(vt);
        *reinterpret_cast<std::uintptr_t*>(obj + 0x08) = g_crisis_vt[1];
        *reinterpret_cast<std::uintptr_t*>(obj + 0x48) = g_crisis_vt[2];
        *reinterpret_cast<std::uintptr_t*>(obj + 0x80) = g_crisis_vt[3];
        return obj;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl mode: exception while creating the setup spinner");
        return 0;
    }
}

void __fastcall HookBuildCategory(std::uintptr_t view, int tab, std::uintptr_t ctx, char mp) {
    const int prev_tab = t_setup_tab;
    const std::uintptr_t prev_ctx = t_setup_ctx;
    t_setup_tab = tab;
    t_setup_ctx = ctx;
    g_orig_build_category(view, tab, ctx, mp);
    t_setup_tab = prev_tab;
    t_setup_ctx = prev_ctx;
}

std::uintptr_t __fastcall HookCategoryCtor(std::uintptr_t self, std::uintptr_t name_obj, std::uintptr_t x) {
    const std::uintptr_t r = g_orig_category_ctor(self, name_obj, x);
    if (t_setup_tab >= 0 && name_obj != 0) {
        SafeCopyStdString(name_obj + 0x10, t_setup_category, sizeof(t_setup_category));
    }
    return r;
}

void __fastcall HookCategoryFinalize(std::uintptr_t cat) {
    if (cat != 0 && t_setup_tab == 0 && std::strcmp(t_setup_category, kFtlModeCategory) == 0) {
        t_setup_category[0] = 0;
        const std::uintptr_t spinner = SafeMakeSpinner(t_setup_ctx, "FTL_MODE_LBL", "FTL_MODE_TIP", g_ftl_spinner_vt);
        if (spinner != 0) {
            g_category_add(cat, spinner);
        }
        const std::uintptr_t reveng =
            SafeMakeSpinner(t_setup_ctx, "FTL_REVENG_LBL", "FTL_REVENG_TIP", g_reveng_spinner_vt);
        if (reveng != 0) g_category_add(cat, reveng);
    }
    g_orig_category_finalize(cat);
}

bool ResolveFtlModeUi() {
    // The crisis type spinner ctor: one of the spinner ctors sharing this prologue, the
    // one that reads the string CRISIS_TYPE_LABEL_TOOLTIP.
    const std::uintptr_t label = sig::FindCString("CRISIS_TYPE_LABEL_TOOLTIP");
    const auto cands = sig::FindAll(
        "48 89 5C 24 08 57 48 81 EC 90 00 00 00 48 8B DA 48 8B F9 C7 44 24 60 00 00 00 00 48 C7 44 24 68 00 00 00 00 "
        "B9 20 00 00 00 E8");
    std::uintptr_t ctor = 0;
    int hits = 0;
    for (std::uintptr_t c : cands) {
        for (int k = 0; k < 0x100 && label != 0; ++k) {
            const std::uintptr_t t = sig::RipTarget(c + k, c + k + 4);
            if (t >= label && t < label + 0x20) {
                ctor = c;
                ++hits;
                break;
            }
        }
    }
    if (ctor == 0 || hits != 1) {
        FTL_LOG("ftl mode ui: crisis spinner ctor not found (%zu candidates, %d hits)", cands.size(), hits);
        return false;
    }
    const auto* b = reinterpret_cast<const unsigned char*>(ctor);
    auto is_lea_rax = [](const unsigned char* q) { return q[0] == 0x48 && q[1] == 0x8D && q[2] == 0x05; };
    if (!is_lea_rax(b + 0xc2) || b[0xde] != 0xE8 || !is_lea_rax(b + 0x12c) || !is_lea_rax(b + 0x136) ||
        !is_lea_rax(b + 0x141) || !is_lea_rax(b + 0x14c)) {
        FTL_LOG("ftl mode ui: unexpected bytes in the crisis spinner ctor");
        return false;
    }
    g_spinner_extra = sig::RipTarget(ctor + 0xc5, ctor + 0xc9);
    g_spinner_ctor = reinterpret_cast<SpinnerCtorFn>(CallTarget(ctor + 0xde));
    g_crisis_vt[0] = sig::RipTarget(ctor + 0x12f, ctor + 0x133);
    g_crisis_vt[1] = sig::RipTarget(ctor + 0x139, ctor + 0x13d);
    g_crisis_vt[2] = sig::RipTarget(ctor + 0x144, ctor + 0x148);
    g_crisis_vt[3] = sig::RipTarget(ctor + 0x14f, ctor + 0x153);
    const auto* vt = reinterpret_cast<const std::uintptr_t*>(g_crisis_vt[0]);
    const std::uintptr_t refresh = vt[0xb8 / 8];
    const std::uintptr_t next = vt[0xc0 / 8];
    const auto* r = reinterpret_cast<const unsigned char*>(refresh);
    const auto* n = reinterpret_cast<const unsigned char*>(next);
    if (r[0x98] != 0xE8 || r[0xe4] != 0xE8 || r[0x11f] != 0xE8 || n[0x0d] != 0x48 || n[0x0e] != 0x8B ||
        n[0x0f] != 0x05 || !is_lea_rax(n + 0xa7) || !is_lea_rax(n + 0xbf) || n[0xe7] != 0xE8) {
        FTL_LOG("ftl mode ui: unexpected bytes in the crisis spinner refresh / next");
        return false;
    }
    g_crisis_refresh = reinterpret_cast<WidgetFn>(refresh);
    g_localize = reinterpret_cast<LocalizeFn>(CallTarget(refresh + 0x98));
    g_loc_free = reinterpret_cast<LocFreeFn>(CallTarget(refresh + 0xe4));
    g_set_text = reinterpret_cast<SetTextFn>(CallTarget(refresh + 0x11f));
    g_game_state_var = sig::RipTarget(next + 0x10, next + 0x14);
    g_setup_cmd_vt = sig::RipTarget(next + 0xaa, next + 0xae);
    g_setup_cmd_inner_vt = sig::RipTarget(next + 0xc2, next + 0xc6);
    g_post_command = reinterpret_cast<PostCommandFn>(CallTarget(next + 0xe7));
    g_category_add = reinterpret_cast<CategoryAddFn>(Addr("SetupCategory::Add"));
    for (int i = 0; i < kVtEntries; ++i) g_ftl_spinner_vt[i] = vt[i];
    g_ftl_spinner_vt[0xb8 / 8] = reinterpret_cast<std::uintptr_t>(&FtlSpinnerRefresh);
    g_ftl_spinner_vt[0xc0 / 8] = reinterpret_cast<std::uintptr_t>(&FtlSpinnerNext);
    g_ftl_spinner_vt[0xc8 / 8] = reinterpret_cast<std::uintptr_t>(&FtlSpinnerPrev);
    for (int i = 0; i < kVtEntries; ++i) g_reveng_spinner_vt[i] = vt[i];
    g_reveng_spinner_vt[0xb8 / 8] = reinterpret_cast<std::uintptr_t>(&RevEngSpinnerRefresh);
    g_reveng_spinner_vt[0xc0 / 8] = reinterpret_cast<std::uintptr_t>(&RevEngSpinnerToggle);
    g_reveng_spinner_vt[0xc8 / 8] = reinterpret_cast<std::uintptr_t>(&RevEngSpinnerToggle);
    const std::uintptr_t mb = sig::ModuleBase();
    FTL_LOG("ftl mode ui: crisis spinner ctor rva 0x%llx, base ctor 0x%llx, vt 0x%llx, refresh 0x%llx, next 0x%llx, "
            "post 0x%llx, game state var 0x%llx",
            static_cast<unsigned long long>(ctor - mb),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_spinner_ctor) - mb),
            static_cast<unsigned long long>(g_crisis_vt[0] - mb), static_cast<unsigned long long>(refresh - mb),
            static_cast<unsigned long long>(next - mb),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_post_command) - mb),
            static_cast<unsigned long long>(g_game_state_var - mb));
    return g_alloc != nullptr;
}

// ---- FTL method of an empire (empire designer tab "FTL Method", 4a) ----
// Value (0 hyperspace, 1 warp, 2 wormholes) in the unused byte CEmpireDesign + 0xcae
// (the serialisation interface is design + 0x78, so + 0xc36 there). Carried by every
// ctor / copy / move / assignment, written and read as the key "ftl_method" (designs
// file, MP commands, pre-made empires), and applied to the country when the game
// creates it from the design (ApplyDesignToCountry): country flag ftl_type_hyperspace /
// ftl_type_warp / ftl_type_wormhole.
// The tab: an editor object (CEmpireEditorBase, gui type "ship_ftl_editor", editor type
// kFtlEditorType) owned by the designer view, a 5th entry in the menu section "empire",
// and hooks on the view's menu click / open / update / close / dtor and on the editor
// validator.
constexpr std::uintptr_t kDesignFtl = 0xcae;
constexpr std::uintptr_t kDesignIfaceFtl = 0xcae - 0x78;
constexpr int kFtlMethodCount = 3;
constexpr int kFtlEditorType = 0x20;   // > 0x11 ("no editor"), not a vanilla editor
constexpr int kNoEditor = 0x11;
constexpr std::size_t kEditorSize = 0x320;
constexpr std::size_t kOptionItemSize = 0x78;
const char* const kFtlMethodNames[kFtlMethodCount] = {"hyperspace", "warp", "wormhole"};
const char* const kFtlMethodFlags[kFtlMethodCount] = {"ftl_type_hyperspace", "ftl_type_warp", "ftl_type_wormhole"};

bool g_ftl_method_on = false;
int g_ftl_method_token = -1;

using DesignCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);
using DesignCtorArgsFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, int id, std::uintptr_t name,
                                                     std::uintptr_t key, char flag);
using DesignCopyFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, std::uintptr_t other);
using DesignWriteFn = void(__fastcall*)(std::uintptr_t iface, std::uintptr_t writer);
using DesignReadFn = void(__fastcall*)(std::uintptr_t iface, std::uintptr_t reader, int token);
using ApplyDesignFn = void(__fastcall*)(std::uintptr_t country, std::uintptr_t design, char a, char b, int c);
using FlagIdFn = void(__fastcall*)(std::uint16_t* out, void* name);
using FlagsSetFn = void(__fastcall*)(std::uintptr_t flags, std::uint16_t id, std::uintptr_t date, int days, int mode);
using ViewCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t view, std::uintptr_t a, std::uintptr_t b,
                                               std::uintptr_t c, std::uintptr_t d);
using ViewClickFn = void(__fastcall*)(std::uintptr_t view, std::uintptr_t button);
using ViewOpenFn = void(__fastcall*)(std::uintptr_t view, int type);
using ViewFn = void(__fastcall*)(std::uintptr_t view);
using ViewDtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t view, int flags);
using ValidateFn = std::uint64_t(__fastcall*)(int mode, std::uintptr_t design, std::uintptr_t x, int type,
                                              std::uintptr_t y);
using EditorCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, const char* gui, int type, std::uintptr_t view,
                                                 std::uintptr_t design);
using OptionCtorFn = std::uintptr_t(__fastcall*)(std::uintptr_t item, std::uintptr_t container, std::uintptr_t owner,
                                                 void(__fastcall* cb)(std::uintptr_t));
using OptionSelectFn = void(__fastcall*)(std::uintptr_t item, bool selected);
using FreeFn = void(__fastcall*)(void* p, std::size_t size);
using ObjFn = std::uintptr_t(__fastcall*)(std::uintptr_t self);
using ObjFlagsFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, int flags);
using FindByNameFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, void* name);
using ListFn = void(__fastcall*)(std::uintptr_t list, std::uintptr_t listener);

DesignCtorFn g_orig_design_ctor = nullptr;
DesignCtorArgsFn g_orig_design_ctor_args = nullptr;
DesignCopyFn g_orig_design_copy = nullptr, g_orig_design_copy_reset = nullptr, g_orig_design_move = nullptr,
             g_orig_design_assign = nullptr, g_orig_design_move_assign = nullptr;
DesignWriteFn g_orig_design_write = nullptr;
DesignReadFn g_orig_design_read = nullptr;
ApplyDesignFn g_orig_apply_design = nullptr;
FlagIdFn g_flag_id = nullptr;
FlagsSetFn g_flags_set = nullptr;
ViewCtorFn g_orig_view_ctor = nullptr;
ViewClickFn g_orig_view_click = nullptr;
ViewOpenFn g_orig_view_open = nullptr;
ViewFn g_orig_view_update = nullptr, g_orig_view_close = nullptr;
ViewDtorFn g_orig_view_dtor = nullptr;
ViewFn g_view_commit = nullptr;
ValidateFn g_orig_validate = nullptr;
EditorCtorFn g_editor_ctor = nullptr;
OptionCtorFn g_option_ctor = nullptr;
OptionSelectFn g_option_select = nullptr;
FreeFn g_free = nullptr;
std::uintptr_t g_menu_base = 0;
std::uintptr_t g_editor_base_vt = 0;
std::uintptr_t g_ftl_editor_vt[64] = {};

// Designer views and their FTL editors (the game keeps several views alive; UI thread).
struct FtlEditorItems {
    std::uintptr_t item[kFtlMethodCount] = {};
};
std::unordered_map<std::uintptr_t, std::uintptr_t> g_ftl_editor_of;   // view -> editor
std::unordered_map<std::uintptr_t, FtlEditorItems> g_ftl_items_of;    // editor -> option items

std::uintptr_t EditorOf(std::uintptr_t view) {
    const auto it = g_ftl_editor_of.find(view);
    return it == g_ftl_editor_of.end() ? 0 : it->second;
}

int ClampMethod(int v) {
    return v < 0 || v >= kFtlMethodCount ? 0 : v;
}

// Byte design + kDesignFtl: method (bits 0..3) | kDesignFtlExplicit (the FTL was chosen: designer,
// a file with ftl_method, a pre-made empire, a random design filled by the DLL). Without the bit
// the design has no FTL choice (e.g. AI empire designs generated by the game).
constexpr std::uint8_t kDesignFtlExplicit = 0x10;

int SafeDesignMethod(std::uintptr_t design) {
    __try {
        return ClampMethod(*reinterpret_cast<const std::uint8_t*>(design + kDesignFtl) & 0x0f);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeSetDesignMethod(std::uintptr_t design, int v, bool explicit_choice = true) {
    __try {
        *reinterpret_cast<std::uint8_t*>(design + kDesignFtl) =
            static_cast<std::uint8_t>(ClampMethod(v) | (explicit_choice ? kDesignFtlExplicit : 0));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

bool SafeDesignExplicit(std::uintptr_t design) {
    __try {
        return (*reinterpret_cast<const std::uint8_t*>(design + kDesignFtl) & kDesignFtlExplicit) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::uint8_t SafeDesignRaw(std::uintptr_t design) {
    __try {
        return *reinterpret_cast<const std::uint8_t*>(design + kDesignFtl) & (0x0f | kDesignFtlExplicit);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeSetDesignRaw(std::uintptr_t design, std::uint8_t v) {
    __try {
        *reinterpret_cast<std::uint8_t*>(design + kDesignFtl) = v;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// Pre-made empires: the FTL they had in 1.9 (prescripted_countries of 1.9: ftl = warp / wormhole;
// the others had hyperdrive); empires added after 1.9: chosen by theme (user asked). Set as the
// design's default when the game creates the design with its key (Design::ctorArgs), so the
// editor shows it; an ftl_method read from a file (user designs) overrides it. The design key (the prescripted_countries entry, e.g. "humans1") is
// the database object's name: a game string at design + 0x10 (std::string data + 0x20, size
// + 0x30, capacity + 0x38).
struct PremadeFtl {
    const char* key;
    int method;
};
constexpr PremadeFtl kPremadeFtl[] = {
    {"humans1", 1}, {"humans1_1", 1},                        // United Nations of Earth: warp
    {"humans2", 2}, {"humans2_1", 2},                        // Commonwealth of Man: wormholes
    {"tzynn", 1}, {"scyldari", 1}, {"blorg", 1}, {"xanid", 1},
    {"custodianship", 1}, {"custodianship_machine_age", 1},  // warp
    {"jehetma", 2}, {"kel_azaan", 2}, {"xt489", 2}, {"xt489_machine_age", 2},  // wormholes
    // Not in 1.9 (chosen by theme): explorers, conquerors, devourers, refugees -> warp;
    // mystics, technocrats, smugglers -> wormholes; the rest stays hyperspace.
    {"humans3", 1}, {"warmongers", 1}, {"djunnetic", 1}, {"yatunan_radicals", 1},
    {"broken_shackles", 1}, {"pasharti", 1}, {"glebsig", 1},
    {"tankbound", 2}, {"basidrix_cyber_ecclesia", 2}, {"lacertan_techno_protectorate", 2},
    {"hazbuzan", 2}, {"voor", 2},
    // hyperspace (1.9 hyperdrive, or chosen by theme)
    {"yondar", 0}, {"ixidar", 0}, {"chinorr", 0}, {"iferyx", 0}, {"lokken", 0}, {"tebrid", 0},
    {"tebrid_machine_age", 0}, {"lithoid_humans", 0}, {"plantoid_humans", 0}, {"open_stars", 0},
    {"zrobots", 0}, {"zrobots_machine_age", 0}, {"zhardmehka", 0}, {"free_sunbuilt_uplifters", 0},
    {"resistance", 0}, {"sathyrel", 0}, {"khennet", 0}, {"kilik", 0}, {"orbis", 0}, {"maweer", 0},
};

int SafePremadeMethod(std::uintptr_t design) {
    char key[64] = {};
    __try {
        const std::size_t size = *reinterpret_cast<const std::size_t*>(design + 0x30);
        const std::size_t cap = *reinterpret_cast<const std::size_t*>(design + 0x38);
        if (size == 0 || size >= sizeof(key) || cap < size) return -1;
        const char* data = cap > 0xf ? *reinterpret_cast<const char* const*>(design + 0x20)
                                     : reinterpret_cast<const char*>(design + 0x20);
        std::memcpy(key, data, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    for (const PremadeFtl& p : kPremadeFtl) {
        if (std::strcmp(key, p.key) == 0) return p.method;
    }
    return -1;
}

std::uintptr_t __fastcall HookDesignCtor(std::uintptr_t self) {
    const std::uintptr_t r = g_orig_design_ctor(self);
    if (self) SafeSetDesignMethod(self, 0, false);
    return r;
}

std::uintptr_t __fastcall HookDesignCtorArgs(std::uintptr_t self, int id, std::uintptr_t name, std::uintptr_t key,
                                             char flag) {
    const std::uintptr_t r = g_orig_design_ctor_args(self, id, name, key, flag);
    if (self) {
        const int pm = SafePremadeMethod(self);
        const int m = pm < 0 ? 0 : pm;
        SafeSetDesignMethod(self, m, pm >= 0);
    }
    return r;
}

#define FTL_DESIGN_COPY_HOOK(NAME, ORIG)                                            \
    std::uintptr_t __fastcall NAME(std::uintptr_t self, std::uintptr_t other) {     \
        const std::uint8_t v = other ? SafeDesignRaw(other) : 0;                    \
        const std::uintptr_t r = ORIG(self, other);                                 \
        if (self) SafeSetDesignRaw(self, v);                                        \
        return r;                                                                   \
    }
FTL_DESIGN_COPY_HOOK(HookDesignCopy, g_orig_design_copy)
FTL_DESIGN_COPY_HOOK(HookDesignCopyReset, g_orig_design_copy_reset)
FTL_DESIGN_COPY_HOOK(HookDesignMove, g_orig_design_move)
FTL_DESIGN_COPY_HOOK(HookDesignAssign, g_orig_design_assign)
FTL_DESIGN_COPY_HOOK(HookDesignMoveAssign, g_orig_design_move_assign)
#undef FTL_DESIGN_COPY_HOOK

void __fastcall HookDesignWrite(std::uintptr_t iface, std::uintptr_t writer) {
    g_orig_design_write(iface, writer);
    if (iface == 0 || writer == 0 || g_ftl_method_token < 0) return;
    g_write_key(writer, g_ftl_method_token);
    g_write_int(writer, SafeDesignMethod(iface - 0x78));
    g_write_sep(writer, 0x10);
}

void __fastcall HookDesignRead(std::uintptr_t iface, std::uintptr_t reader, int token) {
    if (token != g_ftl_method_token || g_ftl_method_token < 0 || iface == 0 || reader == 0) {
        g_orig_design_read(iface, reader, token);
        return;
    }
    int v = 0;
    const std::uintptr_t lexer = SafeReadPtr(reader + 0x288);
    if (lexer == 0 || g_parse_int(lexer, g_parse_int_fmt, &v) == 0) {
        g_read_error(reader);
        return;
    }
    SafeSetDesignMethod(iface - 0x78, v);
}

void SafeSetCountryFlag(std::uintptr_t country, const char* flag) {
    __try {
        GameStr name;
        MakeGameStr(&name, flag);
        std::uint16_t id = 0xffff;
        g_flag_id(&id, &name);
        if (id == 0xffff) return;
        const std::uintptr_t gs = SafeReadPtr(g_game_state_var);
        if (gs == 0) return;
        g_flags_set(country + 0x1ec8, id, gs + 0xc0, -1, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl method: exception while setting a country flag");
    }
}

// FTL method of a country from its design's choice and the game's FTL mode:
// 0 all (own choice), 1 hyperspace, 2 warp, 3 wormholes, 4 warp and hyperspace (own choice,
// wormholes -> hyperspace).
int MethodForMode(int design_method, int mode) {
    switch (mode) {
        case 1: return 0;
        case 2: return 1;
        case 3: return 2;
        case 4: return design_method == 2 ? 0 : design_method;
        default: return design_method;
    }
}

// Random empires (design + 0x80 set; the game fills them in RandomizeDesign(design, country, rng)
// with its synced generator rng = {counter, seed}) get a random FTL method among the ones the
// mode allows: "all" -> hyperspace 40 / warp 30 / wormholes 30 %, "warp and hyperspace" ->
// hyperspace 60 / warp 40 %.
// The value is the game's own hash of {counter, seed} with a salt in the seed; the counter is not
// advanced, so the game's random sequence is unchanged. Same on every machine (MP-safe).
using RandomizeDesignFn = void(__fastcall*)(std::uintptr_t design, std::uintptr_t country, int* rng);
RandomizeDesignFn g_orig_randomize_design = nullptr;

std::uint32_t GameRandom(std::uint32_t counter, std::uint32_t seed) {
    std::uint32_t v = seed + counter * 0xb5297a4du;
    v = (v >> 8 ^ v) + 0x68e31da4u;
    v = (v << 8 ^ v) * 0x1b56c4e9u;
    v = (v >> 8 ^ v) * 0x92d68ca2u;
    return (v >> 8 ^ v) & 0x7fffffffu;
}

// Weights (user decision): "all" 40 % hyperspace / 30 % warp / 30 % wormholes,
// "warp and hyperspace" 60 % hyperspace / 40 % warp; other modes: the mode's type.
int RandomMethodForMode(std::uint32_t r, int mode) {
    const std::uint32_t roll = r % 100u;
    if (mode == 0) return roll < 40 ? 0 : roll < 70 ? 1 : 2;
    if (mode == 4) return roll < 60 ? 0 : 1;
    return MethodForMode(0, mode);
}

void __fastcall HookRandomizeDesign(std::uintptr_t design, std::uintptr_t country, int* rng) {
    g_orig_randomize_design(design, country, rng);
    if (design == 0 || rng == nullptr) return;
    const int mode = SafeReadMode(CurrentSetup());
    if (mode != 0 && mode != 4) return;
    __try {
        if (*reinterpret_cast<const char*>(design + 0x80) == 0) return;
        const std::uint32_t r = GameRandom(static_cast<std::uint32_t>(rng[0]), static_cast<std::uint32_t>(rng[1]) ^ 0x46544c31u);
        const int m = RandomMethodForMode(r, mode);
        SafeSetDesignMethod(design, m);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl method: exception in the random design");
    }
}

// Random AI empires at game start are not created from a design (CountryFromDesign 0x140625430 is
// called for a temporary country only): their FTL type is chosen by the script ftl_mode.1.

std::uint32_t GalaxyHash() {
    std::uint32_t h = 0x811c9dc5u;
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    if (table == 0) return h;
    const auto n = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    for (std::uint32_t i = 0, used = 0; i < n && used < 16 && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        game::Pos pos{};
        if (sys == 0 || !game::SystemPosition(sys, &pos)) continue;
        for (std::int64_t v : {pos.x, pos.y}) {
            for (int b = 0; b < 8; ++b) h = (h ^ static_cast<std::uint8_t>(v >> (b * 8))) * 0x01000193u;
        }
        ++used;
    }
    return (h ^ n) * 0x01000193u;
}

std::atomic<int> g_log_apply{0};

// Before the original (which returns at once for random designs, design + 0x80): the country's FTL
// flag. A design without an FTL choice (no explicit bit: AI empire designs generated by the game) or
// a random one, in the modes with a choice ("all", "warp and hyperspace"): a random type with the
// mode's weights from a hash of the country id (country + 0x20) and of the galaxy (system positions)
// - synced game data, the same on every machine. Otherwise the design's choice limited by the mode.
void __fastcall HookApplyDesign(std::uintptr_t country, std::uintptr_t design, char a, char b, int c) {
    if (country != 0 && design != 0) {
        const int mode = SafeReadMode(CurrentSetup());
        bool random_design = false;
        std::uint32_t id = 0xffffffffu;
        __try {
            random_design = *reinterpret_cast<const char*>(design + 0x80) != 0;
            id = *reinterpret_cast<const std::uint32_t*>(country + 0x20);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        const bool expl = SafeDesignExplicit(design);
        int m;
        if ((random_design || !expl) && (mode == 0 || mode == 4)) {
            m = RandomMethodForMode(GameRandom(id, GalaxyHash() ^ 0x46544c32u), mode);
        } else {
            m = MethodForMode(SafeDesignMethod(design), mode);
        }
        SafeSetCountryFlag(country, kFtlMethodFlags[m]);
        // Log in a game only (galaxy present): the lobby applies designs to its preview country often.
        const std::uintptr_t systab = SafeReadPtr(game::SystemTableVar());
        const bool in_game = systab != 0 && (SafeReadPtr(systab + 0x20) & 0xffffffffu) != 0;
        if (in_game && g_log_apply.fetch_add(1, std::memory_order_relaxed) < 300) {
            char key[48] = {};
            __try {
                const std::size_t size = *reinterpret_cast<const std::size_t*>(design + 0x30);
                const std::size_t cap = *reinterpret_cast<const std::size_t*>(design + 0x38);
                if (size > 0 && size < sizeof(key) && cap >= size) {
                    std::memcpy(key, cap > 0xf ? *reinterpret_cast<const char* const*>(design + 0x20)
                                               : reinterpret_cast<const char*>(design + 0x20), size);
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
        }
    }
    g_orig_apply_design(country, design, a, b, c);
}

// ---- Empire preview (empire selection / new game setup): the FTL method of the design ----
// SpeciesPreview::Fill(view, design, ...) (0x1415c2010; window view + 0x78, gui type "species_preview" in
// interface/new_game_setup.gui) fills the preview of a non-random design (design + 0x80 = 0) and calls the
// origin fill at its end. After it the DLL fills our container "ftl_window" (the mod's copy of the file, where
// the origin was): text "ftl_name" / "ftl_desc" = FTL_METHOD_<type>(_DESC), one of the pictures
// "ftl_picture_<type>" shown. The method shown is the one the country will get: the design's choice limited by
// the game's FTL mode; a design without a choice in the modes "all" / "warp and hyperspace" -> FTL_METHOD_RANDOM.
// Child lookup as the game does it: window vt + 0x2a0 (container), container vt + 0xd0 (text box), + 0xe0
// (icon); widget vt + 0x90 show, + 0x88 hide.
Target g_preview_targets[] = {
    {"SpeciesPreview::Fill",
     "48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D 6C 24 B0 48 81 EC 50 01 00 00 "
     "49 8B F0 4C 8B F2 4C 8B F9 80 BA 80 00 00 00 00",
     0x15c2010},
};
using PreviewFillFn = void(__fastcall*)(std::uintptr_t view, std::uintptr_t design, std::uintptr_t a3);
using FindChildFn = std::uintptr_t(__fastcall*)(std::uintptr_t widget, GameStr* name);
PreviewFillFn g_orig_preview_fill = nullptr;

// Names longer than 15 characters are passed as not-owned pointers (MakeGameStr): nothing to free.
std::uintptr_t SafeFindChild(std::uintptr_t widget, std::size_t slot, const char* name) {
    __try {
        if (widget == 0) return 0;
        GameStr s{};
        MakeGameStr(&s, name);
        const auto fn = *reinterpret_cast<const FindChildFn*>(*reinterpret_cast<const std::uintptr_t*>(widget) + slot);
        return fn(widget, &s);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeSetLocText(std::uintptr_t textbox, const char* key) {
    if (textbox == 0 || g_localize == nullptr || g_set_text == nullptr || g_loc_free == nullptr) return;
    __try {
        const StrView v{key, static_cast<std::uint32_t>(std::strlen(key)), 0, {}};
        alignas(16) unsigned char out[0x40] = {};
        const std::uintptr_t r = g_localize(out, &v, 0, 0);
        if (r != 0) {
            const StrView t{*reinterpret_cast<const char* const*>(r), *reinterpret_cast<const std::uint32_t*>(r + 8), 0, {}};
            g_set_text(textbox, &t);
        }
        g_loc_free(out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void SafeShowWidget(std::uintptr_t w, bool show) {
    __try {
        if (w == 0) return;
        using Fn = void(__fastcall*)(std::uintptr_t);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(w);
        reinterpret_cast<Fn>(*reinterpret_cast<const std::uintptr_t*>(vt + (show ? 0x90 : 0x88)))(w);
        // as the game does after showing a widget (origin fill 0x1415c306d): vt + 0x70 too
        if (show) reinterpret_cast<Fn>(*reinterpret_cast<const std::uintptr_t*>(*reinterpret_cast<const std::uintptr_t*>(w) + 0x70))(w);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void FillPreviewFtl(std::uintptr_t view, std::uintptr_t design) {
    if (SafeReadPtr(design + 0x80) & 0xff) return;  // random design: the game shows its own page
    const std::uintptr_t ftl = SafeFindChild(SafeReadPtr(view + 0x78), 0x2a0, "ftl_window");
    if (ftl == 0) return;  // another mod's new_game_setup.gui
    // the design's own choice, not limited by the game's FTL mode (user decision); no choice: random
    const bool random = !SafeDesignExplicit(design);
    const int m = SafeDesignMethod(design);
    static const char* const kNames[kFtlMethodCount] = {"FTL_METHOD_HYPERSPACE", "FTL_METHOD_WARP", "FTL_METHOD_WORMHOLE"};
    static const char* const kPictures[kFtlMethodCount] = {"ftl_picture_hyperspace", "ftl_picture_warp",
                                                           "ftl_picture_wormhole"};
    static const char* const kDescs[kFtlMethodCount] = {"FTL_METHOD_HYPERSPACE_DESC", "FTL_METHOD_WARP_DESC",
                                                        "FTL_METHOD_WORMHOLE_DESC"};
    SafeSetLocText(SafeFindChild(ftl, 0xd0, "ftl_name"), random ? "FTL_METHOD_RANDOM" : kNames[m]);
    SafeSetLocText(SafeFindChild(ftl, 0xd0, "ftl_desc"), random ? "FTL_METHOD_RANDOM_DESC" : kDescs[m]);
    for (int i = 0; i < kFtlMethodCount; ++i) SafeShowWidget(SafeFindChild(ftl, 0xe0, kPictures[i]), !random && i == m);
}

void __fastcall HookPreviewFill(std::uintptr_t view, std::uintptr_t design, std::uintptr_t a3) {
    g_orig_preview_fill(view, design, a3);
    if (view != 0 && design != 0) FillPreviewFtl(view, design);
}

// ---- the editor ----
std::uintptr_t VCall(std::uintptr_t obj, std::size_t slot) {
    return reinterpret_cast<ObjFn>(SafeReadPtr(SafeReadPtr(obj) + slot))(obj);
}

void SafeSelectItems(std::uintptr_t editor, const FtlEditorItems& items) {
    __try {
        const std::uintptr_t design = *reinterpret_cast<const std::uintptr_t*>(editor + 0x98);
        const int m = design ? SafeDesignMethod(design) : 0;
        for (int i = 0; i < kFtlMethodCount; ++i) {
            if (items.item[i]) g_option_select(items.item[i], i == m);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void SafeRefreshSelection(std::uintptr_t editor) {
    const auto it = g_ftl_items_of.find(editor);
    if (it != g_ftl_items_of.end()) SafeSelectItems(editor, it->second);
}

void PickMethod(std::uintptr_t editor, int m) {
    if (editor == 0) return;
    const std::uintptr_t design = SafeReadPtr(editor + 0x98);
    const std::uintptr_t view = SafeReadPtr(editor + 0xa0);
    if (design == 0) return;
    SafeSetDesignMethod(design, m);
    if (view) g_view_commit(view);
    SafeRefreshSelection(editor);
}

void __fastcall OnPickHyper(std::uintptr_t owner) { PickMethod(owner, 0); }
void __fastcall OnPickWarp(std::uintptr_t owner) { PickMethod(owner, 1); }
void __fastcall OnPickWormhole(std::uintptr_t owner) { PickMethod(owner, 2); }

// vt + 0xd8: find the three option containers in our window and listen to them.
void SafeBuildItems(std::uintptr_t self, FtlEditorItems* items) {
    __try {
        const std::uintptr_t win = *reinterpret_cast<const std::uintptr_t*>(self + 0x78);
        if (win == 0) return;
        void(__fastcall * cbs[kFtlMethodCount])(std::uintptr_t) = {&OnPickHyper, &OnPickWarp, &OnPickWormhole};
        for (int i = 0; i < kFtlMethodCount; ++i) {
            if (items->item[i]) continue;
            GameStr name;
            MakeGameStr(&name, kFtlMethodNames[i]);
            const std::uintptr_t container =
                reinterpret_cast<FindByNameFn>(SafeReadPtr(SafeReadPtr(win) + 0x2a0))(win, &name);
            if (container == 0) {
                FTL_LOG("ftl method: window has no container %s", kFtlMethodNames[i]);
                continue;
            }
            auto* item = g_alloc(kOptionItemSize);
            if (item == nullptr) continue;
            std::memset(item, 0, kOptionItemSize);
            g_option_ctor(reinterpret_cast<std::uintptr_t>(item), container, self, cbs[i]);
            items->item[i] = reinterpret_cast<std::uintptr_t>(item);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl method: exception while building the editor");
    }
}

std::uintptr_t __fastcall FtlEditorBuild(std::uintptr_t self) {
    FtlEditorItems& items = g_ftl_items_of[self];
    SafeBuildItems(self, &items);
    SafeRefreshSelection(self);
    return 0;
}

std::uintptr_t __fastcall FtlEditorRefresh(std::uintptr_t self) {
    const std::uintptr_t r = reinterpret_cast<ObjFn>(reinterpret_cast<const std::uintptr_t*>(g_editor_base_vt)[0x20 / 8])(self);
    SafeRefreshSelection(self);
    return r;
}

std::uintptr_t __fastcall FtlEditorOnOpen(std::uintptr_t self) {
    const std::uintptr_t r = reinterpret_cast<ObjFn>(reinterpret_cast<const std::uintptr_t*>(g_editor_base_vt)[0xe0 / 8])(self);
    SafeRefreshSelection(self);
    return r;
}

void SafeDeleteItems(FtlEditorItems* items) {
    for (int i = 0; i < kFtlMethodCount; ++i) {
        const std::uintptr_t item = items->item[i];
        items->item[i] = 0;
        if (item == 0) continue;
        __try {
            const std::uintptr_t container = *reinterpret_cast<const std::uintptr_t*>(item);
            if (container != 0 && *reinterpret_cast<const int*>(container + 0xb3c) > 0) {
                const std::uintptr_t bg = VCall(container, 0x1e0);
                if (bg != 0) {
                    const std::uintptr_t list = bg + 0xd8;
                    reinterpret_cast<ListFn>(SafeReadPtr(SafeReadPtr(list) + 0x10))(list, item + 8);
                }
            }
            g_free(reinterpret_cast<void*>(item), kOptionItemSize);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
}

std::uintptr_t __fastcall FtlEditorDtor(std::uintptr_t self, int flags) {
    const auto it = g_ftl_items_of.find(self);
    if (it != g_ftl_items_of.end()) {
        SafeDeleteItems(&it->second);
        g_ftl_items_of.erase(it);
    }
    for (auto v = g_ftl_editor_of.begin(); v != g_ftl_editor_of.end(); ++v) {
        if (v->second == self) {
            g_ftl_editor_of.erase(v);
            break;
        }
    }
    return reinterpret_cast<ObjFlagsFn>(reinterpret_cast<const std::uintptr_t*>(g_editor_base_vt)[0])(self, flags);
}

bool EditorIsOpen(std::uintptr_t editor) {
    return editor != 0 && (VCall(editor, 0x70) & 0xff) != 0;
}

bool SafeAddMenuEntry() {
    __try {
        const std::uintptr_t sec = g_menu_base + 2 * 0x368;  // "empire"
        const std::uintptr_t data = *reinterpret_cast<const std::uintptr_t*>(sec + 0x38);
        const int cap = *reinterpret_cast<const int*>(sec + 0x40);
        int& count = *reinterpret_cast<int*>(sec + 0x44);
        if (data != sec + 0x48 || cap != 7 || count < 1 || count >= cap) {
            FTL_LOG("ftl method: unexpected menu section (data %p cap %d count %d)", reinterpret_cast<void*>(data), cap,
                    count);
            return false;
        }
        for (int i = 0; i < count; ++i) {
            if (*reinterpret_cast<const int*>(data + static_cast<std::uintptr_t>(i) * 0x70) == kFtlEditorType) return true;
        }
        const std::uintptr_t e = data + static_cast<std::uintptr_t>(count) * 0x70;
        std::memset(reinterpret_cast<void*>(e), 0, 0x70);
        *reinterpret_cast<int*>(e) = kFtlEditorType;
        MakeGameStr(reinterpret_cast<GameStr*>(e + 0x08), "FTL_METHOD");
        reinterpret_cast<GameStr*>(e + 0x08)->cap = 15;
        MakeGameStr(reinterpret_cast<GameStr*>(e + 0x38), "ship_ftl");
        reinterpret_cast<GameStr*>(e + 0x38)->cap = 15;
        ++count;
        FTL_LOG("ftl method: menu entry added (empire section, %d entries)", count);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl method: exception while adding the menu entry");
        return false;
    }
}

std::uintptr_t SafeMakeEditor(std::uintptr_t view) {
    __try {
        auto* mem = g_alloc(kEditorSize);
        if (mem == nullptr) return 0;
        const auto ed = reinterpret_cast<std::uintptr_t>(mem);
        g_editor_ctor(ed, "ship_ftl_editor", kFtlEditorType, view, view + 0x11d0);
        *reinterpret_cast<std::uintptr_t*>(ed) = reinterpret_cast<std::uintptr_t>(g_ftl_editor_vt);
        VCall(ed, 0x10);  // Init: creates the window, our +0xd8, then Close / Open
        return ed;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl method: exception while creating the editor");
        return 0;
    }
}

std::uintptr_t __fastcall HookViewCtor(std::uintptr_t view, std::uintptr_t a, std::uintptr_t b, std::uintptr_t c,
                                       std::uintptr_t d) {
    static bool menu_ok = SafeAddMenuEntry();
    const std::uintptr_t r = g_orig_view_ctor(view, a, b, c, d);
    if (menu_ok && view != 0) {
        const std::uintptr_t ed = SafeMakeEditor(view);
        if (ed != 0) g_ftl_editor_of[view] = ed;
    }
    return r;
}

void __fastcall HookViewClick(std::uintptr_t view, std::uintptr_t button) {
    if (button != 0 && static_cast<int>(SafeReadPtr(button + 0x20) & 0xffffffffu) == kFtlEditorType) {
        const std::uintptr_t ed = EditorOf(view);
        if (ed != 0 && !EditorIsOpen(ed)) {
            if (*reinterpret_cast<int*>(view + 0x508) == kFtlEditorType) *reinterpret_cast<int*>(view + 0x508) = kNoEditor;
            *reinterpret_cast<int*>(view + 0x50c) = kFtlEditorType;
        }
        return;
    }
    g_orig_view_click(view, button);
}

void __fastcall HookViewOpen(std::uintptr_t view, int type) {
    const std::uintptr_t ed = EditorOf(view);
    if (type != kFtlEditorType) {
        if (ed != 0 && EditorIsOpen(ed)) {
            g_view_commit(view);
            VCall(ed, 0x38);  // Close
        }
        g_orig_view_open(view, type);
        return;
    }
    g_orig_view_open(view, type);  // closes the open vanilla editors (with commit)
    if (ed == 0) return;
    VCall(ed, 0x30);  // Open
    *reinterpret_cast<int*>(view + 0x508) = kFtlEditorType;
    const std::uintptr_t old = SafeReadPtr(view + 0x320);
    if (old != ed) {
        if (old != 0) VCall(old, 0xc0);
        *reinterpret_cast<std::uintptr_t*>(view + 0x320) = ed;
        VCall(ed, 0xb8);
        const std::uintptr_t p = SafeReadPtr(SafeReadPtr(view + 0x80) + 0x10);
        if (p != 0) VCall(p, 0x08);
    }
}

void __fastcall HookViewUpdate(std::uintptr_t view) {
    g_orig_view_update(view);
    const std::uintptr_t ed = EditorOf(view);
    if (ed != 0 && EditorIsOpen(ed)) VCall(ed, 0x20);
}

void __fastcall HookViewClose(std::uintptr_t view) {
    g_orig_view_close(view);
    const std::uintptr_t ed = EditorOf(view);
    if (ed != 0) VCall(ed, 0x38);
}

std::uintptr_t __fastcall HookViewDtor(std::uintptr_t view, int flags) {
    const std::uintptr_t ed = EditorOf(view);
    if (ed != 0) {
        if (SafeReadPtr(view + 0x320) == ed) *reinterpret_cast<std::uintptr_t*>(view + 0x320) = 0;
        reinterpret_cast<ObjFlagsFn>(SafeReadPtr(SafeReadPtr(ed)))(ed, 1);  // erases both map entries
        g_ftl_editor_of.erase(view);
    }
    return g_orig_view_dtor(view, flags);
}

std::uint64_t __fastcall HookValidate(int mode, std::uintptr_t design, std::uintptr_t x, int type, std::uintptr_t y) {
    if (type == kFtlEditorType) return 1;
    return g_orig_validate(mode, design, x, type, y);
}

bool ResolveFtlMethod() {
    for (Target& t : g_opt_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx expected(4.6.0)=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0),
                static_cast<unsigned long long>(t.expected_rva));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    const std::uintptr_t open = OptAddr("DesignerView::OpenEditor");
    const std::uintptr_t ector = OptAddr("EditorBase::ctor");
    const auto* ob = reinterpret_cast<const unsigned char*>(open);
    const auto* eb = reinterpret_cast<const unsigned char*>(ector);
    // OpenEditor +0xf: LEA r,[menu sections]; EditorBase::ctor +0x39: LEA RAX,[base vtable]
    if ((ob[0xf] != 0x48 && ob[0xf] != 0x4C) || ob[0x10] != 0x8D || (ob[0x11] & 0xC7) != 0x05 || eb[0x39] != 0x48 ||
        eb[0x3a] != 0x8D || eb[0x3b] != 0x05) {
        FTL_LOG("ftl method: unexpected bytes in OpenEditor / EditorBase::ctor");
        return false;
    }
    g_menu_base = sig::RipTarget(open + 0x12, open + 0x16);
    g_editor_base_vt = sig::RipTarget(ector + 0x3c, ector + 0x40);
    const std::uintptr_t base_dtor = reinterpret_cast<const std::uintptr_t*>(g_editor_base_vt)[0];
    const auto* db = reinterpret_cast<const unsigned char*>(base_dtor);
    if (db[0x0f] != 0xE8 || db[0x21] != 0xE8) {
        FTL_LOG("ftl method: unexpected bytes in the editor dtor");
        return false;
    }
    g_free = reinterpret_cast<FreeFn>(CallTarget(base_dtor + 0x21));
    g_view_commit = reinterpret_cast<ViewFn>(OptAddr("DesignerView::Commit"));
    g_editor_ctor = reinterpret_cast<EditorCtorFn>(ector);
    g_option_ctor = reinterpret_cast<OptionCtorFn>(OptAddr("OptionItem::ctor"));
    g_option_select = reinterpret_cast<OptionSelectFn>(OptAddr("OptionItem::SetSelected"));
    g_flag_id = reinterpret_cast<FlagIdFn>(OptAddr("FlagId"));
    g_flags_set = reinterpret_cast<FlagsSetFn>(OptAddr("Flags::Set"));
    const auto* bvt = reinterpret_cast<const std::uintptr_t*>(g_editor_base_vt);
    for (int i = 0; i < 64; ++i) g_ftl_editor_vt[i] = bvt[i];
    g_ftl_editor_vt[0x00 / 8] = reinterpret_cast<std::uintptr_t>(&FtlEditorDtor);
    g_ftl_editor_vt[0x20 / 8] = reinterpret_cast<std::uintptr_t>(&FtlEditorRefresh);
    g_ftl_editor_vt[0xd8 / 8] = reinterpret_cast<std::uintptr_t>(&FtlEditorBuild);
    g_ftl_editor_vt[0xe0 / 8] = reinterpret_cast<std::uintptr_t>(&FtlEditorOnOpen);
    const std::uintptr_t mb = sig::ModuleBase();
    FTL_LOG("ftl method: menu sections rva 0x%llx, editor base vt 0x%llx, free 0x%llx",
            static_cast<unsigned long long>(g_menu_base - mb), static_cast<unsigned long long>(g_editor_base_vt - mb),
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_free) - mb));
    return g_alloc != nullptr && g_game_state_var != 0;
}

// ---- FTL reverse engineering (setup setting ftl_reverse_eng, 4d) ----
// The debris analysis (DebrisAnalyze) grants research progress / research options for the
// technologies of the destroyed ships' components that the country lacks, but only for
// technologies with is_reverse_engineerable (bit 0 of tech + 0xa60, tested inline). While it
// runs with the setting on (and the FTL mode "all" / "warp and hyperspace"), that bit is set
// on the 9 FTL technologies; the grants (AddProgress / AddOption) are redirected to the lowest
// tier of the branch the country lacks (the start technology first). Progress is scaled by
// the cost ratio. Prerequisites are not checked by the game here, so the redirect also keeps
// the tiers in order.
constexpr std::uintptr_t kTechReFlags = 0xa60;
constexpr int kFtlBranches = 3, kFtlTiers = 3;
const char* const kFtlTechKeys[kFtlBranches][kFtlTiers] = {
    {"tech_hyper_drive_1", "tech_hyper_drive_2", "tech_hyper_drive_3"},
    {"tech_warp_drive_1", "tech_warp_drive_2", "tech_warp_drive_3"},
    {"tech_wormhole_generation_1", "tech_wormhole_generation_2", "tech_wormhole_generation_3"},
};
bool g_re_on = false;
std::uintptr_t g_tech_db_var = 0;
std::uintptr_t g_ftl_tech[kFtlBranches][kFtlTiers] = {};
std::uintptr_t g_subspace_tech = 0;  // tech_subspace_drive (eager explorers' start drive)

int g_ftl_tech_found = -1;  // -1 not searched yet

using DebrisAnalyzeFn = void(__fastcall*)(std::uintptr_t debris, std::uintptr_t country, std::uintptr_t out,
                                          std::uintptr_t area);
using AddProgressFn = void(__fastcall*)(std::uintptr_t status, std::uintptr_t tech, std::int64_t amount);
using AddOptionFn = void(__fastcall*)(std::uintptr_t status, std::uintptr_t tech);
using TechCostFn = std::int64_t*(__fastcall*)(std::uintptr_t tech, std::int64_t* tmp, std::uintptr_t country, int x);
DebrisAnalyzeFn g_orig_debris = nullptr;
AddProgressFn g_orig_add_progress = nullptr;
AddOptionFn g_orig_add_option = nullptr;
TechCostFn g_tech_cost = nullptr;
thread_local std::uintptr_t t_debris_country = 0;

int SafeScanTechs() {
    int found = 0;
    __try {
        const std::uintptr_t db = *reinterpret_cast<const std::uintptr_t*>(g_tech_db_var);
        for (int area = 0; area < 3 && db != 0; ++area) {
            const std::uintptr_t data = *reinterpret_cast<const std::uintptr_t*>(db + 8 + (area + 7) * 0x18);
            const int n = *reinterpret_cast<const int*>(db + 0x14 + (area + 7) * 0x18);
            for (int i = 0; i < n && i < 100000 && data != 0; ++i) {
                const std::uintptr_t tech = *reinterpret_cast<const std::uintptr_t*>(data + static_cast<std::uintptr_t>(i) * 8);
                if (tech == 0) continue;
                char key[64];
                SafeCopyStdString(tech + 0x20, key, sizeof(key));
                if (g_subspace_tech == 0 && std::strcmp(key, "tech_subspace_drive") == 0) g_subspace_tech = tech;
                for (int b = 0; b < kFtlBranches; ++b) {
                    for (int t = 0; t < kFtlTiers; ++t) {
                        if (g_ftl_tech[b][t] == 0 && std::strcmp(key, kFtlTechKeys[b][t]) == 0) {
                            g_ftl_tech[b][t] = tech;
                            ++found;
                        }
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ftl reverse engineering: exception while reading the technology database");
    }
    return found;
}

void SafeFindFtlTechs() {
    const int found = SafeScanTechs();
    g_ftl_tech_found = found;
    FTL_LOG("ftl reverse engineering: %d of 9 FTL technologies found, tech_subspace_drive %s", found,
            g_subspace_tech != 0 ? "found" : "not found");
}

bool SafeCountryHasTech(std::uintptr_t country, std::uintptr_t tech) {
    __try {
        const int i = *reinterpret_cast<const int*>(tech + 8);
        if (i < 0 || i >= *reinterpret_cast<const int*>(country + 0x1ae4)) return false;
        const int j = (*reinterpret_cast<int* const*>(country + 0x1ad8))[i];
        if (j < 0) return false;
        return *reinterpret_cast<const int*>(*reinterpret_cast<char* const*>(country + 0x1ac0) + j * 0x28 + 8) > 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool CountrySeesByDistance(std::uintptr_t country);  // sensors section: warp / wormhole FTL type flag

bool CountryHasAnchorFlag(std::uintptr_t country);   // sensors section: flag ftl_knows_warp_anchors
int CountryHasFtlComponentCached(std::uintptr_t country);  // neighbour hooks: 1 yes, 0 no, -1 unknown

// Knows the warp anchors: a warp / wormhole country (flags ftl_type_warp / ftl_type_wormhole), a country
// with the flag ftl_knows_warp_anchors, a country to which a warp / wormhole component is available (any
// mod's component with ftl_overhaul_type, checked daily by the game's own availability rule), or - until
// that is known - a country with tech_warp_drive_1..3, tech_wormhole_generation_1..3 or tech_subspace_drive.
bool CountryKnowsAnchors(std::uintptr_t country) {
    if (country == 0) return true;
    bool any_tech = g_subspace_tech != 0;
    for (int b = 1; b <= 2; ++b) {
        for (int t = 0; t < kFtlTiers; ++t) any_tech = any_tech || g_ftl_tech[b][t] != 0;
    }
    if (CountrySeesByDistance(country) || CountryHasAnchorFlag(country)) return true;
    // a warp / wormhole component available to the country (any mod's ftl_overhaul_type = warp / wormhole /
    // wormhole_generator component, the game's own availability check; refreshed daily)
    const int comp = CountryHasFtlComponentCached(country);
    if (comp >= 0) return comp == 1;
    if (!any_tech) return true;  // nothing known yet: as before
    if (g_subspace_tech != 0 && SafeCountryHasTech(country, g_subspace_tech)) return true;
    for (int b = 1; b <= 2; ++b) {  // warp, wormhole
        for (int t = 0; t < kFtlTiers; ++t) {
            if (g_ftl_tech[b][t] != 0 && SafeCountryHasTech(country, g_ftl_tech[b][t])) return true;
        }
    }
    return false;
}

std::int64_t SafeTechCost(std::uintptr_t tech, std::uintptr_t country) {
    __try {
        std::int64_t tmp = 0;
        const std::int64_t* r = g_tech_cost(tech, &tmp, country, 0);
        return r ? *r : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

bool ReverseEngineeringOn() {
    const std::uintptr_t setup = CurrentSetup();
    if (setup == 0 || SafeReadRevEng(setup) != 1) return false;
    const int mode = SafeReadMode(setup);
    return mode == 0 || mode == 4;
}

// Lowest tier of `tech`'s branch below it that the country lacks; `tech` itself if none.
std::uintptr_t RedirectFtlTech(std::uintptr_t country, std::uintptr_t tech) {
    for (int b = 0; b < kFtlBranches; ++b) {
        for (int t = 1; t < kFtlTiers; ++t) {
            if (g_ftl_tech[b][t] != tech) continue;
            for (int k = 0; k < t; ++k) {
                if (g_ftl_tech[b][k] != 0 && !SafeCountryHasTech(country, g_ftl_tech[b][k])) return g_ftl_tech[b][k];
            }
            return tech;
        }
    }
    return tech;
}

void SafeSetReBits(std::uint8_t saved[kFtlBranches][kFtlTiers], bool restore) {
    __try {
        for (int b = 0; b < kFtlBranches; ++b) {
            for (int t = 0; t < kFtlTiers; ++t) {
                const std::uintptr_t tech = g_ftl_tech[b][t];
                if (tech == 0) continue;
                auto* f = reinterpret_cast<std::uint8_t*>(tech + kTechReFlags);
                if (restore) {
                    *f = static_cast<std::uint8_t>((*f & ~1u) | (saved[b][t] & 1u));
                } else {
                    saved[b][t] = *f;
                    *f = static_cast<std::uint8_t>(*f | 1u);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall HookDebrisAnalyze(std::uintptr_t debris, std::uintptr_t country, std::uintptr_t out,
                                  std::uintptr_t area) {
    if (country == 0 || !ReverseEngineeringOn()) {
        g_orig_debris(debris, country, out, area);
        return;
    }
    if (g_ftl_tech_found < 0) SafeFindFtlTechs();
    std::uint8_t saved[kFtlBranches][kFtlTiers] = {};
    SafeSetReBits(saved, false);
    t_debris_country = country;
    g_orig_debris(debris, country, out, area);
    t_debris_country = 0;
    SafeSetReBits(saved, true);
}

void __fastcall HookAddProgress(std::uintptr_t status, std::uintptr_t tech, std::int64_t amount) {
    const std::uintptr_t country = t_debris_country;
    if (country != 0 && tech != 0) {
        const std::uintptr_t to = RedirectFtlTech(country, tech);
        if (to != tech) {
            const std::int64_t c_from = SafeTechCost(tech, country);
            const std::int64_t c_to = SafeTechCost(to, country);
            const std::int64_t scaled = c_from > 0 ? amount / 1000 * c_to / (c_from / 1000 > 0 ? c_from / 1000 : 1)
                                                   : amount;
            g_orig_add_progress(status, to, scaled);
            return;
        }
    }
    g_orig_add_progress(status, tech, amount);
}

// The debris window lists a component as a trace only if its technologies pass
// TechReq::Reversible (bit 0 of tech + 0xa60 and the tech's potential). With the setting on,
// the FTL technologies skip the bit check (only the potential is tested), so the window shows
// the FTL components the analysis can redirect.
using TechReqFn = bool(__fastcall*)(std::uintptr_t req, std::uintptr_t country);
using TechPotentialFn = bool(__fastcall*)(std::uintptr_t tech, std::uintptr_t country);
TechReqFn g_orig_tech_req = nullptr;
TechPotentialFn g_tech_potential = nullptr;

bool IsFtlTech(std::uintptr_t tech) {
    for (int b = 0; b < kFtlBranches; ++b) {
        for (int t = 0; t < kFtlTiers; ++t) {
            if (tech != 0 && g_ftl_tech[b][t] == tech) return true;
        }
    }
    return false;
}

bool SafeTechPotential(std::uintptr_t tech, std::uintptr_t country) {
    __try {
        return g_tech_potential(tech, country);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool __fastcall HookTechReqReversible(std::uintptr_t req, std::uintptr_t country) {
    if (req != 0 && country != 0 && ReverseEngineeringOn()) {
        if (g_ftl_tech_found < 0) SafeFindFtlTechs();
        const std::uintptr_t tech = SafeReadPtr(req + 0x18);
        if (IsFtlTech(tech)) return SafeTechPotential(tech, country);
    }
    return g_orig_tech_req(req, country);
}

void __fastcall HookAddOption(std::uintptr_t status, std::uintptr_t tech) {
    const std::uintptr_t country = t_debris_country;
    if (country != 0 && tech != 0) tech = RedirectFtlTech(country, tech);
    g_orig_add_option(status, tech);
}

// ---- Warp effects (4v) ----
// The ship FTL effect update attaches FTL_WINDUP_ENTITY_HYPERLANE to every ship that winds
// up or down (only the jump drive and astral jump orders get other entities). For ships with
// a warp drive the name is replaced by the 1.9 warp entity (wind up / wind down particles
// warp_wind_up/down_effect, sounds ftl_warp_*). Jump in / out use the bypass type's
// ftl_ship_effect (common/bypass/ftl_warp_anchor.txt).
constexpr const char* kHyperWindupEntity = "hyperlane_ftl_ship_effect_entity";
constexpr const char* kWarpWindupEntity = "ftl_overhaul_warp_ship_effect_entity";  // mod gfx/models
using AttachEntityFn = void(__fastcall*)(std::uintptr_t ship, std::uintptr_t name, std::uintptr_t slot);
AttachEntityFn g_orig_attach_entity = nullptr;
bool g_fx_on = false;

// Non-owning game string (first int 1: the callers do not free such strings).
struct GameStrRef {
    std::uint32_t kind = 1;
    std::uint32_t pad = 0;
    std::uint64_t b = 0;
    const char* ptr = nullptr;
    std::uint64_t unused = 0;
    std::uint64_t size = 0;
    std::uint64_t cap = 0;
};
static_assert(sizeof(GameStrRef) == 0x30, "GameStrRef layout");
GameStrRef g_warp_entity_name;
GameStrRef g_wormhole_entity_name;
GameStrRef g_wormhole_silent_entity_name;
GameStrRef g_wormhole_far_entity_name;
constexpr const char* kWormholeShipEntity = "ftl_overhaul_wormhole_ship_effect_entity";  // mod gfx/models
// the big spinning wormhole at the end of a wormhole jump without a station (anchor end): the jump
// effect of the first ship of the fleet (placed once, stays where it opened); the other ships there
// play the silent entity
constexpr const char* kWormholeFarEndEntity = "ftl_overhaul_wormhole_far_end_effect_entity";    // mod gfx/models
constexpr const char* kWormholeSilentEntity = "ftl_overhaul_wormhole_silent_ship_entity";       // mod gfx/models
constexpr const char* kWormholeFarEndBodyEntity = "ftl_overhaul_wormhole_far_end_body_entity";  // mod gfx/models
// the stretched ring of the natural wormhole, placed with the wormhole body (user 2026-12-06)
constexpr const char* kWormholeRingEntity = "ftl_overhaul_wormhole_stretched_ring_entity";              // mod gfx/models
constexpr const char* kWormholeFarEndRingEntity = "ftl_overhaul_wormhole_far_end_stretched_ring_entity";  // mod gfx/models
// an effect entity placed once at the ship's position with the absolute scale `mult` (as an entity
// with scale mult attached to the ship; does not follow the ship); defined with the bypass effects
bool SafePlayEntityAt(const char* name, std::uintptr_t ship, int hash, float mult);
bool ResolveStaticFx(std::uintptr_t play_jump_effect);

Ftl ShipTypeChecked(std::uintptr_t ship) {
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(ship + 0x18) & 0xffffffffu);
    if (game::ShipFromId(id) != ship) return Ftl::kHyper;
    return types::ShipFtlType(ship);
}

bool IsWarpShip(std::uintptr_t ship) {
    return ShipTypeChecked(ship) == Ftl::kWarp;
}

void __fastcall HookAttachEntity(std::uintptr_t ship, std::uintptr_t name, std::uintptr_t slot) {
    if (ship != 0 && name != 0) {
        char text[48];
        SafeCopyStdString(name + 0x10, text, sizeof(text));
        if (std::strcmp(text, kHyperWindupEntity) == 0 && ShipTypeChecked(ship) == Ftl::kWormhole) {
            g_orig_attach_entity(ship, reinterpret_cast<std::uintptr_t>(&g_wormhole_entity_name), slot);
            return;
        }
        if (std::strcmp(text, kHyperWindupEntity) == 0 && IsWarpShip(ship)) {
            g_orig_attach_entity(ship, reinterpret_cast<std::uintptr_t>(&g_warp_entity_name), slot);
            return;
        }
    }
    g_orig_attach_entity(ship, name, slot);
}

// Jump out / in of wormhole ships. The game names both effects (Ship::JumpOutEffect 0x1410af180 and
// JumpInEffect 0x1410af5e0) by the ftl_ship_effect of the step's ENTRY bypass (step + 0x3c), so
// both ends of a jump got the same entity. For wormhole ships the DLL picks by the system the ship
// is in when the effect plays (jump out: still in the old system; jump in: already in the new one):
// a system with a station of the fleet's owner (the station's rings play there) -> the ship flash
// (ftl_overhaul_wormhole_ship_effect_entity); a system without one (anchor end) -> the big spinning
// wormhole (ftl_overhaul_wormhole_far_end_effect_entity) as the jump effect of the first ship of the
// fleet, once per jump, placed once at the ship (SafePlayEntityAt: it does not follow the ship) at
// scale 10 (as the station's attached effects); all ships play
// ftl_overhaul_wormhole_silent_ship_entity there (no flash). User 2026-12-05.
using JumpEffectFn = void(__fastcall*)(std::uintptr_t gfx, std::uintptr_t ship, std::uintptr_t name, int state);
JumpEffectFn g_orig_jump_effect = nullptr;

std::atomic<std::uintptr_t> g_ship_gfx_mgr{0};  // ship graphics manager (first argument of PlayJumpEffect)

void __fastcall HookJumpEffect(std::uintptr_t gfx, std::uintptr_t ship, std::uintptr_t name, int state) {
    if (gfx != 0) g_ship_gfx_mgr.store(gfx, std::memory_order_relaxed);
    if (ship != 0 && name != 0) {
        char text[48];
        SafeCopyStdString(name + 0x10, text, sizeof(text));
        if ((std::strcmp(text, kWarpWindupEntity) == 0 || std::strcmp(text, kWormholeShipEntity) == 0) &&
            ShipTypeChecked(ship) == Ftl::kWormhole) {
            const std::uintptr_t fleet =
                game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(ship + 0xa58) & 0xffffffffu));
            const std::uint32_t sys =
                fleet ? static_cast<std::uint32_t>(SafeReadPtr(fleet + kFleetMove + kMovePos + 0x20) & 0xffffffffu)
                      : 0xffffffffu;
            const bool station_end = fleet != 0 && OwnStationIn(sys, game::FleetOwnerId(fleet));
            static std::atomic<int> logs{0};
            g_orig_jump_effect(gfx, ship,
                               reinterpret_cast<std::uintptr_t>(station_end ? &g_wormhole_entity_name
                                                                            : &g_wormhole_silent_entity_name),
                               state);
            if (!station_end && fleet != 0) {
                const std::vector<std::uint32_t> ships = game::FleetShipIds(fleet);
                const auto ship_id = static_cast<std::uint32_t>(SafeReadPtr(ship + 0x18) & 0xffffffffu);
                // the wormhole stands where it opened, at the station effect's size (x10)
                if (!ships.empty() && ships.front() == ship_id) {
                    SafePlayEntityAt(kWormholeFarEndEntity, ship, state, 10.0f);
                    // and the wormhole body (as at a station, lives longer), user 2026-12-06
                    SafePlayEntityAt(kWormholeFarEndBodyEntity, ship, state, 8.0f);
                    SafePlayEntityAt(kWormholeFarEndRingEntity, ship, state, 8.0f);
                }
            }
            return;
        }
    }
    g_orig_jump_effect(gfx, ship, name, state);
}

bool ResolveEffects() {
    for (Target& t : g_fx_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx expected(4.6.0)=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0),
                static_cast<unsigned long long>(t.expected_rva));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    g_warp_entity_name.ptr = kWarpWindupEntity;
    g_warp_entity_name.size = std::strlen(kWarpWindupEntity);
    g_warp_entity_name.cap = 63;  // >= size (not owned: never freed by the game)
    g_wormhole_entity_name.ptr = kWormholeShipEntity;
    g_wormhole_entity_name.size = std::strlen(kWormholeShipEntity);
    g_wormhole_entity_name.cap = 63;
    g_wormhole_silent_entity_name.ptr = kWormholeSilentEntity;
    g_wormhole_silent_entity_name.size = std::strlen(kWormholeSilentEntity);
    g_wormhole_silent_entity_name.cap = 63;
    g_wormhole_far_entity_name.ptr = kWormholeFarEndEntity;
    g_wormhole_far_entity_name.size = std::strlen(kWormholeFarEndEntity);
    g_wormhole_far_entity_name.cap = 63;
    if (!ResolveStaticFx(g_fx_targets[1].address)) FTL_LOG("static effects: not available (wormhole effects stay attached)");
    return true;
}

// ---- Hyperlanes hidden for countries without tech_hyper_drive_1 ----
// The galaxy map filter "hyperlanes" is the byte idler + 0xf46 (idler = the global read by
// HyperlaneGraphics::Render, which draws nothing when it is 0). While the player's country
// lacks the hyperdrive start technology the byte is kept at 0 before every render and the
// filter button (toolbar + 0x2e8, icon + 0x330) is disabled; the saved user setting is not
// touched. Player country: PlayerObject(*player var) + 0x5c.
Target g_hl_targets[] = {
    {"HyperlaneGraphics::Render", "4C 89 44 24 18 55 56 57 48 8D 6C 24 B9 48 81 EC A0 00 00 00", 0x1066130},
    {"Toolbar::Update",
     "48 8B C4 48 89 58 10 48 89 68 18 48 89 70 20 57 41 56 41 57 48 81 EC 80 00 00 00 48 8B F1", 0},
};
using HlRenderFn = void(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t);
using ToolbarUpdateFn = void(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t);
using PlayerObjFn = std::uintptr_t(__fastcall*)(std::uintptr_t);
HlRenderFn g_orig_hl_render = nullptr;
ToolbarUpdateFn g_orig_toolbar_update = nullptr;
PlayerObjFn g_player_obj = nullptr;
std::uintptr_t g_player_var = 0;
std::uintptr_t g_idler_var = 0;
bool g_hl_forced = false;  // the filter is being held off by the DLL

std::uint32_t SafePlayerCountryId() {
    __try {
        if (g_player_obj == nullptr || g_player_var == 0) return 0xffffffffu;
        const std::uintptr_t obj = g_player_obj(*reinterpret_cast<const std::uintptr_t*>(g_player_var));
        return obj ? *reinterpret_cast<const std::uint32_t*>(obj + 0x5c) : 0xffffffffu;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffffffffu;
    }
}

// true: hide hyperlanes for the player (country known, technology known and missing).
bool PlayerLacksHyperdrive() {
    if (!g_re_on) return false;
    static int retries = 0;
    if (g_ftl_tech_found < 0) SafeFindFtlTechs();
    std::uintptr_t tech = g_ftl_tech[0][0];  // tech_hyper_drive_1
    if (tech == 0) {
        // the technology database may not be loaded yet on the first call: retry a few times
        static int frames = 0;
        if (retries < 10 && ++frames % 600 == 0) {
            ++retries;
            SafeFindFtlTechs();
            tech = g_ftl_tech[0][0];
        }
        if (tech == 0) return false;
    }
    const std::uintptr_t country = game::CountryFromId(SafePlayerCountryId());
    if (country == 0) return false;
    return !SafeCountryHasTech(country, tech);
}

void SafeSetHyperlaneFilter(std::uint8_t v) {
    __try {
        const std::uintptr_t idler = *reinterpret_cast<const std::uintptr_t*>(g_idler_var);
        if (idler != 0) *reinterpret_cast<std::uint8_t*>(idler + 0xf46) = v;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// Called before every hyperlane render: by HookHyperlaneRender, or - when the waystation hook
// (HookHyperlaneDraw) already took the same function - by that hook (g_hl_in_draw).
bool g_hl_in_draw = false;
std::uintptr_t g_hyperlane_draw_addr = 0;  // HyperlaneMesh::Draw hooked by the waystation code
void HyperlaneHideTick() {
    if (PlayerLacksHyperdrive()) {
        SafeSetHyperlaneFilter(0);
        g_hl_forced = true;
    } else if (g_hl_forced) {
        SafeSetHyperlaneFilter(1);  // technology gained: show them again
        g_hl_forced = false;
    }
}

void __fastcall HookHyperlaneRender(std::uintptr_t a, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d) {
    HyperlaneHideTick();
    g_orig_hl_render(a, b, c, d);
}

// ---- System view: hyperlane navigation arrows hidden for countries without tech_hyper_drive_1 ----
// NavigationArrows::Build (navigation_arrow.cpp; this, system) clears the arrows and makes one per
// hyperlane of the system (sys + 0x650, count + 0x65c) with the define NAVIGATION_ARROW_ENTITY. The
// system view calls it every frame while the arrows' system (this + 0x48) is not the viewed system,
// after clearing them (count + 0x24 = 0, system = -1). Without the technology the DLL skips the build:
// no arrows, and the view asks again next frame, so they appear as soon as the technology is known.
Target g_nav_targets[] = {
    {"NavigationArrows::Build",
     "40 57 41 54 41 56 41 57 48 83 EC 28 4C 8B F2 4C 8B F9 E8 ?? ?? ?? ?? 41 8B 96 5C 06 00 00 49 8D 4F 10 E8 ?? ?? ?? ?? "
     "4D 63 A6 5C 06 00 00",
     0x150c370},
};
using NavBuildFn = void(__fastcall*)(std::uintptr_t self, std::uintptr_t system);
NavBuildFn g_orig_nav_build = nullptr;

void __fastcall HookNavArrowsBuild(std::uintptr_t self, std::uintptr_t system) {
    if (self != 0 && system != 0 && PlayerLacksHyperdrive()) {
        return;
    }
    g_orig_nav_build(self, system);
}

void SafeEnableWidget(std::uintptr_t w, bool enable) {
    __try {
        if (w == 0) return;
        using Fn = void(__fastcall*)(std::uintptr_t);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(w);
        reinterpret_cast<Fn>(*reinterpret_cast<const std::uintptr_t*>(vt + (enable ? 0x290 : 0x298)))(w);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void WhcToolbarUpdate(std::uintptr_t toolbar);

void __fastcall HookToolbarUpdate(std::uintptr_t self, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d) {
    g_orig_toolbar_update(self, b, c, d);
    if (self == 0) return;
    WhcToolbarUpdate(self);
    static bool disabled = false;
    if (PlayerLacksHyperdrive()) {
        SafeEnableWidget(SafeReadPtr(self + 0x2e8), false);
        SafeEnableWidget(SafeReadPtr(self + 0x330), false);
        disabled = true;
    } else if (disabled) {
        // the game itself never disables this button, so it never enables it again either
        SafeEnableWidget(SafeReadPtr(self + 0x2e8), true);
        SafeEnableWidget(SafeReadPtr(self + 0x330), true);
        disabled = false;
    }
}

// ---- Wormhole station circles ----
// RangeCircles (sensor_range_graphics) keeps a list of {system, range, kind} entries (this +0x30
// data, +0x3c count) and a line-list vertex buffer (this +0x18): every circle is cut into 128
// pieces, every second one drawn, and a piece is dropped when an end lies inside another circle
// of the same kind, so overlapping circles show only their common outline. Vertex = x, y, kind
// (the shader draws kind >= 2 green, kind 1 orange). After the game's update the DLL adds the
// player's wormhole stations (kind 2, the owner's wormhole range) and rebuilds the buffer the
// same way; the game rebuilds only when its own list changes (the DLL then rebuilds again).
// Mode (map button, later): 0 off, 1 only stations whose range holds a selected fleet, 2 all.
// In mode 2 the circles are drawn without a selection too (Render's selection check skipped
// by entering the game's draw code after it).
using RcUpdateFn = void(__fastcall*)(std::uintptr_t, float, std::uintptr_t);
using RcRenderFn = void(__fastcall*)(std::uintptr_t, std::uintptr_t);
using VbCreateFn = std::uintptr_t(__fastcall*)(std::uintptr_t device, const void* data, std::uint32_t count,
                                               std::uint32_t stride, bool dynamic, const char* name);
using VbDestroyFn = void(__fastcall*)(std::uintptr_t handle);
Target g_rc_targets[] = {
    {"RangeCircles::Render", "48 89 6C 24 18 48 89 7C 24 20 41 56 48 83 EC 30 48 83 79 18 00", 0},
};
RcUpdateFn g_orig_rc_update = nullptr;
RcRenderFn g_orig_rc_render = nullptr;
RcRenderFn g_rc_draw = nullptr;  // thunk: Render's prologue, then its draw code (+0x7b)
const float* g_rc_div = nullptr;     // fixed point -> world (DAT_142797670)
const float* g_rc_scale = nullptr;   // map scale (DAT_14334e024; +0x20 != -1 uses the float before it)
const std::uintptr_t* g_rc_vb_create = nullptr;
const std::uintptr_t* g_rc_vb_destroy = nullptr;
const unsigned char* g_rc_enabled = nullptr;  // DAT_142a355af
int g_wh_circle_mode = 2;
std::atomic<bool> g_rc_force_draw{false};
std::uint64_t g_rc_sig = 0;
std::uintptr_t g_rc_handle = 0;  // buffer built by the DLL (0 = the game's own)

struct RcEntry {
    std::uint32_t system;
    std::int64_t range;
    int kind;
    float x, y, r;
};

bool SafeRcReadEntries(std::uintptr_t self, std::vector<RcEntry>* out) {
    __try {
        const std::uintptr_t data = *reinterpret_cast<const std::uintptr_t*>(self + 0x30);
        const int n = *reinterpret_cast<const int*>(self + 0x3c);
        for (int i = 0; i < n && i < 4096 && data != 0; ++i) {
            const std::uintptr_t e = data + static_cast<std::uintptr_t>(i) * 0x18;
            RcEntry r{};
            r.system = *reinterpret_cast<const std::uint32_t*>(e);
            r.range = *reinterpret_cast<const std::int64_t*>(e + 8);
            r.kind = *reinterpret_cast<const int*>(e + 0x10);
            if (r.system == 0xffffffffu || r.kind != 1) continue;  // the game draws only kind 1
            out->push_back(r);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeRcCenter(std::uint32_t system_id, float* x, float* y) {
    __try {
        const std::uintptr_t coord = game::SystemCoordinate(game::SystemFromId(system_id));
        if (coord == 0) return false;
        const float scale = *reinterpret_cast<const int*>(coord + 0x20) == -1 ? *g_rc_scale : g_rc_scale[-1];
        *x = static_cast<float>(*reinterpret_cast<const std::int64_t*>(coord + 8)) / *g_rc_div * scale;
        *y = static_cast<float>(*reinterpret_cast<const std::int64_t*>(coord + 0x10)) / *g_rc_div * scale;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeRcSwapBuffer(std::uintptr_t self, const std::vector<float>& v) {
    __try {
        const std::uintptr_t old = *reinterpret_cast<const std::uintptr_t*>(self + 0x18);
        if (old != 0) reinterpret_cast<VbDestroyFn>(*g_rc_vb_destroy)(old);
        std::uintptr_t h = 0;
        if (!v.empty()) {
            const std::uintptr_t device = *reinterpret_cast<const std::uintptr_t*>(*reinterpret_cast<const std::uintptr_t*>(self) + 0x10);
            h = reinterpret_cast<VbCreateFn>(*g_rc_vb_create)(device, v.data(), static_cast<std::uint32_t>(v.size() / 3), 0xc,
                                                              false, "stellaris_ftl wormhole station circles");
        }
        *reinterpret_cast<std::uintptr_t*>(self + 0x18) = h;
        g_rc_handle = h;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Linked wormhole gate pairs of the player (gate link bypasses: linked_to at bypass + 0x18),
// as sorted (system a, system b) pairs, a < b; drawn as dash-dotted lines in the circle buffer.
std::vector<std::pair<std::uint32_t, std::uint32_t>> PlayerGateLinks(std::uint32_t player) {
    std::vector<std::pair<std::uint32_t, std::uint32_t>> out;
    const std::uintptr_t table = SafeReadPtr(game::BypassTableVar());
    if (table == 0 || player == 0xffffffffu) return out;
    int found = 0, unlinked = 0, foreign = 0;
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (b == 0) continue;
        const std::uintptr_t type = SafeReadPtr(b + 0x50);
        if (type == 0 || types::ClassifyBypassType(type) != types::BypassClass::kWormholeGateLink) continue;
        ++found;
        const auto link_id = static_cast<std::uint32_t>(SafeReadPtr(b + 0x18) & 0xffffffffu);
        static std::atomic<int> raw_logs{0};
        static std::uint64_t last_raw = 0;
        const std::uint64_t raw = (SafeReadPtr(b + 8) & 0xffffffffu) << 32 | link_id;
        if (raw != last_raw && raw_logs.fetch_add(1) < 40) {
            last_raw = raw;
        }
        const std::uintptr_t other = game::BypassFromId(link_id);
        std::uint32_t sa = game::BypassSystemId(b), sb = other ? game::BypassSystemId(other) : 0xffffffffu;
        if (other == 0 || sa == 0xffffffffu || sb == 0xffffffffu || sa == sb) {
            ++unlinked;
            continue;
        }
        if (game::SystemOwnerId(sa) != player && game::SystemOwnerId(sb) != player) {
            ++foreign;
            continue;
        }
        if (sa > sb) std::swap(sa, sb);
        out.emplace_back(sa, sb);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    static int last = -1;
    const int key = found * 1000000 + unlinked * 1000 + static_cast<int>(out.size());
    if (key != last) {
        last = key;
    }
    return out;
}

// explored by the country (country + 0x200: u16 flags per system slot, count + 0x20c; bit 2 =
// terra incognita)
bool SafeCountryExplored(std::uintptr_t country, std::uint32_t system_id) {
    __try {
        const auto* flags = *reinterpret_cast<const std::uint16_t* const*>(country + 0x200);
        const int n = *reinterpret_cast<const int*>(country + 0x20c);
        const int idx = static_cast<int>(system_id & 0xffffff);
        if (flags == nullptr || idx >= n) return false;
        return (flags[idx] & 4) == 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void RcAddStations(std::uintptr_t self) {
    const std::uint32_t player = SafePlayerCountryId();
    const auto links = PlayerGateLinks(player);
    std::vector<RcEntry> stations;
    // FTL inhibitor radii (kind 3, red in the mod's sensor_range shader): every inhibitor the
    // player knows of (own ones too) in explored systems
    if (player != 0xffffffffu) {
        const std::uintptr_t pc = game::CountryFromId(player);
        for (const InhibitorSystem& e : InhibitorSystems()) {
            bool own = false;
            for (std::uint32_t o : e.owners) own = own || o == player;
            if (own || (pc != 0 && SafeCountryExplored(pc, e.system))) {
                double r = 0;
                for (double x : e.radius) r = x > r ? x : r;  // the largest inhibitor of the system
                stations.push_back(RcEntry{e.system, static_cast<std::int64_t>(r * types::kFixedOne + 0.5), 3, 0, 0, 0});
            }
        }
    }
    if (g_wh_circle_mode != 0 && player != 0xffffffffu) {
        EnsureStations();
        std::vector<std::uint32_t> systems;
        AcquireSRWLockShared(&g_st_lock);
        for (const auto& kv : g_st_by_system) {
            for (std::uint32_t id : kv.second) {
                const std::uintptr_t b = game::BypassFromId(id);
                if (b != 0 && StationOwnerId(b) == player) {
                    systems.push_back(kv.first);
                    break;
                }
            }
        }
        ReleaseSRWLockShared(&g_st_lock);
        std::sort(systems.begin(), systems.end());
        for (std::uint32_t sys : systems) {
            const std::int64_t range = OwnStationRangeIn(sys, player);  // each station: its generator
            if (range <= 0) continue;
            if (g_wh_circle_mode == 1) {
                game::Pos a{};
                if (!game::SystemPositionById(sys, &a)) continue;
                bool in_range = false;
                for (std::uint32_t f : g_rc_selected_systems) {
                    game::Pos b{};
                    if (!game::SystemPositionById(f, &b)) continue;
                    const double dx = static_cast<double>(a.x - b.x), dy = static_cast<double>(a.y - b.y);
                    if (dx * dx + dy * dy <= static_cast<double>(range) * static_cast<double>(range)) {
                        in_range = true;
                        break;
                    }
                }
                if (!in_range) continue;
            }
            stations.push_back(RcEntry{sys, range, 2, 0, 0, 0});
        }
    }
    bool inhibitors = false;
    for (const RcEntry& e : stations) inhibitors = inhibitors || e.kind == 3;
    g_rc_force_draw.store((g_wh_circle_mode == 2 && !stations.empty()) || !links.empty() || inhibitors, std::memory_order_relaxed);
    const std::uintptr_t handle = SafeReadPtr(self + 0x18);
    // Nothing of ours: leave the game's buffer alone (unless the current one is ours).
    if (stations.empty() && links.empty() && (g_rc_handle == 0 || handle != g_rc_handle)) {
        g_rc_handle = 0;
        return;
    }
    std::vector<RcEntry> all;
    if (!SafeRcReadEntries(self, &all)) return;
    all.insert(all.end(), stations.begin(), stations.end());
    std::uint64_t sig = 0xcbf29ce484222325ULL ^ game::GalaxyGeneration();
    for (const auto& l : links) sig = (sig ^ ((static_cast<std::uint64_t>(l.first) << 32) | l.second)) * 0x100000001b3ULL;
    for (const RcEntry& e : all) {
        for (std::uint64_t v : {static_cast<std::uint64_t>(e.system), static_cast<std::uint64_t>(e.range),
                                static_cast<std::uint64_t>(e.kind)}) {
            sig = (sig ^ v) * 0x100000001b3ULL;
        }
    }
    if (handle == g_rc_handle && handle != 0 && sig == g_rc_sig) return;
    // build the dashed outlines
    std::vector<RcEntry> drawn;
    for (RcEntry e : all) {
        if (!SafeRcCenter(e.system, &e.x, &e.y)) continue;
        e.r = static_cast<float>(e.range) / *g_rc_div * *g_rc_scale;
        drawn.push_back(e);
    }
    auto inside_other = [&](float px, float py, std::size_t self_i) {
        for (std::size_t j = 0; j < drawn.size(); ++j) {
            if (j == self_i || drawn[j].kind != drawn[self_i].kind) continue;
            const float dx = px - drawn[j].x, dy = py - drawn[j].y;
            if (dx * dx + dy * dy <= drawn[j].r * drawn[j].r) return true;
        }
        return false;
    };
    std::vector<float> v;
    constexpr int kPieces = 128;
    const float step = 6.28318530718f / kPieces;
    for (std::size_t i = 0; i < drawn.size(); ++i) {
        const RcEntry& e = drawn[i];
        float px = e.x, py = e.y + e.r;
        for (int k = 1; k < kPieces; ++k) {
            const float qx = e.x - std::sin(k * step) * e.r, qy = e.y + std::cos(k * step) * e.r;
            if ((k & 1) != 0 && !inside_other(px, py, i) && !inside_other(qx, qy, i)) {
                v.insert(v.end(), {px, py, static_cast<float>(e.kind), qx, qy, static_cast<float>(e.kind)});
            }
            px = qx;
            py = qy;
        }
    }
    // gate links: dash-dotted lines (dash 6, gap 3, dot 1, gap 3 map units), kind 2 (blue)
    const float unit = static_cast<float>(types::kFixedOne) / *g_rc_div * *g_rc_scale;
    for (const auto& l : links) {
        float ax, ay, bx, by;
        if (!SafeRcCenter(l.first, &ax, &ay) || !SafeRcCenter(l.second, &bx, &by)) continue;
        const float dx = bx - ax, dy = by - ay;
        const float len = std::sqrt(dx * dx + dy * dy);
        if (len <= 0) continue;
        const float ux = dx / len, uy = dy / len;
        const float pattern[4] = {6 * unit, 3 * unit, 1 * unit, 3 * unit};
        float t = 0;
        for (int k = 0; t < len && k < 100000; ++k) {
            const float seg = pattern[k & 3];
            const float t2 = std::min(t + seg, len);
            if ((k & 1) == 0) {
                v.insert(v.end(), {ax + ux * t, ay + uy * t, 2.0f, ax + ux * t2, ay + uy * t2, 2.0f});
            }
            t = t2;
        }
    }
    if (!SafeRcSwapBuffer(self, v)) return;
    g_rc_sig = sig;
}

void __fastcall HookRcUpdate(std::uintptr_t self, float dt, std::uintptr_t c) {
    g_rc_selected_systems.clear();
    g_rc_collect = true;
    g_orig_rc_update(self, dt, c);
    g_rc_collect = false;
    if (self != 0) RcAddStations(self);
}

void __fastcall HookRcRender(std::uintptr_t self, std::uintptr_t view) {
    if (g_rc_force_draw.load(std::memory_order_relaxed) && g_rc_draw != nullptr && self != 0 &&
        SafeReadPtr(self + 0x18) != 0 && *g_rc_enabled != 0) {
        g_rc_draw(self, view);
        return;
    }
    g_orig_rc_render(self, view);
}

bool ResolveStationCircles(std::uintptr_t rc) {
    const sig::Match m = sig::Find(g_rc_targets[0].sig);
    FTL_LOG("sig %-26s matches=%d rva=0x%llx", g_rc_targets[0].name, m.count,
            static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
    if (m.count != 1 || rc == 0) return false;
    g_rc_targets[0].address = m.address;
    const auto* u = reinterpret_cast<const unsigned char*>(rc);
    const auto* r = reinterpret_cast<const unsigned char*>(m.address);
    // Update +0x4a2 F3 44 0F 10 1D (MOVSS XMM11,[div]); +0x4e2 F3 0F 59 05 (MULSS XMM0,[scale]);
    // +0x73f FF 15 (CALL [destroy]); +0x749 4C 8B 15 (MOV R10,[create]).
    // Render +0x21 80 3D disp 00 (CMP [enabled],0); +0x7b 48 8B 07 (draw code after the checks).
    if (u[0x4a2] != 0xF3 || u[0x4a3] != 0x44 || u[0x4a6] != 0x1D || u[0x4e2] != 0xF3 || u[0x4e4] != 0x59 ||
        u[0x4e5] != 0x05 || u[0x73f] != 0xFF || u[0x740] != 0x15 || u[0x749] != 0x4C || u[0x74b] != 0x15 ||
        r[0x21] != 0x80 || r[0x22] != 0x3D || r[0x7b] != 0x48 || r[0x7c] != 0x8B || r[0x7d] != 0x07) {
        FTL_LOG("circles: unexpected bytes in RangeCircles::Update / Render");
        return false;
    }
    g_rc_div = reinterpret_cast<const float*>(sig::RipTarget(rc + 0x4a7, rc + 0x4ab));
    g_rc_scale = reinterpret_cast<const float*>(sig::RipTarget(rc + 0x4e6, rc + 0x4ea));
    g_rc_vb_destroy = reinterpret_cast<const std::uintptr_t*>(sig::RipTarget(rc + 0x741, rc + 0x745));
    g_rc_vb_create = reinterpret_cast<const std::uintptr_t*>(sig::RipTarget(rc + 0x74c, rc + 0x750));
    g_rc_enabled = reinterpret_cast<const unsigned char*>(sig::RipTarget(m.address + 0x23, m.address + 0x28));
    // Thunk: the same prologue as Render (saves RBP, RDI, RBX like the game's epilogue expects),
    // then jumps to its draw code.
    static const unsigned char kPro[] = {0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20, 0x41, 0x56,
                                         0x48, 0x83, 0xEC, 0x30, 0x4C, 0x8B, 0xF2, 0x48, 0x8B, 0xF9, 0x48, 0x89,
                                         0x5C, 0x24, 0x40, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    auto* mem = static_cast<unsigned char*>(VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (mem == nullptr) return false;
    std::memcpy(mem, kPro, sizeof(kPro));
    const std::uintptr_t target = m.address + 0x7b;
    std::memcpy(mem + sizeof(kPro), &target, sizeof(target));
    DWORD old = 0;
    VirtualProtect(mem, 64, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), mem, 64);
    g_rc_draw = reinterpret_cast<RcRenderFn>(mem);
    return true;
}

// ---- Bypasses owned by ships (wormhole stations) ----
// A ship-owned bypass (owner type 0, id = ship id) is not removed by the game when the ship
// dies. Ship::Destroy (runs its body once: bit 3 of ship + 0x510 not yet set) is hooked: before
// the original, while the ship is still valid (so the bypass destructor can take its id out of
// system + 0x670), every bypass it owns is deleted with the game's DeleteBypass (as megastructure
// removal does), then the global id lists are rebuilt (RebuildIdLists, as a megastructure upgrade
// does). DeleteBypass does nothing while the bypass table is being iterated (table + 0x34): then
// the bypass is only deactivated; a dead owner's bypass is deleted on the next load.
// RecalcBypassCaches (start / load) first deletes the bypasses whose owner ship does not exist.
using ShipDestroyFn = void(__fastcall*)(std::uintptr_t ship, std::uintptr_t gfx, std::uintptr_t kill_leader);
using DeleteBypassFn = void(__fastcall*)(std::uint32_t* id);
using RebuildIdListsFn = void(__fastcall*)(std::uintptr_t gs);
using RecalcBypassFn = void(__fastcall*)(std::uintptr_t a, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d);
Target g_sb_targets[] = {
    {"Ship::Destroy", "48 83 EC 38 8B 81 10 05 00 00 48 89 5C 24 40", 0},
    {"Megastructure::OnRemove", "40 57 48 83 EC 20 80 79 30 00 48 8B F9", 0},
    {"GameState::RebuildIdLists", "48 89 4C 24 08 53 55 56 57 41 56 41 57 48 83 EC 38", 0},
    {"RecalcBypassCaches", "40 53 56 57 48 83 EC 30 48 89 6C 24 50 4C 89 64 24 58", 0},
};
ShipDestroyFn g_orig_ship_destroy = nullptr;
RecalcBypassFn g_orig_recalc_bypass = nullptr;
DeleteBypassFn g_delete_bypass = nullptr;
RebuildIdListsFn g_rebuild_id_lists = nullptr;
std::uintptr_t g_bp_table_var = 0;  // read by DeleteBypass (+0x0b)

// Ids of the bypasses owned by (owner type 0, ship id); ship id 0xffffffff = every ship-owned
// bypass whose ship no longer exists.
std::vector<std::uint32_t> ShipBypasses(std::uint32_t ship_id) {
    std::vector<std::uint32_t> out;
    const std::uintptr_t table = SafeReadPtr(g_bp_table_var);
    if (table == 0) return out;
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (b == 0) continue;
        const std::uint64_t owner = SafeReadPtr(b + 0x60);
        if ((owner & 0xffffffffu) != 0) continue;
        const auto id = static_cast<std::uint32_t>(owner >> 32);
        if (ship_id == 0xffffffffu ? game::ShipFromId(id) != 0 : id != ship_id) continue;
        out.push_back(static_cast<std::uint32_t>(SafeReadPtr(b + 8) & 0xffffffffu));
    }
    return out;
}

bool SafeTableLocked() {
    const std::uintptr_t table = SafeReadPtr(g_bp_table_var);
    return table == 0 || (SafeReadPtr(table + 0x34) & 0xff) != 0;
}

bool SafeDeleteBypasses(const std::vector<std::uint32_t>& ids) {
    __try {
        for (std::uint32_t id : ids) {
            std::uint32_t v = id;
            g_delete_bypass(&v);
        }
        const std::uintptr_t gs = *reinterpret_cast<const std::uintptr_t*>(g_game_state_var);
        if (gs != 0) g_rebuild_id_lists(gs);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("ship bypass: exception while deleting");
        return false;
    }
}

void SafeDeactivate(std::uint32_t id) {
    __try {
        const std::uintptr_t b = game::BypassFromId(id);
        if (b != 0) *reinterpret_cast<std::uint8_t*>(b + 0x68) = 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// Foreign territory (Country::ExpelFleets 0x140a2a330, called from the country update 0x14080c310): a fleet in a system
// of another country without the needed border access (0x1407ef7c0) is sent away - an immobile wormhole station is
// destroyed (user report 2026-12-13: a station built by the "Wormhole Station Access" deal vanished at once). Fleets for
// which 0x140d980c0(fleet) is true are skipped; the hook answers true for station fleets (ships with a wormhole station
// bypass) called from there. Access of stations is the script's job (ftl_wormhole.10: warning, a month, removal).
using FleetExemptFn = bool(__fastcall*)(std::uintptr_t fleet);
FleetExemptFn g_orig_fleet_exempt = nullptr;
std::uintptr_t g_expel_exempt_ret = 0;
std::atomic<long long> g_station_expel_skipped{0};

bool __fastcall HookFleetExempt(std::uintptr_t fleet) {
    if (fleet != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_expel_exempt_ret) {
        const auto ids = game::FleetShipIds(fleet);
        if (!ids.empty() && !ShipBypasses(ids[0]).empty()) {
            g_station_expel_skipped.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }
    return g_orig_fleet_exempt(fleet);
}

void __fastcall HookShipDestroy(std::uintptr_t ship, std::uintptr_t gfx, std::uintptr_t kill_leader) {
    if (ship != 0 && (SafeReadPtr(ship + 0x510) & 0x8) == 0) {
        const auto ship_id = static_cast<std::uint32_t>(SafeReadPtr(ship + 0x18) & 0xffffffffu);
        const std::vector<std::uint32_t> ids = ShipBypasses(ship_id);
        for (std::uint32_t id : ids) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b != 0) MarkNeighboursAround(game::BypassSystemId(b), game::ShipOwnerId(ship_id));
        }
        if (!ids.empty()) {
            const std::uintptr_t b0 = game::BypassFromId(ids[0]);
            const std::uint32_t sys0 = b0 != 0 ? game::BypassSystemId(b0) : 0xffffffffu;
            if (!SafeTableLocked()) {
                SafeDeleteBypasses(ids);
                // caller chain (rva): which game code destroyed the station (user report 2026-12-13: stations in
                // foreign systems vanished without the script's message)
                void* frames[6] = {};
                const USHORT n = RtlCaptureStackBackTrace(1, 6, frames, nullptr);
                const std::uintptr_t base = sig::ModuleBase();
                std::uintptr_t r[6] = {};
                for (USHORT i = 0; i < n && i < 6; ++i) r[i] = reinterpret_cast<std::uintptr_t>(frames[i]) - base;
                // fleet settings (fleet + 0x1278; bit 0x20 = debris in combat 0x140dc6bf0), fleet id at ship + 0xa58
                const std::uintptr_t sfleet = game::FleetFromId(static_cast<std::uint32_t>(SafeReadPtr(ship + 0xa58) & 0xffffffffu));
                FTL_LOG("ship bypass: ship 0x%08x (owner 0x%08x, system 0x%08x, fleet settings 0x%llx) destroyed, %zu bypass(es) deleted; "
                        "callers 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx", ship_id, game::ShipOwnerId(ship_id),
                        sys0, sfleet != 0 ? (unsigned long long)(SafeReadPtr(sfleet + 0x1278) & 0xffffffffu) : 0ull, ids.size(),
                        (unsigned long long)r[0], (unsigned long long)r[1], (unsigned long long)r[2],
                        (unsigned long long)r[3], (unsigned long long)r[4], (unsigned long long)r[5]);
            } else {
                for (std::uint32_t id : ids) SafeDeactivate(id);
            }
            g_station_registrations.fetch_add(1, std::memory_order_release);
        }
    }
    g_orig_ship_destroy(ship, gfx, kill_leader);
}

// ---- Bypasses move with their ship (mobile wormhole generators: titan / juggernaut module) ----
// System::OnFleetLeave(system, fleet) 0x1409657d0 / System::OnFleetEnter(system, fleet, from)
// 0x140964d50 run for every way a fleet leaves / enters a system (flight, jumps, catapult,
// teleport). RegisterBypassInSystem puts a bypass into system + 0x670 by its owner's coordinate
// but never takes it out of the old system, so every bypass owned by a ship of the fleet is taken
// out of the system it leaves (+0x78 = -1, +0x68 = 0: off while flying) and registered in the
// system it enters (on only if the ship has a wormhole generator, for station bypasses). Immobile
// station ships never leave a system. No script key needed (user decision 2026-12-05).
// Notes: the author's research notes.
using FleetLeaveFn = void(__fastcall*)(std::uintptr_t system, std::uintptr_t fleet);
using FleetEnterFn = void(__fastcall*)(std::uintptr_t system, std::uintptr_t fleet, std::uintptr_t from);
Target g_mb_targets[] = {
    {"System::OnFleetLeave",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 54 41 55 41 56 41 57 48 8D AC 24 C0 FD FF FF "
     "48 81 EC 40 03 00 00 48 8B F2 4C 8B F1 48 8D 4A 18 48 8B 01 FF 50 20",
     0},
    {"System::OnFleetEnter",
     "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 B0 FD FF FF "
     "48 81 EC 50 03 00 00 4D 8B F0 4C 8B FA 48 8B F1 8B 82 48 04 00 00",
     0},
};
FleetLeaveFn g_orig_fleet_leave = nullptr;
FleetEnterFn g_orig_fleet_enter = nullptr;
std::atomic<long long> g_mobile_moves{0};

// Ship id -> ids of the bypasses it owns; rebuilt when the bypass table or the station
// registrations change (one pass over the bypass table, not one per ship).
SRWLOCK g_mb_lock = SRWLOCK_INIT;
long long g_mb_sig = -1;
std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> g_mb_by_ship;

std::vector<std::uint32_t> OwnedBypassesOf(std::uint32_t ship_id) {
    const long long sig = StationSignature();
    AcquireSRWLockShared(&g_mb_lock);
    if (g_mb_sig == sig) {
        const auto it = g_mb_by_ship.find(ship_id);
        std::vector<std::uint32_t> out = it != g_mb_by_ship.end() ? it->second : std::vector<std::uint32_t>{};
        ReleaseSRWLockShared(&g_mb_lock);
        return out;
    }
    ReleaseSRWLockShared(&g_mb_lock);
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> map;
    const std::uintptr_t table = SafeReadPtr(g_bp_table_var);
    const auto count = table ? static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    const std::uintptr_t entries = table ? SafeReadPtr(table + 0x18) : 0;
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (b == 0) continue;
        const std::uint64_t owner = SafeReadPtr(b + 0x60);
        if ((owner & 0xffffffffu) != 0) continue;  // owner type 0 = ship
        map[static_cast<std::uint32_t>(owner >> 32)].push_back(static_cast<std::uint32_t>(SafeReadPtr(b + 8) & 0xffffffffu));
    }
    AcquireSRWLockExclusive(&g_mb_lock);
    g_mb_by_ship.swap(map);
    g_mb_sig = sig;
    const auto it = g_mb_by_ship.find(ship_id);
    std::vector<std::uint32_t> out = it != g_mb_by_ship.end() ? it->second : std::vector<std::uint32_t>{};
    ReleaseSRWLockExclusive(&g_mb_lock);
    return out;
}

// Should the bypass be on while its ship is in a system: a station bypass needs a wormhole
// generator among the ship's components (the titan / juggernaut module or the station's own).
bool MobileBypassOn(std::uintptr_t b, std::uint32_t ship_id) {
    if (types::ClassifyBypassType(SafeReadPtr(b + 0x50)) != types::BypassClass::kWormholeStation) return true;
    const std::uintptr_t ship = game::ShipFromId(ship_id);
    return ship != 0 && types::ShipWormholeGeneratorRange(ship) > 0;
}

// Takes the bypass id out of system + 0x670 (count + 0x67c), as the bypass destructor does.
void SafeRemoveFromSystem(std::uintptr_t system, std::uint32_t id) {
    __try {
        const int n = *reinterpret_cast<const int*>(system + 0x67c);
        auto* ids = *reinterpret_cast<std::uint32_t**>(system + 0x670);
        if (ids == nullptr || n <= 0 || n > 100000) return;
        int w = 0;
        for (int i = 0; i < n; ++i) {
            if (ids[i] != id) ids[w++] = ids[i];
        }
        *reinterpret_cast<int*>(system + 0x67c) = w;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

bool SafeSystemHasBypass(std::uintptr_t system, std::uint32_t id) {
    __try {
        const int n = *reinterpret_cast<const int*>(system + 0x67c);
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(system + 0x670);
        for (int i = 0; i < n && i < 100000 && ids != nullptr; ++i) {
            if (ids[i] == id) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

void SafeSetBypassState(std::uintptr_t b, std::uint32_t system_id, bool on) {
    __try {
        *reinterpret_cast<std::uint32_t*>(b + 0x78) = system_id;
        *reinterpret_cast<std::uint8_t*>(b + 0x68) = on ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall HookFleetLeave(std::uintptr_t system, std::uintptr_t fleet) {
    if (system != 0 && fleet != 0) {
        bool moved = false;
        for (std::uint32_t ship_id : game::FleetShipIds(fleet)) {
            for (std::uint32_t id : OwnedBypassesOf(ship_id)) {
                const std::uintptr_t b = game::BypassFromId(id);
                if (b == 0) continue;
                SafeRemoveFromSystem(system, id);
                SafeSetBypassState(b, 0xffffffffu, false);
                MarkNeighboursAround(game::SystemId(system), game::ShipOwnerId(ship_id));
                moved = true;
            }
        }
        if (moved) {
            g_mobile_moves.fetch_add(1, std::memory_order_relaxed);
            g_station_registrations.fetch_add(1, std::memory_order_release);
        }
    }
    g_orig_fleet_leave(system, fleet);
}

void __fastcall HookFleetEnter(std::uintptr_t system, std::uintptr_t fleet, std::uintptr_t from) {
    g_orig_fleet_enter(system, fleet, from);
    if (system == 0 || fleet == 0) return;
    const std::uint32_t system_id = game::SystemId(system);
    if (system_id == 0xffffffffu || game::SystemFromId(system_id) != system) return;  // fallback object
    bool moved = false;
    for (std::uint32_t ship_id : game::FleetShipIds(fleet)) {
        for (std::uint32_t id : OwnedBypassesOf(ship_id)) {
            const std::uintptr_t b = game::BypassFromId(id);
            if (b == 0) continue;
            // the game's own registration (by the owner's coordinate), then make sure it is this system
            if (g_orig_register_bypass != nullptr) g_orig_register_bypass(b);
            if (static_cast<std::uint32_t>(SafeReadPtr(b + 0x78) & 0xffffffffu) != system_id) {
                const std::uint32_t old_sys = static_cast<std::uint32_t>(SafeReadPtr(b + 0x78) & 0xffffffffu);
                const std::uintptr_t old = old_sys != 0xffffffffu ? game::SystemFromId(old_sys) : 0;
                if (old != 0) SafeRemoveFromSystem(old, id);
                if (g_append_id != nullptr && !SafeSystemHasBypass(system, id)) g_append_id(system + 0x668, &id);
            }
            const bool on = MobileBypassOn(b, ship_id);
            SafeSetBypassState(b, system_id, on);
            MarkNeighboursAround(system_id, game::ShipOwnerId(ship_id));
            moved = true;
        }
    }
    if (moved) {
        g_mobile_moves.fetch_add(1, std::memory_order_relaxed);
        g_station_registrations.fetch_add(1, std::memory_order_release);
    }
}

// After loading / game start: ship-owned bypasses are on only while their ship stands in a system
// (registered: + 0x78 set) and, for station bypasses, has a wormhole generator.
void FixShipBypassStates() {
    const std::uintptr_t table = SafeReadPtr(g_bp_table_var);
    const auto count = table ? static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    const std::uintptr_t entries = table ? SafeReadPtr(table + 0x18) : 0;
    int on = 0, off = 0;
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t b = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (b == 0) continue;
        const std::uint64_t owner = SafeReadPtr(b + 0x60);
        if ((owner & 0xffffffffu) != 0) continue;
        const auto sys = static_cast<std::uint32_t>(SafeReadPtr(b + 0x78) & 0xffffffffu);
        const bool want = sys != 0xffffffffu && MobileBypassOn(b, static_cast<std::uint32_t>(owner >> 32));
        SafeSetBypassState(b, sys, want);
        (want ? on : off)++;
    }
    if (on + off > 0) {
        g_station_registrations.fetch_add(1, std::memory_order_release);
    }
}

void __fastcall HookRecalcBypass(std::uintptr_t a, std::uintptr_t b, std::uintptr_t c, std::uintptr_t d) {
    // the FTL technologies (anchor knowledge, CountryKnowsAnchors): looked up here, on the game thread,
    // when the technology database is loaded (worker threads only read the pointers)
    if (g_tech_db_var != 0) SafeFindFtlTechs();
    const std::vector<std::uint32_t> ids = ShipBypasses(0xffffffffu);
    if (!ids.empty() && !SafeTableLocked()) {
        SafeDeleteBypasses(ids);
        g_station_registrations.fetch_add(1, std::memory_order_release);
    }
    g_orig_recalc_bypass(a, b, c, d);
    FixShipBypassStates();
}

bool ResolveShipBypasses() {
    for (Target& t : g_sb_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    // Megastructure::OnRemove +0x1c7: 48 8D 8F 88 01 00 00 E8 rel32 (LEA RCX,[RDI+0x188]; CALL DeleteBypass)
    const std::uintptr_t on_remove = g_sb_targets[1].address;
    const auto* r = reinterpret_cast<const unsigned char*>(on_remove);
    if (r[0x1c7] != 0x48 || r[0x1c8] != 0x8D || r[0x1c9] != 0x8F || r[0x1ca] != 0x88 || r[0x1cb] != 0x01) {
        FTL_LOG("ship bypass: unexpected bytes at Megastructure::OnRemove+0x1c7");
        return false;
    }
    const std::uintptr_t del = CallTarget(on_remove + 0x1ce);
    // DeleteBypass +0x0b: 48 8B 1D disp32 (MOV RBX,[bypass table]); +0x1e: 80 7B 34 00 (CMP [RBX+0x34],0)
    const auto* d = reinterpret_cast<const unsigned char*>(del);
    if (del == 0 || d[0x0b] != 0x48 || d[0x0c] != 0x8B || d[0x0d] != 0x1D || d[0x1e] != 0x80 || d[0x1f] != 0x7B ||
        d[0x20] != 0x34 || g_game_state_var == 0) {
        FTL_LOG("ship bypass: unexpected bytes in DeleteBypass");
        return false;
    }
    g_bp_table_var = sig::RipTarget(del + 0x0e, del + 0x12);
    if (g_bp_table_var != game::BypassTableVar()) {
        FTL_LOG("ship bypass: DeleteBypass uses another bypass table");
        return false;
    }
    g_delete_bypass = reinterpret_cast<DeleteBypassFn>(del);
    g_rebuild_id_lists = reinterpret_cast<RebuildIdListsFn>(g_sb_targets[2].address);
    FTL_LOG("ship bypass: DeleteBypass rva 0x%llx (4.6.1 0x33ce40)",
            static_cast<unsigned long long>(del - sig::ModuleBase()));
    return true;
}

// ---- Wormhole gate links set by the DLL ----
// The script effect set_linked_to cannot be used in 4.6.1 (every value is refused: "accepts only
// yes or no"). The scripts therefore set marker flags on the gates and the DLL links the gates'
// bypasses itself, like set_linked_to does (bypass + 0x18 = partner bypass id, both ways; old
// partners unlinked: + 0x18 = -1). The game saves + 0x18 (linked_to) and rebuilds the
// connections of one_to_one bypasses from it every day.
//   ftl_gate_link_a  on gate A, then ftl_gate_link_b on gate B -> A and B linked
//   ftl_gate_unlink  on a gate -> unlinked
// Flags::Set(flags, id, ...) is hooked; the gate is the megastructure whose flag container
// holds `flags` (container offset found once). Runs on the game thread in effect order:
// identical on every multiplayer client.
FlagsSetFn g_orig_flags_set = nullptr;
std::uint16_t g_flag_link_a = 0xffff, g_flag_link_b = 0xffff, g_flag_unlink = 0xffff;
bool g_gate_flags_resolved = false;
std::uintptr_t g_gate_pending_a = 0;
std::intptr_t g_mega_flags_off = -1;

std::uint16_t SafeFlagId(const char* name) {
    __try {
        GameStr n;
        MakeGameStr(&n, name);
        std::uint16_t id = 0xffff;
        g_flag_id(&id, &n);
        return id;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xffff;
    }
}

// The gate megastructure whose flag container is `flags`; 0 if none.
std::uintptr_t SafeGateOfFlags(std::uintptr_t flags) {
    __try {
        if (g_mega_table_var == 0) return 0;
        const std::uintptr_t table = *reinterpret_cast<const std::uintptr_t*>(g_mega_table_var);
        if (table == 0) return 0;
        const auto count = *reinterpret_cast<const std::uint32_t*>(table + 0x20);
        const std::uintptr_t entries = *reinterpret_cast<const std::uintptr_t*>(table + 0x18);
        std::uintptr_t best = 0;
        for (std::uint32_t i = 0; i < count && i < 100000 && entries != 0; ++i) {
            const std::uintptr_t mega = *reinterpret_cast<const std::uintptr_t*>(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (mega == 0) continue;
            if (g_mega_flags_off >= 0) {
                if (mega + static_cast<std::uintptr_t>(g_mega_flags_off) == flags) return mega;
                continue;
            }
            if (mega <= flags && flags < mega + 0x1000 && mega > best) best = mega;
        }
        if (g_mega_flags_off < 0 && best != 0) {
            const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(best + 0x178);
            if (type != 0 && SafeIsGateType(type)) {
                g_mega_flags_off = static_cast<std::intptr_t>(flags - best);
                FTL_LOG("wormhole gate: megastructure flags at mega + 0x%llx",
                        static_cast<unsigned long long>(g_mega_flags_off));
                return best;
            }
        }
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

std::uintptr_t GateBypass(std::uintptr_t mega) {
    return game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(mega + 0x188) & 0xffffffffu));
}

void SafeSetLink(std::uintptr_t b, std::uint32_t id) {
    __try {
        *reinterpret_cast<std::uint32_t*>(b + 0x18) = id;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void UnlinkGateBypass(std::uintptr_t b) {
    if (b == 0) return;
    const std::uintptr_t old = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(b + 0x18) & 0xffffffffu));
    if (old != 0 && old != b) SafeSetLink(old, 0xffffffffu);
    SafeSetLink(b, 0xffffffffu);
}

void __fastcall HookFlagsSet(std::uintptr_t flags, std::uint16_t id, std::uintptr_t date, int days, int mode) {
    g_orig_flags_set(flags, id, date, days, mode);
    if (!g_gate_flags_resolved && g_flag_id != nullptr) {
        g_flag_link_a = SafeFlagId("ftl_gate_link_a");
        g_flag_link_b = SafeFlagId("ftl_gate_link_b");
        g_flag_unlink = SafeFlagId("ftl_gate_unlink");
        g_gate_flags_resolved = g_flag_link_a != 0xffff && g_flag_link_b != 0xffff && g_flag_unlink != 0xffff;
    }
    if (!g_gate_flags_resolved || (id != g_flag_link_a && id != g_flag_link_b && id != g_flag_unlink)) return;
    const std::uintptr_t gate = SafeGateOfFlags(flags);
    const std::uintptr_t b = gate ? GateBypass(gate) : 0;
    if (b == 0) {
        FTL_LOG("wormhole gate: flag on an unknown megastructure / without bypass (flags %p)", reinterpret_cast<void*>(flags));
        return;
    }
    const auto bid = static_cast<std::uint32_t>(SafeReadPtr(b + 8) & 0xffffffffu);
    if (id == g_flag_link_a) {
        g_gate_pending_a = gate;
    } else if (id == g_flag_link_b) {
        const std::uintptr_t a = g_gate_pending_a ? GateBypass(g_gate_pending_a) : 0;
        g_gate_pending_a = 0;
        if (a == 0 || a == b) {
            FTL_LOG("wormhole gate: link B without A");
            return;
        }
        UnlinkGateBypass(a);
        UnlinkGateBypass(b);
        const auto aid = static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu);
        SafeSetLink(a, bid);
        SafeSetLink(b, aid);
        g_station_registrations.fetch_add(1, std::memory_order_release);
    } else {
        UnlinkGateBypass(b);
        g_station_registrations.fetch_add(1, std::memory_order_release);
    }
}

// The megastructure window shows one scripted action button only, so "Link" also unlinks:
// Megastructure::StartScriptedAction(mega, action, target) is hooked; for the action
// ftl_gate_link (key at action + 0x20) with the gate's own system as target the DLL unlinks the
// gate at once and does not start the action (no cost, no progress). Runs from the multiplayer
// command on every client.
using StartActionFn = void(__fastcall*)(std::uintptr_t mega, std::uintptr_t action, std::uintptr_t target);
StartActionFn g_orig_start_action = nullptr;

bool SafeIsGateLinkAction(std::uintptr_t action) {
    char key[64];
    SafeCopyStdString(action + 0x20, key, sizeof(key));
    return std::strcmp(key, "ftl_gate_link") == 0;
}

void __fastcall HookStartAction(std::uintptr_t mega, std::uintptr_t action, std::uintptr_t target) {
    if (mega != 0 && action != 0 && target != 0 && SafeIsGateLinkAction(action)) {
        const std::uintptr_t gc = game::SpatialObjectCoordinate(6, static_cast<std::uint32_t>(SafeReadPtr(mega + 8) & 0xffffffffu));
        const std::uint32_t sys_id = gc ? static_cast<std::uint32_t>(SafeReadPtr(gc + 0x20) & 0xffffffffu) : 0xffffffffu;
        const std::uintptr_t sys = game::SystemFromId(sys_id);
        if (sys != 0 && (target == sys || target == sys + 0x10)) {
            const std::uintptr_t b = GateBypass(mega);
            UnlinkGateBypass(b);
            g_station_registrations.fetch_add(1, std::memory_order_release);
            return;
        }
    }
    g_orig_start_action(mega, action, target);
}

// "Unlink" without map targeting: the click on the megastructure window's action button
// (sub-panel listener, panel + 0x230 = the shown ScriptedAction, + 0x10 = megastructure id) is
// hooked; for ftl_gate_unlink the DLL posts the vanilla multiplayer command
// megastructure_scripted_action itself with the gate's own system as target (what the map
// targeting would send), instead of entering the targeting mode.
using ActionClickFn = void(__fastcall*)(std::uintptr_t panel);
using CmdFactoryFn = std::uintptr_t(__fastcall*)();
ActionClickFn g_orig_action_click = nullptr;
CmdFactoryFn g_mega_action_cmd_factory = nullptr;

bool SafeIsActionKey(std::uintptr_t action, const char* want) {
    char key[64];
    SafeCopyStdString(action + 0x20, key, sizeof(key));
    return std::strcmp(key, want) == 0;
}

void __fastcall HookActionClick(std::uintptr_t panel) {
    const std::uintptr_t action = panel ? SafeReadPtr(panel + 0x230) : 0;
    if (action != 0 && g_post_command != nullptr && g_mega_action_cmd_factory != nullptr &&
        SafeIsActionKey(action, "ftl_gate_unlink")) {
        const auto mega_id = static_cast<std::uint32_t>(SafeReadPtr(panel + 0x10) & 0xffffffffu);
        const std::uintptr_t gc = game::SpatialObjectCoordinate(6, mega_id);
        const std::uint32_t sys_id = gc ? static_cast<std::uint32_t>(SafeReadPtr(gc + 0x20) & 0xffffffffu) : 0xffffffffu;
        const std::uint32_t country = SafePlayerCountryId();
        if (sys_id != 0xffffffffu && country != 0xffffffffu) {
            __try {
                const std::uintptr_t c = g_mega_action_cmd_factory();
                if (c != 0) {
                    *reinterpret_cast<std::uint32_t*>(c + 0x20) = country;
                    *reinterpret_cast<std::uint32_t*>(c + 0x24) = mega_id;
                    *reinterpret_cast<std::uint32_t*>(c + 0x28) = sys_id;
                    *reinterpret_cast<std::uint8_t*>(c + 0x2c) = 2;  // target kind: system
                    *reinterpret_cast<std::uintptr_t*>(c + 0x30) = action;
                    g_post_command(c, 0);
                    return;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                FTL_LOG("wormhole gate: exception while posting the Unlink command");
            }
        }
    }
    g_orig_action_click(panel);
}

// ---- Galaxy map: no ship class icon for wormhole station fleets ----
// Next to the system name the game shows one ship class icon per frame for immobile fleets
// (BuildStationIcons asks FleetShowsClassIcon(fleet, detail) per fleet). Fleets whose first
// ship is of size ftl_wormhole_station answer "no": their station bypass icon (wormhole) marks
// them instead. Other fleets (vanilla military stations etc.) are unchanged. UI thread only.
// Which fleets: the ship size of the first ship has "ftl_class_icon = no" — a key (names <= 15 characters for MakeToken) the DLL
// adds to ship sizes (ShipSize::ReadKey(size + 0x78, reader, token) hooked; the value is kept by
// the DLL per ship size object, nothing is written into the game's object).
using FleetIconFn = bool(__fastcall*)(std::uintptr_t fleet, std::uintptr_t detail);
using SizeReadKeyFn = void(__fastcall*)(std::uintptr_t self, std::uintptr_t reader, int token);
using ParseBoolFn = bool(__fastcall*)(std::uintptr_t lexer, bool* out);
FleetIconFn g_orig_fleet_icon = nullptr;
SizeReadKeyFn g_orig_size_read_key = nullptr;
ParseBoolFn g_parse_bool = nullptr;
int g_class_icon_token = -1;
SRWLOCK g_no_icon_lock = SRWLOCK_INIT;
std::unordered_map<std::uintptr_t, bool> g_size_no_icon;  // ship size -> class icon hidden

void __fastcall HookSizeReadKey(std::uintptr_t self, std::uintptr_t reader, int token) {
    if (token != g_class_icon_token || g_class_icon_token < 0 || self == 0 || reader == 0) {
        g_orig_size_read_key(self, reader, token);
        return;
    }
    bool v = true;
    if (!g_parse_bool(reader + 0x278, &v)) {
        g_read_error(reader);
        return;
    }
    AcquireSRWLockExclusive(&g_no_icon_lock);
    g_size_no_icon[self - 0x78] = !v;
    ReleaseSRWLockExclusive(&g_no_icon_lock);
    char key[48];
    SafeCopyStdString(self - 0x78 + 0x20, key, sizeof(key));
}

bool FleetHidesClassIcon(std::uintptr_t fleet) {
    const std::vector<std::uint32_t> ids = game::FleetShipIds(fleet);
    if (ids.empty()) return false;
    const std::uintptr_t size = game::ShipSizeOf(game::ShipFromId(ids[0]));
    if (size == 0) return false;
    AcquireSRWLockShared(&g_no_icon_lock);
    const auto it = g_size_no_icon.find(size);
    const bool hide = it != g_size_no_icon.end() && it->second;
    ReleaseSRWLockShared(&g_no_icon_lock);
    return hide;
}

bool __fastcall HookFleetIcon(std::uintptr_t fleet, std::uintptr_t detail) {
    const bool show = g_orig_fleet_icon(fleet, detail);
    if (show && fleet != 0 && FleetHidesClassIcon(fleet)) {
        static std::atomic<int> logs{0};
        return false;
    }
    return show;
}

// ---- ftl_bypass_effect for bypasses owned by ships (wormhole stations) ----
// Bypass::PlayEffect(bypass, x, state hash) plays the bypass type's ftl_bypass_effect entity
// (type + 0x5f0) at a jump, attached to the owner's graphics — only for megastructures (6) and
// natural wormholes (7). For a ship owner (0) the DLL does the same with the ship's graphics
// entity (ShipGfx: manager [[idler]+0x198]+0x78, array +8 step 0x2e0, index ship + 0x100c,
// entity = ShipGfx vt+0x10), with the game's own calls read from PlayEffect: CreateByName,
// AttachTo, SetStateByHash, OneShotEntities::Add. Graphics only (no game state).
using PlayEffectFn = void(__fastcall*)(std::uintptr_t bypass, std::uintptr_t x, int hash);
using CreateByNameFn = std::uintptr_t(__fastcall*)(std::uintptr_t mgr, const char* name, int a, int b);
using AttachToFn = void(__fastcall*)(std::uintptr_t e, std::uintptr_t parent, std::uintptr_t c, char d, char e5);
using SetStateFn = void(__fastcall*)(std::uintptr_t e, int hash, std::uintptr_t c);
using OneShotAddFn = void(__fastcall*)(std::uintptr_t list, std::uintptr_t* e);
PlayEffectFn g_orig_play_effect = nullptr;
CreateByNameFn g_fx_create = nullptr;
AttachToFn g_fx_attach = nullptr;
SetStateFn g_fx_set_state = nullptr;
OneShotAddFn g_fx_oneshot = nullptr;
using MegaGfxFn = std::uintptr_t(__fastcall*)(std::uintptr_t mega);
MegaGfxFn g_fx_mega_gfx = nullptr;  // megastructure -> graphics entity (PlayEffect +0x17a)
std::uintptr_t g_fx_entity_mgr_var = 0;  // DAT_14338d620
std::uintptr_t g_fx_idler_var = 0;       // DAT_14334d1d0

std::uintptr_t SafeShipGfxEntity(std::uintptr_t ship) {
    __try {
        // the manager PlayJumpEffect gets (the ships of the jumping fleet play their effect first)
        const std::uintptr_t mgr = g_ship_gfx_mgr.load(std::memory_order_relaxed);
        if (mgr == 0) return 0;
        const int idx = *reinterpret_cast<const int*>(ship + 0x100c);
        const int count = *reinterpret_cast<const int*>(mgr + 0x14);
        if (idx < 0 || idx >= count) {
            static std::atomic<int> logs{0};
            return 0;
        }
        const std::uintptr_t gfx = *reinterpret_cast<const std::uintptr_t*>(mgr + 8) + static_cast<std::uintptr_t>(idx) * 0x2e0;
        using GetFn = std::uintptr_t(__fastcall*)(std::uintptr_t);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(gfx);
        return reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0x10))(gfx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// One effect entity `name` attached to `parent`, in the state `hash`, removed by the game when
// its state ends (OneShotEntities), as Bypass::PlayEffect does.
void SafePlayEffectEntity(const char* name, std::uintptr_t parent, int hash) {
    __try {
        const std::uintptr_t idler = *reinterpret_cast<const std::uintptr_t*>(g_fx_idler_var);
        if (idler == 0 || parent == 0 || g_fx_create == nullptr || g_fx_attach == nullptr || g_fx_set_state == nullptr ||
            g_fx_oneshot == nullptr) {
            return;
        }
        std::uintptr_t e = g_fx_create(*reinterpret_cast<const std::uintptr_t*>(g_fx_entity_mgr_var), name, 1, 2);
        if (e == 0) return;
        g_fx_attach(e, parent, 0, 1, 0);
        *reinterpret_cast<std::uint8_t*>(e + 0x15b) = 0;
        g_fx_set_state(e, hash, 0);
        g_fx_oneshot(*reinterpret_cast<const std::uintptr_t*>(idler + 0x198) + 0x10, &e);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("bypass effect: exception while playing %s", name);
    }
}

// Graphics entity of the bypass owner (ship or megastructure) if the camera is in its system.
std::uintptr_t SafeBypassOwnerGfx(std::uintptr_t bypass) {
    __try {
        const std::uintptr_t idler = *reinterpret_cast<const std::uintptr_t*>(g_fx_idler_var);
        if (idler == 0) return 0;
        if (*reinterpret_cast<const std::uint32_t*>(idler + 0x48c) != BypassOwnerSystemId(bypass)) return 0;
        const std::uint32_t type = *reinterpret_cast<const std::uint32_t*>(bypass + 0x60);
        const std::uint32_t id = *reinterpret_cast<const std::uint32_t*>(bypass + 0x64);
        if (type == 0) {
            const std::uintptr_t ship = game::ShipFromId(id);
            return ship ? SafeShipGfxEntity(ship) : 0;
        }
        if (type == 6 && g_fx_mega_gfx != nullptr) {
            const std::uintptr_t holder = game::SpatialObjectHolder(6, id);
            return holder ? g_fx_mega_gfx(holder - 0x38) : 0;
        }
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

const char* SafeTypeEffectName(std::uintptr_t bypass) {
    __try {
        const std::uintptr_t type = *reinterpret_cast<const std::uintptr_t*>(bypass + 0x50);
        if (type == 0 || *reinterpret_cast<const std::uint64_t*>(type + 0x600) == 0) return nullptr;
        const std::uintptr_t str = type + 0x5f0;
        return *reinterpret_cast<const std::uint64_t*>(str + 0x18) > 15 ? *reinterpret_cast<const char* const*>(str)
                                                                         : reinterpret_cast<const char*>(str);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

// Ship-owned bypasses (wormhole stations): the type's effect at the ship (the game skips them).
// Wormhole stations and gate links also get the wormhole body entity (a second effect).
void __fastcall HookPlayEffect(std::uintptr_t bypass, std::uintptr_t x, int hash) {
    if (bypass == 0) {
        g_orig_play_effect(bypass, x, hash);
        return;
    }
    const bool ship_owner = (SafeReadPtr(bypass + 0x60) & 0xffffffffu) == 0;
    if (!ship_owner) g_orig_play_effect(bypass, x, hash);
    const types::BypassClass cls = types::ClassifyBypassType(game::BypassType(bypass));
    const bool wormhole = cls == types::BypassClass::kWormholeStation || cls == types::BypassClass::kWormholeGateLink;
    if (!ship_owner && !wormhole) return;
    const std::uintptr_t parent = SafeBypassOwnerGfx(bypass);
    if (parent == 0) {
        static std::atomic<int> logs{0};
        return;
    }
    // a ship owner can move (titan / juggernaut generator): its effects are placed once at the ship
    // (static, the entity's scale, as attached) instead of following it
    const std::uintptr_t owner_ship = ship_owner ? game::ShipFromId(static_cast<std::uint32_t>(SafeReadPtr(bypass + 0x64) & 0xffffffffu)) : 0;
    if (ship_owner) {
        const char* name = SafeTypeEffectName(bypass);
        if (name != nullptr && !(owner_ship != 0 && SafePlayEntityAt(name, owner_ship, hash, 10.0f))) {
            SafePlayEffectEntity(name, parent, hash);
        }
    }
    if (wormhole && !(owner_ship != 0 && SafePlayEntityAt("ftl_overhaul_wormhole_body_entity", owner_ship, hash, 8.0f))) {
        SafePlayEffectEntity("ftl_overhaul_wormhole_body_entity", parent, hash);
    }
    // the stretched ring of the natural wormhole with the body (placed in space only: attached it was never tried)
    if (wormhole && owner_ship != 0) SafePlayEntityAt(kWormholeRingEntity, owner_ship, hash, 8.0f);
    static std::atomic<int> logs{0};
}

bool ResolvePlayEffect(std::uintptr_t f) {
    const auto* b = reinterpret_cast<const unsigned char*>(f);
    // +0x1a0 48 8B 0D (entity manager), +0x1b1 E8 CreateByName, +0x1d1 E8 AttachTo,
    // +0x1ed E8 SetState, +0x1f2 48 8B 05 (idler), +0x209 E8 OneShotEntities::Add
    if (b[0x1a0] != 0x48 || b[0x1a1] != 0x8B || b[0x1a2] != 0x0D || b[0x1b1] != 0xE8 || b[0x1d1] != 0xE8 ||
        b[0x1ed] != 0xE8 || b[0x1f2] != 0x48 || b[0x1f3] != 0x8B || b[0x1f4] != 0x05 || b[0x209] != 0xE8) {
        FTL_LOG("bypass effect: unexpected bytes in Bypass::PlayEffect");
        return false;
    }
    g_fx_entity_mgr_var = sig::RipTarget(f + 0x1a3, f + 0x1a7);
    g_fx_idler_var = sig::RipTarget(f + 0x1f5, f + 0x1f9);
    g_fx_create = reinterpret_cast<CreateByNameFn>(CallTarget(f + 0x1b1));
    g_fx_attach = reinterpret_cast<AttachToFn>(CallTarget(f + 0x1d1));
    g_fx_set_state = reinterpret_cast<SetStateFn>(CallTarget(f + 0x1ed));
    g_fx_oneshot = reinterpret_cast<OneShotAddFn>(CallTarget(f + 0x209));
    if (b[0x17a] == 0xE8) g_fx_mega_gfx = reinterpret_cast<MegaGfxFn>(CallTarget(f + 0x17a));
    return g_fx_create && g_fx_attach && g_fx_set_state && g_fx_oneshot;
}

// ---- Effect entities placed once at a ship with their own scale ----
// Ship::PlayJumpEffect (0x1410afa60) places a jump effect once at the ship (not attached), with
// the ship's graphics scale. The same calls with the entity's own absolute scale (as an entity
// attached to the ship keeps it): GetOrCreate ShipGfx (+0x3a), ship render position (+0x50), entity by
// name (+0x189), ship scale (+0x19e), matrix: init (+0x1e4) + identity rows (+0x1ea/+0x1f5/+0x200/+0x20b,
// MOVAPS xmm,[rip]), translation (+0x21e), yaw (+0x22a), scale (+0x23c), SetTransform (+0x248),
// SetState (+0x257), OneShot list mgr + 0x60 (+0x264). mgr = the ship graphics manager (first
// argument of PlayJumpEffect, g_ship_gfx_mgr). Graphics only.
struct StaticFx {
    void(__fastcall* get_or_create)(std::uintptr_t mgr, void* out, std::uintptr_t ship) = nullptr;
    void(__fastcall* get_pos)(float* out, std::uintptr_t ship) = nullptr;
    std::uintptr_t(__fastcall* create)(std::uintptr_t mgr, const char* name, int one) = nullptr;
    float(__fastcall* ship_scale)(std::uintptr_t gfx) = nullptr;
    void(__fastcall* mat_init)(float* m) = nullptr;
    void(__fastcall* mat_translate)(float* m, const float* pos) = nullptr;
    void(__fastcall* mat_yaw)(float* m, float yaw) = nullptr;
    void(__fastcall* mat_scale)(float* m, float x, float y, float z) = nullptr;
    void(__fastcall* set_transform)(std::uintptr_t e, const float* m) = nullptr;
    void(__fastcall* set_state)(std::uintptr_t e, int hash, std::uintptr_t c) = nullptr;
    void(__fastcall* oneshot_add)(std::uintptr_t list, std::uintptr_t* e) = nullptr;
    std::uintptr_t rows[4] = {0, 0, 0, 0};  // addresses of the 4 identity rows (16 bytes each)
    std::uintptr_t entity_mgr_var = 0;      // DAT_14338d620 (the load before create)
    bool ok = false;
} g_sfx;

bool ResolveStaticFx(std::uintptr_t f) {
    if (f == 0) return false;
    const auto* b = reinterpret_cast<const unsigned char*>(f);
    const int calls[] = {0x3a, 0x50, 0x189, 0x19e, 0x1e4, 0x21e, 0x22a, 0x23c, 0x248, 0x257, 0x264};
    for (int off : calls) {
        if (b[off] != 0xE8) {
            FTL_LOG("static effects: no CALL at PlayJumpEffect+0x%x", off);
            return false;
        }
    }
    const int rows[] = {0x1ea, 0x1f5, 0x200, 0x20b};
    for (int i = 0; i < 4; ++i) {
        const int off = rows[i];
        if (b[off] != 0x0F || b[off + 1] != 0x28) {
            FTL_LOG("static effects: no MOVAPS at PlayJumpEffect+0x%x", off);
            return false;
        }
        g_sfx.rows[i] = sig::RipTarget(f + off + 3, f + off + 7);
    }
    // the entity manager load before create: 48 8B 0D disp32 (MOV RCX,[rip]) within 0x20 bytes
    for (int off = 0x189 - 0x20; off < 0x189; ++off) {
        if (b[off] == 0x48 && b[off + 1] == 0x8B && b[off + 2] == 0x0D) g_sfx.entity_mgr_var = sig::RipTarget(f + off + 3, f + off + 7);
    }
    if (g_sfx.entity_mgr_var == 0) {
        FTL_LOG("static effects: entity manager load not found");
        return false;
    }
    g_sfx.get_or_create = reinterpret_cast<decltype(g_sfx.get_or_create)>(CallTarget(f + 0x3a));
    g_sfx.get_pos = reinterpret_cast<decltype(g_sfx.get_pos)>(CallTarget(f + 0x50));
    g_sfx.create = reinterpret_cast<decltype(g_sfx.create)>(CallTarget(f + 0x189));
    g_sfx.ship_scale = reinterpret_cast<decltype(g_sfx.ship_scale)>(CallTarget(f + 0x19e));
    g_sfx.mat_init = reinterpret_cast<decltype(g_sfx.mat_init)>(CallTarget(f + 0x1e4));
    g_sfx.mat_translate = reinterpret_cast<decltype(g_sfx.mat_translate)>(CallTarget(f + 0x21e));
    g_sfx.mat_yaw = reinterpret_cast<decltype(g_sfx.mat_yaw)>(CallTarget(f + 0x22a));
    g_sfx.mat_scale = reinterpret_cast<decltype(g_sfx.mat_scale)>(CallTarget(f + 0x23c));
    g_sfx.set_transform = reinterpret_cast<decltype(g_sfx.set_transform)>(CallTarget(f + 0x248));
    g_sfx.set_state = reinterpret_cast<decltype(g_sfx.set_state)>(CallTarget(f + 0x257));
    g_sfx.oneshot_add = reinterpret_cast<decltype(g_sfx.oneshot_add)>(CallTarget(f + 0x264));
    g_sfx.ok = true;
    FTL_LOG("static effects: resolved (entity manager var rva 0x%llx)",
            static_cast<unsigned long long>(g_sfx.entity_mgr_var - sig::ModuleBase()));
    return true;
}

bool SafePlayEntityAt(const char* name, std::uintptr_t ship, int hash, float mult) {
    if (!g_sfx.ok || ship == 0 || name == nullptr) return false;
    __try {
        const std::uintptr_t mgr = g_ship_gfx_mgr.load(std::memory_order_relaxed);
        if (mgr == 0) return false;
        struct {
            char ok;
            char pad[7];
            std::uintptr_t gfx;
        } got{};
        g_sfx.get_or_create(mgr, &got, ship);
        if (!got.ok || got.gfx == 0) return false;
        alignas(16) float pos[4] = {0, 0, 0, 0};
        g_sfx.get_pos(pos, ship);
        const std::uintptr_t emgr = *reinterpret_cast<const std::uintptr_t*>(g_sfx.entity_mgr_var);
        if (emgr == 0) return false;
        std::uintptr_t e = g_sfx.create(emgr, name, 1);
        if (e == 0) return false;
        // absolute: an entity attached to a ship keeps its own scale (x the ship scale gave a flash over half
        // the system with the vanilla particles, 2026-12-06)
        const float ship_scale = g_sfx.ship_scale(got.gfx);
        // x 0.3: the entity's own scale is what an attached entity would get, placed in space it looked
        // too big (picked in game 2026-12-06: rings / swirl 3, wormhole body / stretched ring 2.4)
        constexpr float kPlacedEffectScale = 0.3f;
        const float scale = mult * kPlacedEffectScale;
        alignas(16) float m[16];
        g_sfx.mat_init(m);
        for (int i = 0; i < 4; ++i) std::memcpy(m + i * 4, reinterpret_cast<const void*>(g_sfx.rows[i]), 16);
        g_sfx.mat_translate(m, pos);
        g_sfx.mat_yaw(m, 0.0f);
        g_sfx.mat_scale(m, scale, scale, scale);
        g_sfx.set_transform(e, m);
        g_sfx.set_state(e, hash, 0);
        g_sfx.oneshot_add(mgr + 0x60, &e);
        static std::atomic<int> logs{0};
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("static effect: exception while playing %s", name);
        return false;
    }
}

// ---- Sensors by distance for ships that do not use hyperlanes ----
// 4.x sensors spread over hyperlanes: a source of range r marks its system and r - 1 rings of
// neighbours (SensorCtx, daily, game state, countries in parallel on worker threads). Warp and
// wormhole ships see by distance instead: radius R = 10 x r map units for r >= 2 (r 2..4 ->
// 20..40); r = 1 sees only its own system, like a hyper ship (user decisions). Hyper ships are unchanged. Ships without an FTL drive
// (starbases, stations) and planets / megastructures follow their empire: an empire without
// warp / wormhole FTL type (CountrySeesByDistance) sees by distance. Fleets in flight see nothing.
// Hooks: SensorSources::Fleets(ctx, A, B) is replaced (same checks as the game; a distance source
// gets range 1 in the array, so the hyperlane spread stops at its system, and is kept in a
// per-thread list); SensorCtx::Spread(&ctx, array, bit): before the original, sources of a
// non-hyper empire's planets / megastructures are turned into distance sources; after it, all
// systems within the radius of a source get the bit. Integer math, systems in slot order:
// deterministic in multiplayer.
using SensorFleetsFn = void(__fastcall*)(std::uintptr_t* ctx, std::uintptr_t a, std::uintptr_t b);
using SensorSpreadFn = void(__fastcall*)(std::uintptr_t* pctx, std::uintptr_t arr, std::uint8_t bit);
using FleetBoolFn = bool(__fastcall*)(std::uintptr_t fleet);
using FleetIntFn = int(__fastcall*)(std::uintptr_t fleet);
SensorFleetsFn g_orig_sensor_fleets = nullptr;
SensorSpreadFn g_orig_sensor_spread = nullptr;
FleetBoolFn g_fleet_sensor_skip = nullptr;   // 0x140d90aa0
FleetIntFn g_fleet_sensor_range = nullptr;   // Fleet::GetSensorRange
FleetBoolFn g_fleet_can_hyper = nullptr;     // FleetCanUseHyperlanes
SRWLOCK g_sensor_tech_lock = SRWLOCK_INIT;

struct SensorSource {
    std::int64_t x, y, r2;
    std::uint8_t bit;
};
struct SensorThread {
    std::uintptr_t ctx = 0;
    std::vector<SensorSource> src;
    std::vector<std::uint32_t> hyper_slots;  // slots with a hyperlane source (kept as they are)
};
thread_local SensorThread t_sensor;

constexpr std::int64_t kSensorUnitsPerRing = 10;

std::int64_t SensorRadius(int r) {
    return kSensorUnitsPerRing * static_cast<std::int64_t>(r) * types::kFixedOne;
}

// A country "sees by distance" when its FTL type (country flag set from its empire design at the
// start, see HookApplyDesign) is warp or wormhole: ftl_type_warp / ftl_type_wormhole. Not by
// technology: a warp empire may get tech_hyper_drive_1 (mode "warp and hyperspace", reverse
// engineering). Flags: container country + 0x1ec8, flag ids u16 at +0x10, count at +0x1c.
std::atomic<int> g_ftl_flag_warp{-1}, g_ftl_flag_wormhole{-1};
std::atomic<bool> g_ftl_flags_done{false};

bool SafeCountryHasFlag(std::uintptr_t country, int id) {
    if (id < 0) return false;
    __try {
        const std::uintptr_t flags = country + 0x1ec8;
        const auto* ids = *reinterpret_cast<const std::uint16_t* const*>(flags + 0x10);
        const int n = *reinterpret_cast<const int*>(flags + 0x1c);
        for (int i = 0; i < n && i < 100000 && ids != nullptr; ++i) {
            if (ids[i] == static_cast<std::uint16_t>(id)) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

std::uint16_t SafeFlagId(const char* name);

bool CountrySeesByDistance(std::uintptr_t country) {
    if (country == 0 || g_flag_id == nullptr) return false;
    if (!g_ftl_flags_done.load(std::memory_order_acquire)) {
        AcquireSRWLockExclusive(&g_sensor_tech_lock);
        if (!g_ftl_flags_done.load(std::memory_order_relaxed)) {
            const std::uint16_t w = SafeFlagId("ftl_type_warp");
            const std::uint16_t h = SafeFlagId("ftl_type_wormhole");
            g_ftl_flag_warp.store(w == 0xffff ? -1 : w, std::memory_order_relaxed);
            g_ftl_flag_wormhole.store(h == 0xffff ? -1 : h, std::memory_order_relaxed);
            g_ftl_flags_done.store(true, std::memory_order_release);
            FTL_LOG("ftl type flags: ftl_type_warp %d, ftl_type_wormhole %d", g_ftl_flag_warp.load(), g_ftl_flag_wormhole.load());
        }
        ReleaseSRWLockExclusive(&g_sensor_tech_lock);
    }
    return SafeCountryHasFlag(country, g_ftl_flag_warp.load(std::memory_order_relaxed)) ||
           SafeCountryHasFlag(country, g_ftl_flag_wormhole.load(std::memory_order_relaxed));
}

bool CountryIsWormholeFtl(std::uintptr_t country) {
    if (!CountrySeesByDistance(country)) return false;  // also looks the flag ids up
    return SafeCountryHasFlag(country, g_ftl_flag_wormhole.load(std::memory_order_relaxed));
}

// Flag ftl_knows_warp_anchors (set by scripts / other mods): its id is looked up until found (the
// flag is a script token once some loaded script mentions it).
std::atomic<int> g_anchor_flag{-1};
bool CountryHasAnchorFlag(std::uintptr_t country) {
    if (country == 0 || g_flag_id == nullptr) return false;
    int id = g_anchor_flag.load(std::memory_order_relaxed);
    if (id < 0) {
        static std::atomic<int> tries{0};
        if ((tries.fetch_add(1, std::memory_order_relaxed) & 1023) != 0) return false;  // look it up now and then
        AcquireSRWLockExclusive(&g_sensor_tech_lock);
        const std::uint16_t f = SafeFlagId("ftl_knows_warp_anchors");
        ReleaseSRWLockExclusive(&g_sensor_tech_lock);
        if (f == 0xffff) return false;
        id = f;
        g_anchor_flag.store(id, std::memory_order_relaxed);
        FTL_LOG("warp anchors: flag ftl_knows_warp_anchors = %d", id);
    }
    return SafeCountryHasFlag(country, id);
}

bool SafeSystemOfCoord(std::uintptr_t coord, std::uint32_t* sys) {
    __try {
        *sys = *reinterpret_cast<const std::uint32_t*>(coord + 0x20);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void AddSensorSource(std::int64_t x, std::int64_t y, int r, std::uint8_t bit) {
    if (r < 2) return;  // r = 1: only the own system (as the hyperlane sensors; user decision)
    const std::int64_t R = SensorRadius(r);
    t_sensor.src.push_back(SensorSource{x, y, R * R, bit});
}

void SafeSensorFleets(std::uintptr_t* ctx, std::uintptr_t a, std::uintptr_t b, bool country_dist) {
    __try {
        const std::uintptr_t country = ctx[0];
        auto* flags = reinterpret_cast<std::uint8_t*>(ctx[3]);
        const std::uint32_t nflags = *reinterpret_cast<const std::uint32_t*>(reinterpret_cast<std::uintptr_t>(ctx) + 0x24);
        const auto* ids = *reinterpret_cast<const std::uint32_t* const*>(country + 0x3160);
        const int n = *reinterpret_cast<const int*>(country + 0x316c);
        for (int i = 0; i < n && ids != nullptr; ++i) {
            const std::uintptr_t fleet = game::FleetFromId(ids[i]);
            if (fleet == 0) continue;
            if (g_fleet_sensor_skip(fleet)) continue;
            const std::uint32_t fflags = *reinterpret_cast<const std::uint32_t*>(fleet + 0x1268);
            if ((fflags >> 5) & 1) continue;
            const bool b13 = ((fflags >> 13) & 1) != 0;
            const std::uint8_t bit = b13 ? 4 : 2;
            // FTL of the fleet: warp / wormhole drive -> distance; hyperlanes -> vanilla;
            // no FTL drive (starbases, stations) -> the empire's way
            const types::FleetFtlInfo ftl = types::FleetFtl(fleet);
            bool by_distance = ftl.ok && ftl.type != Ftl::kHyper;
            if (!by_distance && !g_fleet_can_hyper(fleet)) by_distance = country_dist;
            using GetFn = std::uintptr_t(__fastcall*)(std::uintptr_t);
            const std::uintptr_t holder = fleet + 0x38;
            const std::uintptr_t coord =
                reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(*reinterpret_cast<const std::uintptr_t*>(holder) + 8))(holder);
            std::uint32_t sys_id = 0xffffffffu;
            if (coord == 0 || !SafeSystemOfCoord(coord, &sys_id)) continue;
            const std::uintptr_t sys = game::SystemFromId(sys_id);
            if (sys == 0) continue;  // in flight: no sensors (as vanilla; user decision)
            const std::uint32_t slot = sys_id & 0xffffffu;
            if (slot < nflags) flags[slot] |= static_cast<std::uint8_t>(bit | 1);
            int r = g_fleet_sensor_range(fleet);
            if (by_distance) {
                game::Pos p{};
                if (game::SystemPositionById(sys_id, &p)) AddSensorSource(p.x, p.y, r, bit);
                if (r > 1) r = 1;  // the hyperlane spread stops at the own system
            } else if (r > 1) {
                t_sensor.hyper_slots.push_back(slot);
            }
            const std::uintptr_t arr = b13 ? b : a;
            int* data = *reinterpret_cast<int* const*>(arr + 8);
            if (data != nullptr && data[slot] < r) data[slot] = r;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("sensors: exception while collecting fleets");
    }
}

void __fastcall HookSensorFleets(std::uintptr_t* ctx, std::uintptr_t a, std::uintptr_t b) {
    t_sensor.ctx = reinterpret_cast<std::uintptr_t>(ctx);
    t_sensor.src.clear();
    t_sensor.hyper_slots.clear();
    if (ctx == nullptr || a == 0 || b == 0) {
        g_orig_sensor_fleets(ctx, a, b);
        return;
    }
    SafeSensorFleets(ctx, a, b, CountrySeesByDistance(ctx[0]));
}

// Planets / megastructures of a distance empire (array A): ranges -> distance sources.
void SafeSensorCountrySources(std::uintptr_t arr) {
    __try {
        int* data = *reinterpret_cast<int* const*>(arr + 8);
        const int n = *reinterpret_cast<const int*>(arr + 0x14);
        const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
        if (data == nullptr || table == 0) return;
        const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
        const std::uintptr_t entries = SafeReadPtr(table + 0x18);
        std::sort(t_sensor.hyper_slots.begin(), t_sensor.hyper_slots.end());
        for (int slot = 0; slot < n && static_cast<std::uint32_t>(slot) < count; ++slot) {
            const int r = data[slot];
            if (r < 1) continue;
            if (std::binary_search(t_sensor.hyper_slots.begin(), t_sensor.hyper_slots.end(), static_cast<std::uint32_t>(slot))) continue;
            const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(slot) * 0x10 + 8);
            if (sys == 0) continue;
            game::Pos p{};
            if (!game::SystemPositionById(game::SystemId(sys), &p)) continue;
            AddSensorSource(p.x, p.y, r, 2);
            if (r > 1) data[slot] = 1;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("sensors: exception while converting country sources");
    }
}

void SafeSensorApply(std::uintptr_t* ctx, std::uint8_t bit) {
    __try {
        auto* flags = reinterpret_cast<std::uint8_t*>(ctx[3]);
        const std::uint32_t nflags = *reinterpret_cast<const std::uint32_t*>(reinterpret_cast<std::uintptr_t>(ctx) + 0x24);
        const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
        if (flags == nullptr || table == 0) return;
        const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
        const std::uintptr_t entries = SafeReadPtr(table + 0x18);
        for (std::uint32_t slot = 0; slot < count && slot < nflags; ++slot) {
            const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(slot) * 0x10 + 8);
            if (sys == 0) continue;
            game::Pos p{};
            if (!game::SystemPositionById(game::SystemId(sys), &p)) continue;
            for (const SensorSource& s : t_sensor.src) {
                if (s.bit != bit) continue;
                const std::int64_t dx = p.x - s.x, dy = p.y - s.y;
                if (dx * dx + dy * dy <= s.r2) {
                    flags[slot] |= bit;
                    break;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("sensors: exception while applying distance sources");
    }
}

void __fastcall HookSensorSpread(std::uintptr_t* pctx, std::uintptr_t arr, std::uint8_t bit) {
    std::uintptr_t* ctx = pctx ? reinterpret_cast<std::uintptr_t*>(*pctx) : nullptr;
    const bool ours = ctx != nullptr && reinterpret_cast<std::uintptr_t>(ctx) == t_sensor.ctx;
    if (ours && bit == 2 && arr != 0 && CountrySeesByDistance(ctx[0])) SafeSensorCountrySources(arr);
    g_orig_sensor_spread(pctx, arr, bit);
    if (ours && !t_sensor.src.empty()) SafeSensorApply(ctx, bit);
    static std::atomic<int> logs{0};
}

// ---- Sectors by distance for empires without hyperlanes ----
// A sector = own systems within max_jumps (4 + sector_max_jumps_add) hyperlane jumps of the sector
// capital; the game counts jumps with three A* clones (prune, assign, capital choice; main
// thread, daily / load / new colony). For a warp / wormhole country (FTL type flag) the DLL answers
// the jumps of the country's own path cache C (anchors within NEIGHBOR_DISTANCE; 2026-12-06), without
// the country path searches ceil(distance / 10 units), and
// the coarse hyperlane jump-matrix filter before the capital A* is passed (JumpMatrix::Get
// returns 0 at those two call sites; the A* decides). Integer math: deterministic.
using SectorAStarFn = std::uint16_t(__fastcall*)(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out,
                                                  std::uintptr_t owner, std::uintptr_t sector, std::uint16_t* max_jumps);
using JumpMatrixFn = std::uint16_t(__fastcall*)(std::uintptr_t m, std::uintptr_t a, std::uintptr_t b);
SectorAStarFn g_orig_sector_prune = nullptr, g_orig_sector_assign = nullptr, g_orig_sector_capital = nullptr;
JumpMatrixFn g_orig_jump_matrix = nullptr;
std::uintptr_t g_jm_ret1 = 0, g_jm_ret2 = 0;
std::uintptr_t g_jm_addr = 0;          // JumpMatrix::Get (hooked with the sectors)
std::uintptr_t g_jm_ret_threat = 0;    // its call in the AI threat sort (0x140cd0350 + 0x2b9)
thread_local std::uintptr_t t_threat_country = 0;  // warp / wormhole country of a running threat sort
// fallback jump unit (no country path searches): NEIGHBOR_DISTANCE

// Jumps of a warp / wormhole country from its own path cache C (anchors within NEIGHBOR_DISTANCE,
// vanilla bypasses, no hyperlanes; no anchor chain: ceil(distance / NEIGHBOR_DISTANCE)); 0xffff = no path.
// -1 if the country path searches are not available.
std::uintptr_t PathCacheFor(int n, std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b);
int CountryPathJumps(std::uintptr_t country, std::uintptr_t from, std::uintptr_t to) {
    if (!g_country_ftl_paths.load(std::memory_order_relaxed)) return -1;
    alignas(16) std::uint8_t out[32] = {};
    PathCacheFor(3, country, reinterpret_cast<std::uintptr_t>(out), from, to);
    return *reinterpret_cast<const std::uint16_t*>(out + 8);
}

// jumps of a warp / wormhole country (own path cache; without it by distance), or -1 if the hyperlane
// rule applies (country sees by hyperlanes)
int SectorJumpsByDistance(std::uintptr_t country, std::uintptr_t from, std::uintptr_t to, std::uint16_t* max_jumps,
                          bool sector = true) {
    if (country == 0 || !CountrySeesByDistance(country)) return -1;
    if (from == to) return 0;
    {
        const int j = CountryPathJumps(country, from, to);
        if (j >= 0) {
            const int limit = max_jumps ? static_cast<int>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(max_jumps)) & 0xffff) : 0;
            if (j == 0xffff || (limit > 0 && j > limit)) return 0xffff;
            return j < 1 ? 1 : j;
        }
    }
    game::Pos a{}, b{};
    if (!game::SystemPositionById(game::SystemId(from), &a) || !game::SystemPositionById(game::SystemId(to), &b)) return 0xffff;
    const std::int64_t dx = a.x - b.x, dy = a.y - b.y;
    const auto d = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
    const std::int64_t step = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    std::int64_t jumps = (d + step - 1) / step;
    if (jumps < 1) jumps = 1;
    const int limit = max_jumps ? static_cast<int>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(max_jumps)) & 0xffff) : 0;
    if (limit > 0 && jumps > limit) return 0xffff;
    if (jumps > 0xfffe) return 0xffff;
    return static_cast<int>(jumps);
}

// Sector jumps like the vanilla A* (fix 0.6.x, user request 2026-12-14): the path may pass only through the country's
// own systems of the sector (system + 0x1598 owner, + 0x644 sector id; assign: also systems without a sector), and the
// target. A step = another own system linked by the stored links of the hidden warp anchors (within NEIGHBOR_DISTANCE, same island; no
// hyperlanes, no vanilla bypasses - the vanilla sector A* ignores bypasses too). Breadth-first, depth <= max_jumps.
// The adjacency of the own systems is cached per country and day (+ the own system count); the owner / sector of a
// node are read live (UpdateSectors changes them while it runs). Integer math: deterministic.
// Prune and the sector editor (kUi) pass any own system (the vanilla editor A* checks only the owner; a system added in
// the editor must not fall out at the next prune: user report 2026-12-14); assign / capital only own systems of the
// sector (assign: also without a sector), as the vanilla A*.
enum class SectorMode { kPrune, kAssign, kCapital, kUi };
struct SectorAdj {
    std::int64_t date = -1;
    std::uint32_t hint = 0;   // size of the list at country + 0x3394 when built
    std::uint32_t count = 0;  // own systems
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> adj;
};
SRWLOCK g_sector_adj_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, SectorAdj> g_sector_adj;
std::atomic<long long> g_sector_cut{0};

// The country's own systems: every system whose owner (+0x1598) is the country. (Not the list at country + 0x3388: it
// holds only part of them - user report 2026-12-22, late game: 32 of 60+ systems, the capital sector lost every system.)
// Neighbours through the stored warp anchor links (within NEIGHBOR_DISTANCE).
void BuildSectorAdj(std::uintptr_t country, SectorAdj* out) {
    out->adj.clear();
    const auto owner = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    std::vector<std::uint32_t> own;
    ForEachSystem([&](std::uintptr_t s) {
        if (static_cast<std::uint32_t>(SafeReadPtr(s + 0x1598) & 0xffffffffu) == owner) own.push_back(game::SystemId(s));
    });
    // neighbours: the stored links of the system's hidden warp anchor (anchors within NEIGHBOR_DISTANCE, same hyperlane
    // island - the graph of the country path searches; user decision 2026-12-22) into other own systems
    for (std::uint32_t sid : own) {
        auto& list = out->adj[sid];
        const std::uintptr_t a = AnchorOfSystem(sid);
        if (a == 0) continue;
        std::vector<std::uint32_t> ids;
        WithNeighborList(game::BypassType(a), static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu),
                         [&](const NeighborList& l) { ids = l.stored; });
        for (std::uint32_t bid : ids) {
            const std::uintptr_t b = game::BypassFromId(bid);
            const std::uint32_t ns = b ? game::BypassSystemId(b) : 0xffffffffu;
            if (ns == 0xffffffffu || ns == sid) continue;
            const std::uintptr_t sp = game::SystemFromId(ns);
            if (sp != 0 && static_cast<std::uint32_t>(SafeReadPtr(sp + 0x1598) & 0xffffffffu) == owner) list.push_back(ns);
        }
    }
    out->count = static_cast<std::uint32_t>(own.size());
}

int SectorBfs(std::uintptr_t country, std::uint32_t owner, std::uint32_t from, std::uint32_t to, SectorMode mode,
              int sector_id, int limit) {
    if (from == to) return 0;
    const std::int64_t date = SafeGameDate();
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(country + 0x3394) & 0xffffffffu);
    AcquireSRWLockExclusive(&g_sector_adj_lock);
    SectorAdj& a = g_sector_adj[owner];
    // rebuilt every day, when the list at +0x3394 changes size (a cheap hint), or when an own system is missing
    auto own_missing = [&](std::uint32_t id) {
        if (a.adj.count(id) != 0) return false;
        const std::uintptr_t sp = game::SystemFromId(id);
        return sp != 0 && static_cast<std::uint32_t>(SafeReadPtr(sp + 0x1598) & 0xffffffffu) == owner;
    };
    if (a.date != date || a.hint != count || own_missing(from) || own_missing(to)) {
        BuildSectorAdj(country, &a);
        a.date = date;
        a.hint = count;
    }
    std::vector<std::pair<std::uint32_t, int>> queue;
    std::unordered_set<std::uint32_t> seen;
    queue.emplace_back(from, 0);
    seen.insert(from);
    int result = 0xffff;
    for (std::size_t q = 0; q < queue.size() && result == 0xffff; ++q) {
        const auto [s, d] = queue[q];
        if (limit > 0 && d >= limit) continue;
        const auto it = a.adj.find(s);
        if (it == a.adj.end()) continue;
        for (std::uint32_t nb : it->second) {
            if (!seen.insert(nb).second) continue;
            if (nb == to) {
                result = d + 1;
                break;
            }
            const std::uintptr_t sp = game::SystemFromId(nb);
            if (sp == 0 || static_cast<std::uint32_t>(SafeReadPtr(sp + 0x1598) & 0xffffffffu) != owner) continue;
            const int sec = static_cast<int>(SafeReadPtr(sp + 0x644) & 0xffffffffu);
            if (mode != SectorMode::kPrune && mode != SectorMode::kUi &&
                !(sec == sector_id || (mode == SectorMode::kAssign && sec == -1))) {
                continue;
            }
            queue.emplace_back(nb, d + 1);
        }
    }
    if (result == 0xffff) {
        // diagnostics (user report 2026-12-22: the capital sector lost every system but the capital, late game)
        static std::atomic<int> logs{0};
        if (logs.fetch_add(1, std::memory_order_relaxed) < 20) {
            game::Pos pf{}, pt{};
            const bool hf = game::SystemPositionById(from, &pf), ht = game::SystemPositionById(to, &pt);
            const long long dft = hf && ht ? static_cast<long long>(ISqrt(static_cast<std::uint64_t>((pf.x - pt.x) * (pf.x - pt.x) +
                                                                                           (pf.y - pt.y) * (pf.y - pt.y)))) /
                                                 types::kFixedOne
                                           : -1;
            const auto itf = a.adj.find(from);
            const std::uintptr_t ts = game::SystemFromId(to);
            FTL_LOG("sectors: NO ROUTE 0x%08x -> 0x%08x (mode %d, sector %d, limit %d): distance %lld, own systems %u (adj %zu), "
                    "from in list %d (%zu neighbours), to in list %d, to owner 0x%08x sector %d, visited %zu",
                    from, to, static_cast<int>(mode), sector_id, limit, dft, a.count, a.adj.size(), itf != a.adj.end() ? 1 : 0,
                    itf != a.adj.end() ? itf->second.size() : 0, a.adj.count(to) ? 1 : 0,
                    ts ? static_cast<unsigned>(SafeReadPtr(ts + 0x1598) & 0xffffffffu) : 0xffffffffu,
                    ts ? static_cast<int>(SafeReadPtr(ts + 0x644) & 0xffffffffu) : -2, seen.size());
        }
    }
    ReleaseSRWLockExclusive(&g_sector_adj_lock);
    return result;
}

// Answer for a warp / wormhole country, -1 = vanilla (hyperlane country).
int SectorJumpsOwn(std::uintptr_t country, std::uintptr_t from, std::uintptr_t to, SectorMode mode, int sector_id,
                   std::uint16_t* max_jumps) {
    if (country == 0 || !CountrySeesByDistance(country)) return -1;
    const auto owner = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const int limit = max_jumps ? static_cast<int>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(max_jumps)) & 0xffff) : 0;
    const int j = SectorBfs(country, owner, game::SystemId(from), game::SystemId(to), mode, sector_id, limit);
    if (j == 0xffff) g_sector_cut.fetch_add(1, std::memory_order_relaxed);
    return j;
}

std::uint16_t SectorAnswer(int j, std::uint16_t* out) {
    if (j == 0xffff && out != nullptr) *out = 0xffff;
    return static_cast<std::uint16_t>(j);
}

std::uint16_t __fastcall HookSectorPrune(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out, std::uintptr_t owner,
                                         std::uintptr_t sector, std::uint16_t* max_jumps) {
    const std::uintptr_t country = owner ? game::CountryFromId(static_cast<std::uint32_t>(SafeReadPtr(owner) & 0xffffffffu)) : 0;
    const std::uintptr_t sec = sector ? SafeReadPtr(sector) : 0;  // Sector*: id at + 8
    const int sid = sec ? static_cast<int>(SafeReadPtr(sec + 8) & 0xffffffffu) : -1;
    const int j = SectorJumpsOwn(country, from, to, SectorMode::kPrune, sid, max_jumps);
    if (j < 0) return g_orig_sector_prune(from, to, out, owner, sector, max_jumps);
    return SectorAnswer(j, out);
}

std::uint16_t __fastcall HookSectorAssign(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out, std::uintptr_t owner,
                                          std::uintptr_t sector, std::uint16_t* max_jumps) {
    const std::uintptr_t country = owner ? game::CountryFromId(static_cast<std::uint32_t>(SafeReadPtr(owner) & 0xffffffffu)) : 0;
    const std::uintptr_t sec = sector ? SafeReadPtr(sector) : 0;
    const int sid = sec ? static_cast<int>(SafeReadPtr(sec + 8) & 0xffffffffu) : -1;
    const int j = SectorJumpsOwn(country, from, to, SectorMode::kAssign, sid, max_jumps);
    if (j < 0) return g_orig_sector_assign(from, to, out, owner, sector, max_jumps);
    return SectorAnswer(j, out);
}

std::uint16_t __fastcall HookSectorCapital(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out, std::uintptr_t owner,
                                           std::uintptr_t sector, std::uint16_t* max_jumps) {
    const std::uintptr_t country = owner ? SafeReadPtr(owner) : 0;  // pointer to the country object
    const int sid = sector ? static_cast<int>(SafeReadPtr(sector) & 0xffffffffu) : -1;  // int* sector id (-1: new sector)
    const int j = SectorJumpsOwn(country, from, to, SectorMode::kCapital, sid, max_jumps);
    if (j < 0) return g_orig_sector_capital(from, to, out, owner, sector, max_jumps);
    return SectorAnswer(j, out);
}

// Fourth sector A* clone (0x141437df0): the sector editor window and the sector map (from, to,
// ushort* out, country**); no jump limit argument (the callers compare). Same distance answer.
using SectorUiAStarFn = std::uint16_t(__fastcall*)(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out, std::uintptr_t country_pp);
SectorUiAStarFn g_orig_sector_ui = nullptr;

std::uint16_t __fastcall HookSectorUi(std::uintptr_t from, std::uintptr_t to, std::uint16_t* out, std::uintptr_t country_pp) {
    const std::uintptr_t country = country_pp ? SafeReadPtr(country_pp) : 0;
    const int j = SectorJumpsOwn(country, from, to, SectorMode::kUi, -1, nullptr);
    if (j < 0) return g_orig_sector_ui(from, to, out, country_pp);
    return SectorAnswer(j, out);
}

std::uint16_t __fastcall HookJumpMatrix(std::uintptr_t m, std::uintptr_t a, std::uintptr_t b) {
    const auto ret = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
    if (ret == g_jm_ret1 || ret == g_jm_ret2) return 0;  // coarse filter before the capital A*: let the A* decide
    if (ret == g_jm_ret_threat && t_threat_country != 0) {
        // AI threat sort of a warp / wormhole country: jumps from its own path cache (else by distance)
        const int j = SectorJumpsByDistance(t_threat_country, a, b, nullptr, false);
        if (j >= 0) return static_cast<std::uint16_t>(j);
    }
    return g_orig_jump_matrix(m, a, b);
}

// ---- Outpost influence cost by distance for empires without hyperlanes ----
// OutpostCost (0x1407fe390): 75 + 75 x (jumps - 1), jumps = hyperlane jumps from the nearest own
// system (JumpsFromEmpire(country + 0x3360, system), 0x140bb5c30). For a country of
// FTL type warp / wormhole the call from OutpostCost answers ceil(distance to the nearest own system /
// 10 units) instead (at least 1). Only that call site (return address); integer math.
using JumpsFromEmpireFn = int(__fastcall*)(std::uintptr_t obj, std::uintptr_t system);
JumpsFromEmpireFn g_orig_jumps_from_empire = nullptr;
std::uintptr_t g_outpost_jumps_ret = 0;
std::uintptr_t g_claim_jumps_ret = 0;  // ClaimCost (0x1407feee0): 50 + 25 x (jumps - 1) + ..., same counter

int OutpostJumpsByDistance(std::uintptr_t country, std::uintptr_t system) {
    game::Pos t{};
    if (!game::SystemPositionById(game::SystemId(system), &t)) return -1;
    const auto cid = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    if (table == 0) return -1;
    const auto count = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    std::int64_t best = -1;
    for (std::uint32_t i = 0; i < count && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (sys == 0) continue;
        const std::uint32_t id = game::SystemId(sys);
        if (game::SystemOwnerId(id) != cid) continue;
        game::Pos p{};
        if (!game::SystemPositionById(id, &p)) continue;
        const std::int64_t dx = p.x - t.x, dy = p.y - t.y;
        const std::int64_t d2 = dx * dx + dy * dy;
        if (best < 0 || d2 < best) best = d2;
    }
    if (best < 0) return -1;  // no own system: the game's rule
    const auto d = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(best)));
    const std::int64_t step = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    std::int64_t jumps = (d + step - 1) / step;
    if (jumps < 1) jumps = 1;
    return static_cast<int>(jumps > 1000 ? 1000 : jumps);
}

// OUTPOST_STATION_ONE_JUMP (user request 2026-12-13): an outpost in a system where the country has a wormhole
// station costs as if it were one jump away (OutpostCost = EXPANSION_COST_BASE + EXPANSION_COST_DISTANCE x (jumps - 1)).
std::atomic<long long> g_outpost_station_jumps{0};

bool CountryHasStationIn(std::uint32_t country_id, std::uint32_t system_id) {
    EnsureStations();
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(system_id);
    if (it != g_st_by_system.end()) ids = it->second;
    ReleaseSRWLockShared(&g_st_lock);
    for (std::uint32_t id : ids) {
        const std::uintptr_t b = game::BypassFromId(id);
        if (b != 0 && StationOwnerId(b) == country_id) return true;
    }
    return false;
}

int __fastcall HookJumpsFromEmpire(std::uintptr_t obj, std::uintptr_t system) {
    const auto ret = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
    if (ret == g_outpost_jumps_ret && obj != 0 && system != 0 &&
        types::ModDefineFixed(types::ModDefine::kOutpostStationOneJump) > 0) {
        const auto cid = static_cast<std::uint32_t>(SafeReadPtr(obj - 0x3360 + 0x20) & 0xffffffffu);
        if (CountryHasStationIn(cid, game::SystemId(system))) {
            g_outpost_station_jumps.fetch_add(1, std::memory_order_relaxed);
            return 1;
        }
    }
    if ((ret == g_outpost_jumps_ret || (ret == g_claim_jumps_ret && g_claim_jumps_ret != 0)) && obj != 0 && system != 0) {
        const std::uintptr_t country = obj - 0x3360;
        // with the country's own path searches (anchors within NEIGHBOR_DISTANCE) the game counts the
        // jumps itself (cache C); the straight-distance answer only without them
        if (CountrySeesByDistance(country) && !g_country_ftl_paths.load(std::memory_order_relaxed)) {
            const int j = OutpostJumpsByDistance(country, system);
            if (j >= 0) return j;
        }
    }
    return g_orig_jumps_from_empire(obj, system);
}

// ---- Path caches of countries by distance for empires without hyperlanes ----
// Most "jumps / path length for a country" questions (AI expansion MAX_EXPANSION_DISTANCE, AI
// targets, science ship auto-exploring, branch office cost, border distance, scripted distance
// with use_bypasses, ...) go through four cache entries Country::PathCacheX(country, &out,
// system A, system B) (out: +0 path length x100000, +8 jumps u16; no path: -100000 / 0xFFFF).
// They walk hyperlanes and vanilla bypasses. For a warp / wormhole country (FTL type flag) the DLL
// answers the straight distance and ceil(distance / 10 units) jumps (as sectors), without the
// cache. Integer math: deterministic.
using PathCacheFn = std::uintptr_t(__fastcall*)(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b);
PathCacheFn g_orig_path_cache[4] = {};

// Cache of distance answers: they depend only on the two systems (and the hyperlane islands), not
// on the country. Direct-mapped, lock-free: an entry is {key, value, epoch}; a writer stores key 0,
// then value and epoch, then the key; a reader accepts the value only if the key matches before and
// after reading it and the epoch is current. Epoch = galaxy generation + hyperlane total (new game,
// load, hyperlane changes). A cached value equals a recomputed one: no effect on determinism.
constexpr std::size_t kDistCacheSize = 1u << 16;
struct DistCacheEntry {
    std::atomic<std::uint64_t> key{0};
    std::atomic<std::uint64_t> value{0};  // distance (units x100000) << 16 | jumps; jumps 0xFFFF = no path
    std::atomic<std::uint64_t> epoch{0};
};
DistCacheEntry g_dist_cache[kDistCacheSize];
std::atomic<long long> g_dist_cache_hits{0}, g_dist_cache_misses{0};

std::uint64_t DistCacheEpoch() {
    return (game::GalaxyGeneration() * 0x9E3779B97F4A7C15ULL) ^ static_cast<std::uint64_t>(g_lane_total.load(std::memory_order_relaxed)) ^ 1;
}

bool DistCacheGet(std::uint64_t key, std::uint64_t epoch, std::uint64_t* value) {
    DistCacheEntry& e = g_dist_cache[(key * 0x9E3779B97F4A7C15ULL) >> 48];
    if (e.key.load(std::memory_order_acquire) != key) return false;
    const std::uint64_t v = e.value.load(std::memory_order_acquire);
    const std::uint64_t ep = e.epoch.load(std::memory_order_acquire);
    if (e.key.load(std::memory_order_acquire) != key || ep != epoch) return false;
    *value = v;
    return true;
}

void DistCachePut(std::uint64_t key, std::uint64_t epoch, std::uint64_t value) {
    DistCacheEntry& e = g_dist_cache[(key * 0x9E3779B97F4A7C15ULL) >> 48];
    e.key.store(0, std::memory_order_release);
    e.value.store(value, std::memory_order_release);
    e.epoch.store(epoch, std::memory_order_release);
    e.key.store(key, std::memory_order_release);
}

bool SafeWritePath(std::uintptr_t out, std::int64_t d, std::uint16_t jumps) {
    __try {
        *reinterpret_cast<std::int64_t*>(out) = d;
        *reinterpret_cast<std::uint16_t*>(out + 8) = jumps;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeDistancePath(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    if (out == 0 || a == 0 || b == 0 || !CountrySeesByDistance(country)) return false;
    const std::uint32_t ida = game::SystemId(a), idb = game::SystemId(b);
    const std::uint64_t key = (static_cast<std::uint64_t>(ida < idb ? ida : idb) << 32 | (ida < idb ? idb : ida)) + 1;
    const std::uint64_t epoch = DistCacheEpoch();
    std::uint64_t cached = 0;
    if (DistCacheGet(key, epoch, &cached)) {
        g_dist_cache_hits.fetch_add(1, std::memory_order_relaxed);
        const auto jumps = static_cast<std::uint16_t>(cached & 0xffff);
        const std::int64_t d = jumps == 0xffff ? -types::kFixedOne : static_cast<std::int64_t>(cached >> 16);
        return SafeWritePath(out, d, jumps);
    }
    g_dist_cache_misses.fetch_add(1, std::memory_order_relaxed);
    game::Pos pa{}, pb{};
    if (!game::SystemPositionById(game::SystemId(a), &pa) || !game::SystemPositionById(game::SystemId(b), &pb)) return false;
    // different hyperlane islands (L-cluster, sealed pockets): no path, as for warp flights
    AcquireSRWLockShared(&g_nb_lock);
    const bool same = SameIslandLocked(IslandOfLocked(game::SystemId(a)), IslandOfLocked(game::SystemId(b)));
    ReleaseSRWLockShared(&g_nb_lock);
    if (!same) {
        DistCachePut(key, epoch, 0xffff);
        return SafeWritePath(out, -types::kFixedOne, 0xffff);
    }
    const std::int64_t dx = pa.x - pb.x, dy = pa.y - pb.y;
    const auto d = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
    const std::int64_t step = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    std::int64_t jumps = d == 0 ? 0 : (d + step - 1) / step;
    if (jumps > 0xfffe) jumps = 0xfffe;
    DistCachePut(key, epoch, static_cast<std::uint64_t>(d) << 16 | static_cast<std::uint64_t>(jumps));
    if (!SafeWritePath(out, d, static_cast<std::uint16_t>(jumps))) return false;
    return true;
}

// Country path caches of the other countries (hyperspace): the game's own search, with the
// country as the context of the bypass exit filter (no fleet there: see HookBuildBypassExits).
bool CountryHeurBegin(std::uintptr_t country, std::uintptr_t a, std::uintptr_t b);
constexpr bool kCountryHeuristic = false;
std::uintptr_t PathCacheVanilla(int n, std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b,
                                bool ftl = false) {
    const CountryCtx saved = t_country_ctx;
    t_country_ctx = MakeCountryCtx(country);
    t_country_ctx.ftl = ftl;
    const CountryHeur saved_h = t_cheur;
    t_cheur.on = false;
    // off (2026-12-14): no gain measured - the teleport set of country searches (relays, gates, stations) is so dense
    // that the estimate is near 0, and the bookkeeping made the searches slower; kept for a later rework
    if (kCountryHeuristic && n == 0 && g_orig_dijkstra_expand != nullptr) CountryHeurBegin(country, a, b);
    const std::uintptr_t r = g_orig_path_cache[n](country, out, a, b);
    t_cheur = saved_h;
    t_country_ctx = saved;
    return r;
}

// No path for a warp / wormhole country's own search (no anchor chain within NEIGHBOR_DISTANCE): the
// straight distance and ceil(distance / NEIGHBOR_DISTANCE) jumps, so that the callers do not fall back
// to the hyperlane jump matrix; different hyperlane islands stay "no path".
// (A found path keeps the game's answer: jumps, and in cache A the length, where an anchor edge costs like a
// hyperlane of the same length - HookStepTime.)
void SafeCountryFtlFallback(std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    if ((SafeReadPtr(out + 8) & 0xffff) != 0xffff) return;  // a path was found
    game::Pos pa{}, pb{};
    if (!game::SystemPositionById(game::SystemId(a), &pa) || !game::SystemPositionById(game::SystemId(b), &pb)) return;
    AcquireSRWLockShared(&g_nb_lock);
    const bool same = SameIslandLocked(IslandOfLocked(game::SystemId(a)), IslandOfLocked(game::SystemId(b)));
    ReleaseSRWLockShared(&g_nb_lock);
    if (!same) return;
    const std::int64_t dx = pa.x - pb.x, dy = pa.y - pb.y;
    const auto d = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(dx * dx) + static_cast<std::uint64_t>(dy * dy)));
    std::int64_t step = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    if (step <= 0) step = 60 * types::kFixedOne;
    std::int64_t jumps = d == 0 ? 0 : (d + step - 1) / step;
    if (jumps > 0xfffe) jumps = 0xfffe;
    SafeWritePath(out, d, static_cast<std::uint16_t>(jumps));
}

// A warp / wormhole country: the vanilla search over its own edges (see CountryCtx::ftl) when the
// edge filters are hooked, else the straight-distance answer.
std::uintptr_t PathCacheFor(int n, std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    if (out != 0 && a != 0 && b != 0 && CountrySeesByDistance(country)) {
        if (g_country_ftl_paths.load(std::memory_order_relaxed)) {
            const std::uintptr_t r = PathCacheVanilla(n, country, out, a, b, true);
            SafeCountryFtlFallback(out, a, b);
            return r;
        }
        if (SafeDistancePath(country, out, a, b)) return out;
    }
    return PathCacheVanilla(n, country, out, a, b);
}

// Path of a warp / wormhole country for the DLL's own answers (script distance, AI claims, closest_system):
// its own path cache n (0 = A by length, 3 = C by jumps) when the country path searches are on, else the
// straight-distance path. out: +0 length, +8 jumps (0xffff = no path). False if the country is not one.
std::int64_t SafeSystemDistance2(std::uintptr_t a, std::uintptr_t b);  // squared distance (-1 unknown), below

bool CountryPath(int n, std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    if (out == 0 || a == 0 || b == 0 || !CountrySeesByDistance(country)) return false;
    if (g_country_ftl_paths.load(std::memory_order_relaxed)) {
        PathCacheFor(n, country, out, a, b);
        return true;
    }
    return SafeDistancePath(country, out, a, b);
}

// ---- Searches without a fleet outside the dispatcher (the author's research notes "Поиски без флота вне диспетчера") ----
// A) 0x140fc70c0: nearest system with fleets for a scripted fleet action (scripted_fleet_actions, target fleet; called
//    from 0x140fc1970 = vtable 0x1425d4010 slot +0x38 with the fleet in RDX). Hooked like the home searches: the
//    fleet's PathParams and rules.
// B) 0x14148b1d0: expansion planner window - nearest shipyard to the planet (no fleet; the player's country): the
//    country's own edges (as its path caches).
using Pass8Fn = std::uintptr_t(__fastcall*)(std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t, std::uintptr_t,
                                            std::uintptr_t, std::uintptr_t, std::uintptr_t);
Pass8Fn g_orig_script_target = nullptr, g_orig_script_nearest = nullptr, g_orig_planner_nearest = nullptr;
thread_local std::uintptr_t t_script_fleet = 0;
std::atomic<long long> g_script_searches{0}, g_planner_searches{0};

std::uintptr_t __fastcall HookScriptTarget(std::uintptr_t a1, std::uintptr_t fleet, std::uintptr_t a3, std::uintptr_t a4,
                                           std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7, std::uintptr_t a8) {
    const std::uintptr_t saved = t_script_fleet;
    t_script_fleet = fleet;
    const std::uintptr_t r = g_orig_script_target(a1, fleet, a3, a4, a5, a6, a7, a8);
    t_script_fleet = saved;
    return r;
}

std::uintptr_t __fastcall HookScriptNearest(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t a4,
                                            std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7, std::uintptr_t a8) {
    const std::uintptr_t fleet = t_script_fleet;
    if (fleet == 0 || !IsFleetObject(fleet) || g_orig_params_init == nullptr) {
        return g_orig_script_nearest(a1, a2, a3, a4, a5, a6, a7, a8);
    }
    alignas(16) std::uintptr_t params[64] = {};
    HookPathParamsInit(params, fleet);  // sets t_last (the fleet's rules)
    const Active saved = t_active;
    const std::uintptr_t saved_params = t_search_params;
    const bool match = t_last.fleet == fleet;
    if (match && t_last.rules.ftl != Ftl::kHyper) SafeForbidHyperlanes(reinterpret_cast<std::uintptr_t>(params));
    t_active = {match, t_last.rules};
    t_search_params = match ? reinterpret_cast<std::uintptr_t>(params) : 0;
    g_script_searches.fetch_add(1, std::memory_order_relaxed);
    const std::uintptr_t r = g_orig_script_nearest(a1, a2, a3, a4, a5, a6, a7, a8);
    t_search_params = saved_params;
    t_active = saved;
    return r;
}

std::uint32_t SafePlayerCountryId();

std::uintptr_t __fastcall HookPlannerNearest(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t a4,
                                             std::uintptr_t a5, std::uintptr_t a6, std::uintptr_t a7, std::uintptr_t a8) {
    const std::uint32_t pid = SafePlayerCountryId();
    const std::uintptr_t country = pid != 0xffffffffu ? game::CountryFromId(pid) : 0;
    if (country == 0) return g_orig_planner_nearest(a1, a2, a3, a4, a5, a6, a7, a8);
    const CountryCtx saved = t_country_ctx;
    t_country_ctx = MakeCountryCtx(country);
    t_country_ctx.ftl = CountrySeesByDistance(country) && g_country_ftl_paths.load(std::memory_order_relaxed);
    g_planner_searches.fetch_add(1, std::memory_order_relaxed);
    const std::uintptr_t r = g_orig_planner_nearest(a1, a2, a3, a4, a5, a6, a7, a8);
    t_country_ctx = saved;
    return r;
}

// ---- Prethoryn Scourge invasion planning by warp jumps (user decision 2026-12-19) ----
// The swarm AI target generator 0x140d53240 asks SystemsWithinJumps 0x140d34ec0(set, country, depth =
// SWARM_INVASION_PLANNING_DEPTH, mode 2) - a BFS over hyperlanes only (ForEachNeighbour mode 2). The swarm flies by warp
// (SWARM_WARP_DRIVE): after the game's answer the systems within `depth` warp jumps (its fleets' largest warp range, warp anchors)
// of the swarm's own systems are added to the set (game insert 0x140c28d00, FNV-1a of the pointer), own systems not.
using SystemsWithinJumpsFn = std::uintptr_t(__fastcall*)(std::uintptr_t set, std::uintptr_t country, int depth, int mode);
SystemsWithinJumpsFn g_orig_within_jumps = nullptr;
std::uintptr_t g_swarm_plan_ret = 0;
using SysSetInsertFn = void*(__fastcall*)(std::uintptr_t set, void* out, std::uint32_t hash, const std::uintptr_t* key);
SysSetInsertFn g_sys_set_insert = nullptr;
std::atomic<long long> g_swarm_plans{0}, g_swarm_added{0};

// Largest warp range among the country's warp fleets (the drive range comes from ship modifiers, not script fields).
std::int64_t CountryFleetWarpRange(std::uint32_t cid) {
    std::int64_t r = 0;
    const std::uintptr_t table = game::FleetTableVar();
    const std::uint32_t slots = game::TableSlots(table);
    for (std::uint32_t i = 0; i < slots; ++i) {
        const std::uintptr_t fleet = game::TableSlot(table, i);
        if (fleet == 0 || !IsFleetObject(fleet) || game::FleetOwnerId(fleet) != cid) continue;
        const types::FleetFtlInfo fi = types::FleetFtl(fleet);
        if (fi.type == Ftl::kWarp && fi.warp_range > r) r = fi.warp_range;
    }
    return r;
}

bool SafeSysSetInsert(std::uintptr_t set, std::uintptr_t sys) {
    __try {
        std::uint32_t h = 0x811c9dc5u;
        for (int i = 0; i < 8; ++i) {
            h ^= static_cast<std::uint8_t>(sys >> (8 * i));
            h *= 0x1000193u;
        }
        alignas(16) unsigned char out[32] = {};
        g_sys_set_insert(set, out, h, &sys);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::uintptr_t __fastcall HookSystemsWithinJumps(std::uintptr_t set, std::uintptr_t country, int depth, int mode) {
    const std::uintptr_t r = g_orig_within_jumps(set, country, depth, mode);
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) != g_swarm_plan_ret || g_swarm_plan_ret == 0 || set == 0 ||
        country == 0 || depth <= 0 || g_sys_set_insert == nullptr) {
        return r;
    }
    const auto cid = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const std::int64_t range = CountryFleetWarpRange(cid);
    if (range <= 0) {
        static std::atomic<int> logs{0};
        if (logs.fetch_add(1, std::memory_order_relaxed) < 3) {
            FTL_LOG("swarm invasion planning: country 0x%08x has no warp fleets - hyperlanes only", cid);
        }
        return r;
    }
    std::unordered_set<std::uint32_t> seen;
    std::vector<std::uint32_t> front;
    ForEachSystem([&](std::uintptr_t s) {
        const std::uint32_t id = game::SystemId(s);
        if (game::SystemOwnerId(id) == cid && seen.insert(id).second) front.push_back(id);
    });
    const std::int64_t r2 = range * range;
    long long added = 0;
    for (int d = 0; d < depth && !front.empty(); ++d) {
        std::vector<std::uint32_t> next;
        for (std::uint32_t sid : front) {
            const std::uintptr_t a = AnchorOfSystem(sid);
            if (a == 0) continue;
            std::vector<std::uint32_t> ids;
            WithNeighborList(game::BypassType(a), static_cast<std::uint32_t>(SafeReadPtr(a + 8) & 0xffffffffu),
                             [&](const NeighborList& l) {
                                 for (std::size_t k = 0; k < l.ids.size(); ++k) {
                                     if (l.d2[k] <= r2) ids.push_back(l.ids[k]);
                                 }
                             });
            for (std::uint32_t bid : ids) {
                const std::uintptr_t b = game::BypassFromId(bid);
                const std::uint32_t ns = b ? game::BypassSystemId(b) : 0xffffffffu;
                if (ns == 0xffffffffu || !seen.insert(ns).second) continue;
                next.push_back(ns);
                const std::uintptr_t sys = game::SystemFromId(ns);
                if (sys != 0 && SafeSysSetInsert(set, sys)) ++added;
            }
        }
        front.swap(next);
    }
    g_swarm_plans.fetch_add(1, std::memory_order_relaxed);
    g_swarm_added.fetch_add(added, std::memory_order_relaxed);
    if (g_swarm_plans.load(std::memory_order_relaxed) <= 3) {
        FTL_LOG("swarm invasion planning: country 0x%08x, depth %d, warp range %lld: %lld systems added by warp jumps", cid,
                depth, static_cast<long long>(range / types::kFixedOne), added);
    }
    return r;
}

std::uintptr_t __fastcall HookPathCache0(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    return PathCacheFor(0, country, out, a, b);
}
std::uintptr_t __fastcall HookPathCache1(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    return PathCacheFor(1, country, out, a, b);
}
std::uintptr_t __fastcall HookPathCache2(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    return PathCacheFor(2, country, out, a, b);
}
std::uintptr_t __fastcall HookPathCache3(std::uintptr_t country, std::uintptr_t out, std::uintptr_t a, std::uintptr_t b) {
    return PathCacheFor(3, country, out, a, b);
}

// ---- Edge filters of the country path searches (A/B 0x14084a3e0, B2 0x14084a560, C 0x14084a700) ----
// filter(node, system, edge, ctx) -> 1 = skip the edge. Edges below the node system's hyperlane count are
// hyperlanes (always allowed by the game). A warp / wormhole country's own search (t_country_ctx.ftl) gets
// no hyperlanes; bypass edges (exits already filtered: vanilla + near anchors) stay with the game's check.
using EdgeFilterFn = char(__fastcall*)(std::uintptr_t node, std::uintptr_t system, int edge, std::uintptr_t ctx);
EdgeFilterFn g_orig_edge_filter[3] = {};
std::atomic<long long> g_hyperlanes_refused{0};

char SafeHyperlaneEdge(std::uintptr_t node, int edge) {
    __try {
        const std::uintptr_t sys = *reinterpret_cast<const std::uintptr_t*>(node);
        return sys != 0 && edge < *reinterpret_cast<const int*>(sys + 0x65c) ? 1 : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

char EdgeFilterFor(int n, std::uintptr_t node, std::uintptr_t system, int edge, std::uintptr_t ctx) {
    if (t_country_ctx.on && t_country_ctx.ftl && SafeHyperlaneEdge(node, edge)) {
        g_hyperlanes_refused.fetch_add(1, std::memory_order_relaxed);
        return 1;
    }
    return g_orig_edge_filter[n](node, system, edge, ctx);
}
char __fastcall HookEdgeFilterAB(std::uintptr_t node, std::uintptr_t system, int edge, std::uintptr_t ctx) {
    return EdgeFilterFor(0, node, system, edge, ctx);
}
char __fastcall HookEdgeFilterB2(std::uintptr_t node, std::uintptr_t system, int edge, std::uintptr_t ctx) {
    return EdgeFilterFor(1, node, system, edge, ctx);
}
char __fastcall HookEdgeFilterC(std::uintptr_t node, std::uintptr_t system, int edge, std::uintptr_t ctx) {
    return EdgeFilterFor(2, node, system, edge, ctx);
}


// ---- Script trigger distance = { max_jumps / max_distance } for empires without hyperlanes ----
// The trigger (0x141b16780) asks Country::GetJumps(country, B, A, alt) for min_jumps / max_jumps
// and PathDistance(&out, country, B, A) for max_distance between systems; with use_bypasses = no
// the country is the dummy one (pure hyperlane matrix). From these two call sites only (return
// addresses), if the owner of one of the two systems is a warp / wormhole country, the answer comes from
// that owner's own path caches (C jumps, A length; anchors within NEIGHBOR_DISTANCE; 2026-12-06).
using GetJumpsFn = std::uint16_t(__fastcall*)(std::uintptr_t country, std::uintptr_t a, std::uintptr_t b, int alt);
using PathDistanceFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t country, std::uintptr_t a, std::uintptr_t b);
GetJumpsFn g_orig_get_jumps = nullptr;
PathDistanceFn g_orig_path_distance = nullptr;
std::uintptr_t g_trig_jumps_ret = 0, g_trig_dist_ret = 0;

// A real country object (not the dummy one the trigger passes with use_bypasses = no).
bool IsRealCountry(std::uintptr_t c) {
    if (c == 0) return false;
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(c + 0x20) & 0xffffffffu);
    return game::CountryFromId(id) == c;
}

// The country deciding: a real given country (use_bypasses = yes), else the distance country
// owning system a or b (0 if none).
std::uintptr_t DistanceOwnerOf(std::uintptr_t given, std::uintptr_t a, std::uintptr_t b) {
    if (IsRealCountry(given)) return CountrySeesByDistance(given) ? given : 0;
    for (std::uintptr_t s2 : {a, b}) {
        if (s2 == 0) continue;
        const std::uint32_t owner = game::SystemOwnerId(game::SystemId(s2));
        if (owner == 0xffffffffu) continue;
        const std::uintptr_t c = game::CountryFromId(owner);
        if (c != 0 && CountrySeesByDistance(c)) return c;
    }
    return 0;
}

std::uint16_t __fastcall HookGetJumps(std::uintptr_t country, std::uintptr_t a, std::uintptr_t b, int alt) {
    if (t_ai_jump_fleet != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_ai_jump_ret) {
        const std::uint16_t j = g_orig_get_jumps(country, a, b, alt);
        if (AiRouteBlockedByInhibitor(t_ai_jump_fleet)) {
            const long long n = g_ai_jump_forced.fetch_add(1, std::memory_order_relaxed);
            return 0x7fff;
        }
        return j;
    }
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_trig_jumps_ret && a != 0 && b != 0) {
        const std::uintptr_t owner = DistanceOwnerOf(country, a, b);
        unsigned char out[16] = {};
        if (owner != 0 && CountryPath(3, owner, reinterpret_cast<std::uintptr_t>(out), a, b)) {
            std::uint16_t j = 0;
            std::memcpy(&j, out + 8, 2);
            return j;
        }
    }
    return g_orig_get_jumps(country, a, b, alt);
}

std::int64_t* __fastcall HookPathDistance(std::int64_t* out, std::uintptr_t country, std::uintptr_t a, std::uintptr_t b) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_trig_dist_ret && out != nullptr && a != 0 && b != 0) {
        const std::uintptr_t owner = DistanceOwnerOf(country, a, b);
        unsigned char tmp[16] = {};
        if (owner != 0 && CountryPath(0, owner, reinterpret_cast<std::uintptr_t>(tmp), a, b)) {
            std::memcpy(out, tmp, 8);
            return out;
        }
    }
    return g_orig_path_distance(out, country, a, b);
}

// ---- AI claims by distance for empires without hyperlanes ----
// AiClaims::Collect(ctx, system, depth) (0x140c8afd0) walks hyperlanes / known bypasses from each
// own system (depth 0) and lists foreign-owned systems at depth 1 .. limit-1 (MAX_CLAIM_DISTANCE 4,
// subjects 2). ctx: +0 int limit, +8 Country*, +0x10 vector<System*>* (data +8, capacity +0x10,
// count +0x14; preallocated for all systems), +0x18 {byte* visited, size}. For a warp / wormhole
// country the root call lists the foreign-owned systems within limit - 1 jumps of its own path cache C
// (anchors within NEIGHBOR_DISTANCE; without the country path searches (limit - 1) x 10 units on the
// same hyperlane island) instead (deterministic: systems in slot order, integer math).
using AiClaimsFn = void(__fastcall*)(std::uintptr_t ctx, std::uintptr_t system, int depth);
AiClaimsFn g_orig_ai_claims = nullptr;

bool SafeAiClaimsByDistance(std::uintptr_t ctx, std::uintptr_t root) {
    __try {
        const int limit = *reinterpret_cast<const int*>(ctx);
        const std::uintptr_t country = *reinterpret_cast<const std::uintptr_t*>(ctx + 8);
        const std::uintptr_t vec = *reinterpret_cast<const std::uintptr_t*>(ctx + 0x10);
        if (country == 0 || vec == 0 || limit < 1 || !CountrySeesByDistance(country)) return false;
        const auto cid = *reinterpret_cast<const std::uint32_t*>(country + 0x20);
        // mark the root visited like the game
        const std::uintptr_t vis = *reinterpret_cast<const std::uintptr_t*>(ctx + 0x18);
        const std::uint32_t root_slot = game::SystemId(root) & 0xffffffu;
        if (vis != 0) {
            auto* bytes = *reinterpret_cast<std::uint8_t* const*>(vis);
            const int size = *reinterpret_cast<const int*>(vis + 8);
            if (bytes != nullptr && static_cast<int>(root_slot) < size) bytes[root_slot] = 1;
        }
        auto** data = *reinterpret_cast<std::uintptr_t** const*>(vec + 8);
        const int cap = *reinterpret_cast<const int*>(vec + 0x10);
        int* count = reinterpret_cast<int*>(vec + 0x14);
        if (data == nullptr) return true;
        const bool own_paths = g_country_ftl_paths.load(std::memory_order_relaxed);
        // own paths: a jump is at most NEIGHBOR_DISTANCE (anchors), so farther systems are skipped before the search
        const std::int64_t r = static_cast<std::int64_t>(limit - 1) * types::ModDefineFixed(types::ModDefine::kNeighborDistance);
        if (r <= 0) return true;
        const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
        const auto n = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
        const std::uintptr_t entries = SafeReadPtr(table + 0x18);
        int added = 0;
        for (std::uint32_t i = 0; i < n && entries != 0; ++i) {
            const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (sys == 0 || sys == root) continue;
            const std::uint32_t owner = game::SystemOwnerId(game::SystemId(sys));
            if (owner == 0xffffffffu || owner == cid) continue;
            if (own_paths) {
                const std::int64_t d2 = SafeSystemDistance2(root, sys);
                if (d2 < 0 || d2 > r * r) continue;
                const int j = CountryPathJumps(country, root, sys);
                if (j < 0 || j == 0xffff || j > limit - 1) continue;
            } else {
                unsigned char out[16] = {};
                if (!SafeDistancePath(country, reinterpret_cast<std::uintptr_t>(out), root, sys)) continue;
                std::int64_t d = 0;
                std::memcpy(&d, out, 8);
                if (d < 0 || d > r) continue;  // other island / too far
            }
            bool dup = false;
            for (int k = 0; k < *count; ++k) {
                if (reinterpret_cast<std::uintptr_t>(data[k]) == sys) {
                    dup = true;
                    break;
                }
            }
            if (dup || *count >= cap) continue;
            data[(*count)++] = reinterpret_cast<std::uintptr_t*>(sys);
            ++added;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void __fastcall HookAiClaims(std::uintptr_t ctx, std::uintptr_t system, int depth) {
    if (depth == 0 && ctx != 0 && system != 0 && SafeAiClaimsByDistance(ctx, system)) return;
    g_orig_ai_claims(ctx, system, depth);
}

// ---- AI vulnerable planets by distance for empires without hyperlanes ----
// AI::UpdateVulnerablePlanets (0x140cded20): seeds = own systems "own or adjacent" to a hostile
// country's territory (Territory::IsOwnOrAdjacent(other + 0x3360, system, ...), 0x140bb4f40), then
// for each seed the walker (0x140cdf270(ai, system, visited, depth 3, out)) goes up to 3 steps
// over hyperlanes through own systems; an own system with planets puts its planets into out and
// stops the walk there. For a warp / wormhole AI country (user decisions): adjacent = the hostile
// country owns the system or one of its one-jump systems (NearSystemIds: within NEIGHBOR_DISTANCE on the
// same island + hyperlane neighbours, 2026-12-06); the walker's neighbours = own one-jump systems. Vectors are filled with the game's own insert
// (0x140297c80); systems in slot order, integer math: deterministic.
using IsOwnOrAdjacentFn = bool(__fastcall*)(std::uintptr_t terr, std::uintptr_t system, std::uintptr_t a, std::uintptr_t b);
using VulnWalkFn = void(__fastcall*)(std::uintptr_t ai, std::uintptr_t system, std::uintptr_t visited, int depth, std::uintptr_t out);
using AiCountryFn = std::uintptr_t(__fastcall*)(std::uintptr_t ai);
using PtrVecInsertFn = std::uintptr_t(__fastcall*)(std::uintptr_t vec, int index, std::uintptr_t* elem);
IsOwnOrAdjacentFn g_orig_own_or_adjacent = nullptr;
VulnWalkFn g_orig_vuln_walk = nullptr;
AiCountryFn g_ai_country = nullptr;
PtrVecInsertFn g_ptrvec_insert = nullptr;
std::uintptr_t g_adjacent_seed_ret = 0;
std::uintptr_t g_planet_table_var = 0;
std::vector<std::uint32_t> NearSystemIds(std::uint32_t sid);  // one-jump systems (below, AI interior)

std::int64_t SafeSystemDistance2(std::uintptr_t a, std::uintptr_t b) {
    game::Pos pa{}, pb{};
    if (!game::SystemPositionById(game::SystemId(a), &pa) || !game::SystemPositionById(game::SystemId(b), &pb)) return -1;
    const std::int64_t dx = pa.x - pb.x, dy = pa.y - pb.y;
    return dx * dx + dy * dy;
}

// One-jump systems of `center` (NearSystemIds) owned by `owner`.
std::vector<std::uintptr_t> OwnedNearSystems(std::uintptr_t center, std::uint32_t owner) {
    std::vector<std::uintptr_t> out;
    for (std::uint32_t id : NearSystemIds(game::SystemId(center))) {
        if (game::SystemOwnerId(id) != owner) continue;
        const std::uintptr_t sys = game::SystemFromId(id);
        if (sys != 0 && sys != center) out.push_back(sys);
    }
    return out;
}


// ---- Country neighbours by distance (warp / wormhole) ----
// Systems of a country: country + 0x3388 (system ids), count + 0x3394.
std::vector<game::Pos> CountrySystemPositions(std::uintptr_t country) {
    std::vector<game::Pos> out;
    const int n = static_cast<int>(SafeReadPtr(country + 0x3394) & 0xffffffffu);
    const std::uintptr_t ids = SafeReadPtr(country + 0x3388);
    for (int i = 0; i < n && i < 4096 && ids != 0; ++i) {
        game::Pos p{};
        if (game::SystemPositionById(static_cast<std::uint32_t>(SafeReadPtr(ids + static_cast<std::uintptr_t>(i) * 4) & 0xffffffffu), &p)) {
            out.push_back(p);
        }
    }
    return out;
}

bool PosNearAny(const game::Pos& p, const std::vector<game::Pos>& list, std::int64_t r) {
    for (const game::Pos& q : list) {
        const std::int64_t dx = p.x - q.x, dy = p.y - q.y;
        if (dx * dx + dy * dy <= r * r) return true;
    }
    return false;
}

thread_local bool t_is_neighbor_of = false;  // inside the trigger is_neighbor_of (non-country scopes)
thread_local bool t_in_borders = false;      // inside Territory::Borders (the neighbour rule)
std::atomic<long long> g_neighbor_by_distance{0};  // our links counted (within NEIGHBOR_DISTANCE)
bool __fastcall HookKnowsBypass(std::uintptr_t country, std::uintptr_t bypass);

// The neighbour rule for every country (user decision 2026-12-06): Territory::IsOwnOrAdjacent as in
// vanilla - the system is the country's, has a hyperlane into a system of the country, or holds an
// active bypass the country knows linked into a system of the country - but a link of our FTL
// bypasses (warp anchors, wormhole stations, own-range warp types, gate links; up to 130 units)
// counts only if the two systems are within NFTLOverhaul.NEIGHBOR_DISTANCE. No other distance rule.
bool SafeOwnOrAdjacentUnified(std::uintptr_t terr, std::uintptr_t system) {
    __try {
        const std::uintptr_t country = *reinterpret_cast<const std::uintptr_t*>(terr);
        if (country == 0) return false;
        const auto a_id = *reinterpret_cast<const std::uint32_t*>(country + 0x20);
        const std::uint32_t sid = game::SystemId(system);
        if (game::SystemOwnerId(sid) == a_id) return true;
        const int nl = *reinterpret_cast<const int*>(system + 0x65c);
        const std::uintptr_t lanes = *reinterpret_cast<const std::uintptr_t*>(system + 0x650);
        for (int k = 0; k < nl && k < 4096 && lanes != 0; ++k) {
            const auto nb = *reinterpret_cast<const std::uint32_t*>(lanes + static_cast<std::uintptr_t>(k) * 0x20 + 8);
            if (game::SystemOwnerId(nb) == a_id) return true;
        }
        const int nbp = *reinterpret_cast<const int*>(system + 0x67c);
        const auto* bps = *reinterpret_cast<const std::uint32_t* const*>(system + 0x670);
        game::Pos ps{};
        bool have_ps = false;
        const std::int64_t r = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
        for (int k = 0; k < nbp && k < 1024 && bps != nullptr; ++k) {
            const std::uintptr_t bp = game::BypassFromId(bps[k]);
            if (bp == 0 || !SafeBypassActive(bp) || !HookKnowsBypass(country, bp)) continue;
            const bool ours = types::ClassifyBypassType(game::BypassType(bp)) != types::BypassClass::kVanilla;
            const int nc = *reinterpret_cast<const int*>(bp + 0x4c);  // active links
            const auto* links = *reinterpret_cast<const std::uint32_t* const*>(bp + 0x40);
            for (int c = 0; c < nc && c < 1024 && links != nullptr; ++c) {
                const std::uintptr_t end = game::BypassFromId(links[c]);
                if (end == 0) continue;
                const std::uint32_t es = game::BypassSystemId(end);
                if (game::SystemOwnerId(es) != a_id) continue;
                const bool end_ours = types::ClassifyBypassType(game::BypassType(end)) != types::BypassClass::kVanilla;
                if (!ours && !end_ours) return true;  // vanilla bypass link (gateway, L-gate, natural wormhole...)
                if (!have_ps) have_ps = game::SystemPositionById(sid, &ps);
                game::Pos pe{};
                if (!have_ps || !game::SystemPositionById(es, &pe)) continue;
                const std::int64_t dx = ps.x - pe.x, dy = ps.y - pe.y;
                if (dx * dx + dy * dy <= r * r) {
                    g_neighbor_by_distance.fetch_add(1, std::memory_order_relaxed);
                    return true;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

// ---- distance_to_empire (type = hyperlane): Territory::PathDistanceTo (4.6.2 0x140bbb670(terr, system, use_bypasses)) ----
// 0 if the system is "own or adjacent" (its IsOwnOrAdjacent call: the unified neighbour rule above, user decision
// 2026-12-06 - so the hidden anchor links up to 150 units no longer make everything around a country adjacent);
// else the shortest path from the country's systems: with use_bypasses its path cache A (our paths for warp /
// wormhole countries), without it the hyperlane length matrix - for a warp / wormhole country the DLL makes it
// use_bypasses (its own paths, as the trigger distance). Hyperspace countries keep the vanilla matrix.
using PathDistanceToFn = int(__fastcall*)(std::uintptr_t terr, std::uintptr_t system, char use_bypasses);
PathDistanceToFn g_orig_path_distance_to = nullptr;
std::uintptr_t g_pathdist_adj_ret = 0;  // return address of its IsOwnOrAdjacent call
std::atomic<long long> g_pathdist_calls{0}, g_pathdist_own_paths{0};
bool CountrySeesByDistance(std::uintptr_t country);

int __fastcall HookPathDistanceTo(std::uintptr_t terr, std::uintptr_t system, char use_bypasses) {
    g_pathdist_calls.fetch_add(1, std::memory_order_relaxed);
    if (!use_bypasses && terr != 0) {
        const std::uintptr_t country = SafeReadPtr(terr);
        if (country != 0 && CountrySeesByDistance(country)) {
            use_bypasses = 1;
            g_pathdist_own_paths.fetch_add(1, std::memory_order_relaxed);
        }
    }
    return g_orig_path_distance_to(terr, system, use_bypasses);
}

bool __fastcall HookOwnOrAdjacent(std::uintptr_t terr, std::uintptr_t system, std::uintptr_t a, std::uintptr_t b) {
    if (g_pathdist_adj_ret != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_pathdist_adj_ret && terr != 0 &&
        system != 0) {
        return SafeOwnOrAdjacentUnified(terr, system);  // distance_to_empire: the unified neighbour rule
    }
    if ((t_is_neighbor_of || t_in_borders) && terr != 0 && system != 0) {
        // the neighbour rule (Territory::Borders) and is_neighbor_of from a planet / system / fleet scope
        return SafeOwnOrAdjacentUnified(terr, system);
    }
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_adjacent_seed_ret && terr != 0 && system != 0) {
        const std::uint32_t ai_owner = game::SystemOwnerId(game::SystemId(system));
        const std::uintptr_t ai_country = ai_owner == 0xffffffffu ? 0 : game::CountryFromId(ai_owner);
        if (ai_country != 0 && CountrySeesByDistance(ai_country)) {
            const auto other = static_cast<std::uint32_t>(SafeReadPtr(terr - 0x3360 + 0x20) & 0xffffffffu);
            if (ai_owner == other) return true;
            return !OwnedNearSystems(system, other).empty();
        }
    }
    return g_orig_own_or_adjacent(terr, system, a, b);
}

bool PtrVecContains(std::uintptr_t vec, std::uintptr_t p) {
    const auto* data = reinterpret_cast<const std::uintptr_t*>(SafeReadPtr(vec + 8));
    const int n = static_cast<int>(SafeReadPtr(vec + 0x14) & 0xffffffffu);
    for (int i = 0; i < n && data != nullptr; ++i) {
        if (data[i] == p) return true;
    }
    return false;
}

void PtrVecAppend(std::uintptr_t vec, std::uintptr_t p) {
    std::uintptr_t e = p;
    g_ptrvec_insert(vec, static_cast<int>(SafeReadPtr(vec + 0x14) & 0xffffffffu), &e);
}

std::uintptr_t PlanetFromId(std::uint32_t id) {
    const std::uintptr_t table = SafeReadPtr(g_planet_table_var);
    if (table == 0) return 0;
    const std::uint32_t slot = id & 0xffffffu;
    if (slot >= static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu)) return 0;
    const std::uintptr_t p = SafeReadPtr(SafeReadPtr(table + 0x18) + static_cast<std::uintptr_t>(slot) * 0x10 + 8);
    return p != 0 && (SafeReadPtr(p + 0x10) & 0xffffffffu) == id ? p : 0;
}

void VulnWalkByDistance(std::uint32_t cid, std::uintptr_t system, std::uintptr_t visited, int depth, std::uintptr_t out) {
    if (depth == 0) return;
    for (std::uintptr_t s2 : OwnedNearSystems(system, cid)) {
        if (PtrVecContains(visited, s2)) continue;
        PtrVecAppend(visited, s2);
        const int np = static_cast<int>(SafeReadPtr(s2 + 0x57c) & 0xffffffffu);
        if (np == 0) {
            VulnWalkByDistance(cid, s2, visited, depth - 1, out);
            continue;
        }
        const auto* ids = reinterpret_cast<const std::uint32_t*>(SafeReadPtr(s2 + 0x570));
        for (int k = 0; k < np && k < 1000 && ids != nullptr; ++k) {
            const std::uintptr_t planet = PlanetFromId(ids[k]);
            if (planet != 0 && !PtrVecContains(out, planet)) PtrVecAppend(out, planet);
        }
    }
}

void __fastcall HookVulnWalk(std::uintptr_t ai, std::uintptr_t system, std::uintptr_t visited, int depth, std::uintptr_t out) {
    const std::uintptr_t country = (ai != 0 && g_ai_country != nullptr) ? g_ai_country(ai) : 0;
    if (country != 0 && system != 0 && visited != 0 && out != 0 && CountrySeesByDistance(country)) {
        const auto cid = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
        VulnWalkByDistance(cid, system, visited, depth, out);
        return;
    }
    g_orig_vuln_walk(ai, system, visited, depth, out);
}

// ---- AI hostile fleets nearby by distance for empires without hyperlanes ----
// AI threat ring 0x140d2d900(&set, country, depth, mode): the non-own systems within depth jumps of
// the own ones (AI_HOSTILE_FLEET_DISTANCE 1; Horde / Swarm 5), built by two ring helpers that walk
// hyperlane / bypass neighbours: first ring 0x140d35470(country, system, mode, ctx{set, id}) and
// expansion 0x140d35640(country, system, mode, ctx{frontier, set, id}) (a new member also goes
// into the frontier). For a warp / wormhole country the neighbours are the systems one jump away: within
// NEIGHBOR_DISTANCE on the same hyperlane island, plus the hyperlane neighbours (NearSystemIds, user decision
// 2026-12-06). Inserted with the game's own hash set
// insert (FNV-1a over the pointer's 8 bytes, low byte first).
using RingFn = void(__fastcall*)(std::uintptr_t country, std::uintptr_t system, std::uintptr_t mode, std::uintptr_t ctx);
using SetInsertFn = std::uintptr_t(__fastcall*)(std::uintptr_t set, unsigned char* pair, std::uint32_t hash, std::uintptr_t* key);
RingFn g_orig_ring_first = nullptr, g_orig_ring_expand = nullptr;
SetInsertFn g_set_insert = nullptr;

std::uint32_t PtrHash(std::uintptr_t p) {
    std::uint32_t h = 0x811c9dc5u;
    for (int i = 0; i < 8; ++i) {
        h ^= static_cast<std::uint32_t>((p >> (8 * i)) & 0xff);
        h *= 0x1000193u;
    }
    return h;
}

bool SetInsert(std::uintptr_t set, std::uintptr_t sys) {
    unsigned char pair[16] = {};
    std::uintptr_t key = sys;
    g_set_insert(set, pair, PtrHash(sys), &key);
    return pair[8] != 0;
}

// Non-own systems one jump from `system` (NearSystemIds: within NEIGHBOR_DISTANCE on the same island + hyperlane
// neighbours; user decision 2026-12-06).
std::vector<std::uintptr_t> RingByDistance(std::uintptr_t country, std::uintptr_t system) {
    std::vector<std::uintptr_t> out;
    const auto cid = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    for (std::uint32_t id : NearSystemIds(game::SystemId(system))) {
        if (game::SystemOwnerId(id) == cid) continue;
        const std::uintptr_t s2 = game::SystemFromId(id);
        if (s2 != 0 && s2 != system) out.push_back(s2);
    }
    return out;
}

void __fastcall HookRingFirst(std::uintptr_t country, std::uintptr_t system, std::uintptr_t mode, std::uintptr_t ctx) {
    if (country != 0 && system != 0 && ctx != 0 && CountrySeesByDistance(country)) {
        const std::uintptr_t set = SafeReadPtr(ctx);
        int n = 0;
        for (std::uintptr_t s2 : RingByDistance(country, system)) n += SetInsert(set, s2) ? 1 : 0;
        return;
    }
    g_orig_ring_first(country, system, mode, ctx);
}

void __fastcall HookRingExpand(std::uintptr_t country, std::uintptr_t system, std::uintptr_t mode, std::uintptr_t ctx) {
    if (country != 0 && system != 0 && ctx != 0 && CountrySeesByDistance(country)) {
        const std::uintptr_t frontier = SafeReadPtr(ctx);
        const std::uintptr_t set = SafeReadPtr(ctx + 8);
        for (std::uintptr_t s2 : RingByDistance(country, system)) {
            if (SetInsert(set, s2)) SetInsert(frontier, s2);
        }
        return;
    }
    g_orig_ring_expand(country, system, mode, ctx);
}

// ---- Script closest_system by distance for empires without hyperlanes ----
// closest_system = { min_steps max_steps limit use_bypasses } (effect, trigger, tooltip) searches
// with ClosestSystem(start, limit, valid, ctx, min, max) (0x140972290 hyperlanes / 0x140972170
// with bypasses): Dijkstra by hyperlane length, steps = jumps. If the start system's owner is a warp
// / wormhole country (user decision): steps = jumps of the owner's own path cache C (anchors within
// NEIGHBOR_DISTANCE; 2026-12-06; without the country path searches ceil(straight distance / NEIGHBOR_DISTANCE)),
// candidates by increasing straight distance (then slot), the first one passing `limit` (checked
// like the game: copy of the scope, type 0x80 + system id, limit->vt[0x10], destroy). No result:
// the game's dummy system. Systems in slot order, integer math: deterministic.
using ClosestSystemFn = std::uintptr_t(__fastcall*)(std::uintptr_t start, std::uintptr_t limit, std::uintptr_t valid,
                                                    std::uintptr_t ctx, int min_steps, int max_steps);
using ScopeCopyFn = void(__fastcall*)(void* out, std::uintptr_t ctx);
using ScopeDestroyFn = void(__fastcall*)(void* scope);
using TriggerEvalFn = bool(__fastcall*)(std::uintptr_t trig, void* scope);
ClosestSystemFn g_orig_closest_lanes = nullptr, g_orig_closest_bypass = nullptr;
ScopeCopyFn g_scope_copy = nullptr;
ScopeDestroyFn g_scope_destroy = nullptr;
std::uintptr_t g_dummy_system_var = 0;

bool SafeEvalLimitOnSystem(std::uintptr_t limit, std::uintptr_t ctx, std::uintptr_t sys) {
    if (limit == 0) return true;
    alignas(16) unsigned char scope[0x200] = {};
    bool result = false;
    __try {
        g_scope_copy(scope, ctx);
        *reinterpret_cast<std::uint32_t*>(scope + 8) = 0x80;  // galactic object (system)
        *reinterpret_cast<std::uint32_t*>(scope + 0x10) = game::SystemId(sys);
        std::memset(scope + 0x14, 0, 0x10);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(limit);
        result = reinterpret_cast<TriggerEvalFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0x10))(limit, scope);
        g_scope_destroy(scope);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FTL_LOG("closest_system: exception while checking limit");
        return false;
    }
    return result;
}

// -1: not a distance case (call the game's search); otherwise the result system pointer.
// closest_system with a `valid` block for a warp / wormhole owner: breadth-first search from the start over
// the one-jump systems (NearSystemIds: within NEIGHBOR_DISTANCE on the same hyperlane island + hyperlane
// neighbours); the search goes on only through systems where `valid` holds (the start always), the answer
// need not pass `valid` (vanilla: the shroud aura spreads only through systems with the owner's aura). The
// answer: the fewest steps within min_steps..max_steps passing `limit`, then the nearest by straight distance.
std::intptr_t ClosestValidSearch(std::uintptr_t start, std::uintptr_t limit, std::uintptr_t valid, std::uintptr_t ctx,
                                 int min_steps, int max_steps) {
    std::unordered_set<std::uint32_t> seen;
    const std::uint32_t start_id = game::SystemId(start);
    std::vector<std::uint32_t> level{start_id};
    seen.insert(start_id);
    std::size_t evaluated = 0;
    for (int steps = 0; !level.empty(); ++steps) {
        if (max_steps >= 0 && steps > max_steps) break;
        if (steps >= min_steps) {
            struct Cand {
                std::int64_t d2;
                std::uint32_t id;
                std::uintptr_t sys;
            };
            std::vector<Cand> cands;
            for (std::uint32_t id : level) {
                const std::uintptr_t sys = game::SystemFromId(id);
                if (sys == 0) continue;
                const std::int64_t d2 = sys == start ? 0 : SafeSystemDistance2(start, sys);
                cands.push_back(Cand{d2 < 0 ? INT64_MAX : d2, id, sys});
            }
            std::sort(cands.begin(), cands.end(), [](const Cand& x, const Cand& y) { return x.d2 != y.d2 ? x.d2 < y.d2 : x.id < y.id; });
            for (const Cand& c : cands) {
                if (SafeEvalLimitOnSystem(limit, ctx, c.sys)) {
                    return static_cast<std::intptr_t>(c.sys);
                }
            }
        }
        if (max_steps >= 0 && steps >= max_steps) break;
        std::vector<std::uint32_t> next;
        for (std::uint32_t id : level) {
            const std::uintptr_t sys = game::SystemFromId(id);
            if (sys == 0) continue;
            if (id != start_id) {
                ++evaluated;
                if (!SafeEvalLimitOnSystem(valid, ctx, sys)) continue;  // the path may not go on through it
            }
            for (std::uint32_t nb : NearSystemIds(id)) {
                if (seen.insert(nb).second) next.push_back(nb);
            }
        }
        level.swap(next);
    }
    return static_cast<std::intptr_t>(SafeReadPtr(g_dummy_system_var));
}

std::intptr_t ClosestByDistance(std::uintptr_t start, std::uintptr_t limit, std::uintptr_t valid, std::uintptr_t ctx,
                                int min_steps, int max_steps) {
    if (start == 0) return -1;
    const std::uint32_t owner = game::SystemOwnerId(game::SystemId(start));
    const std::uintptr_t country = owner == 0xffffffffu ? 0 : game::CountryFromId(owner);
    if (country == 0 || !CountrySeesByDistance(country)) return -1;
    struct Cand {
        std::int64_t d;
        std::uint32_t slot;
        std::uintptr_t sys;
    };
    std::vector<Cand> cands;
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    if (table == 0) return -1;
    const auto n = static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu);
    const std::uintptr_t entries = SafeReadPtr(table + 0x18);
    const bool own_paths = g_country_ftl_paths.load(std::memory_order_relaxed);
    if (own_paths) {
        // steps = jumps of the owner's own path cache C (anchors within NEIGHBOR_DISTANCE); candidates by
        // increasing straight distance (then slot); a step is at most NEIGHBOR_DISTANCE, so systems beyond
        // max_steps x NEIGHBOR_DISTANCE are skipped before the search; the search runs only for candidates
        // in order until one passes
        const std::int64_t nd = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
        for (std::uint32_t i = 0; i < n && entries != 0; ++i) {
            const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
            if (sys == 0) continue;
            const std::int64_t d2 = sys == start ? 0 : SafeSystemDistance2(start, sys);
            if (d2 < 0) continue;
            if (max_steps >= 0 && max_steps <= 1000 && d2 > (max_steps * nd) * (max_steps * nd)) continue;
            cands.push_back(Cand{static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(d2))), i, sys});
        }
        std::sort(cands.begin(), cands.end(), [](const Cand& x, const Cand& y) { return x.d != y.d ? x.d < y.d : x.slot < y.slot; });
        for (const Cand& c : cands) {
            int steps = 0;
            if (c.sys != start) {
                steps = CountryPathJumps(country, start, c.sys);
                if (steps < 0 || steps == 0xffff) continue;  // no path (other island)
            }
            if (steps < min_steps) continue;
            if (max_steps >= 0 && steps > max_steps) continue;
            if (SafeEvalLimitOnSystem(limit, ctx, c.sys)) {
                return static_cast<std::intptr_t>(c.sys);
            }
        }
        return static_cast<std::intptr_t>(SafeReadPtr(g_dummy_system_var));
    }
    const std::int64_t step = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    for (std::uint32_t i = 0; i < n && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (sys == 0) continue;
        std::int64_t d = 0;
        if (sys != start) {
            unsigned char tmp[16] = {};
            if (!SafeDistancePath(country, reinterpret_cast<std::uintptr_t>(tmp), start, sys)) continue;
            std::uint16_t j = 0;
            std::memcpy(&j, tmp + 8, 2);
            if (j == 0xffff) continue;  // other island
            std::memcpy(&d, tmp, 8);
        }
        const std::int64_t steps = d == 0 ? 0 : (d + step - 1) / step;
        if (steps < min_steps) continue;
        if (max_steps >= 0 && steps > max_steps) continue;
        cands.push_back(Cand{d, i, sys});
    }
    std::sort(cands.begin(), cands.end(), [](const Cand& x, const Cand& y) { return x.d != y.d ? x.d < y.d : x.slot < y.slot; });
    for (const Cand& c : cands) {
        if (SafeEvalLimitOnSystem(limit, ctx, c.sys)) {
            return static_cast<std::intptr_t>(c.sys);
        }
    }
    return static_cast<std::intptr_t>(SafeReadPtr(g_dummy_system_var));
}

std::uintptr_t __fastcall HookClosestLanes(std::uintptr_t start, std::uintptr_t limit, std::uintptr_t valid, std::uintptr_t ctx,
                                           int min_steps, int max_steps) {
    const std::intptr_t r = ClosestByDistance(start, limit, valid, ctx, min_steps, max_steps);
    if (r != -1) return static_cast<std::uintptr_t>(r);
    return g_orig_closest_lanes(start, limit, valid, ctx, min_steps, max_steps);
}

std::uintptr_t __fastcall HookClosestBypass(std::uintptr_t start, std::uintptr_t limit, std::uintptr_t valid, std::uintptr_t ctx,
                                            int min_steps, int max_steps) {
    const std::intptr_t r = ClosestByDistance(start, limit, valid, ctx, min_steps, max_steps);
    if (r != -1) return static_cast<std::uintptr_t>(r);
    return g_orig_closest_bypass(start, limit, valid, ctx, min_steps, max_steps);
}

// ---- Fleet UI: name of the entry of a bypass jump ----
// BypassEntryName (0x140e1a170(order, fleet, ...)) builds the loc key "ENTRY_BYPASS_" + the entry
// bypass type key. A wormhole fleet jumping to a station enters through the (hidden) anchor of its
// system: for it the key becomes ENTRY_BYPASS_FTL_WORMHOLE_ENTRY ("Wormhole entry"); warp fleets
// keep ENTRY_BYPASS_FTL_WARP_ANCHOR ("Warp jump"). The key append (string append, 0x141ce9920) is
// changed only from that call site (return address) while a wormhole fleet's name is built.
using EntryNameFn = std::uintptr_t(__fastcall*)(std::uintptr_t order, std::uintptr_t fleet, std::uintptr_t c);
using StrAppendFn = std::uintptr_t(__fastcall*)(std::uintptr_t str, const char* data, std::size_t len);
EntryNameFn g_orig_entry_name = nullptr;
StrAppendFn g_orig_str_append = nullptr;
std::uintptr_t g_entry_append_ret = 0;
// Jump drive fleets (warp subtype) get ENTRY_BYPASS_FTL_JUMP_DRIVE ("Jump") the same way.
thread_local int t_entry_name_kind = 0;  // 0 = as is, 1 = wormhole fleet, 2 = jump drive fleet

std::uintptr_t __fastcall HookEntryName(std::uintptr_t order, std::uintptr_t fleet, std::uintptr_t c) {
    int kind = 0;
    if (fleet != 0 && IsFleetObject(fleet)) {
        const types::FleetFtlInfo fi = types::FleetFtl(fleet);
        if (fi.type == Ftl::kWormhole) kind = 1;
        else if (fi.type == Ftl::kWarp && fi.jump) kind = 2;
    }
    t_entry_name_kind = kind;
    const std::uintptr_t r = g_orig_entry_name(order, fleet, c);
    t_entry_name_kind = 0;
    return r;
}

std::uintptr_t __fastcall HookStrAppend(std::uintptr_t str, const char* data, std::size_t len) {
    if (t_entry_name_kind != 0 && reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_entry_append_ret && data != nullptr &&
        len == 15 && _strnicmp(data, "ftl_warp_anchor", 15) == 0) {
        static const char kWormhole[] = "FTL_WORMHOLE_ENTRY";
        static const char kJump[] = "FTL_JUMP_DRIVE";
        return t_entry_name_kind == 1 ? g_orig_str_append(str, kWormhole, sizeof(kWormhole) - 1)
                                      : g_orig_str_append(str, kJump, sizeof(kJump) - 1);
    }
    return g_orig_str_append(str, data, len);
}

// ---- Fleet order texts: jump wind-up and wind-down ----
// WindupText (0x140f52f70(move, out, short)) names the jump by the EXIT bypass type
// (FLEETORDER_ENTERING_BYPASS + BYPASS_TYPE from step + 0x5c): a wormhole fleet leaving a station
// system exits through an anchor ("jump through warp anchor"); warp fleets get "Warp jump
// preparation" (FTL_ORDER_WARP_WINDUP). WinddownText (0x140f53440) always says
// FLEETORDER_ENTERING_HYPERLANE (a vanilla mistake): warp fleets get FTL_ORDER_WARP_WINDDOWN,
// wormhole fleets FTL_ORDER_WORMHOLE_WINDDOWN. The callees are hooked and change their input only
// when called from these call sites (return addresses) while such a fleet's text is built.
// move + 8 = fleet, move + 0x100 = current step (+0x2c entry bypass id, +0x5c exit bypass id).
using OrderTextFn = std::uintptr_t(__fastcall*)(std::uintptr_t move, std::uintptr_t out, char shrt);
using TypeParamFn = std::uintptr_t(__fastcall*)(std::uintptr_t type, std::uintptr_t params);
// The windup's short-text builder takes 8 arguments (stack slots +0x28 / +0x38 used), the
// winddown's localizer 4: both are hooked with 8 and forward all of them.
using KeyViewFn = std::uintptr_t(__fastcall*)(std::uintptr_t a, std::uintptr_t view, std::uintptr_t c, std::uintptr_t d,
                                              std::uintptr_t e, std::uintptr_t f, std::uintptr_t g, std::uintptr_t h);
using FormatFn = std::uintptr_t(__fastcall*)(char* buf, const char* fmt, const char* arg);
OrderTextFn g_orig_windup_text = nullptr, g_orig_winddown_text = nullptr;
TypeParamFn g_orig_type_param = nullptr;
KeyViewFn g_orig_key_view_a = nullptr, g_orig_key_view_b = nullptr;  // windup short / winddown short
FormatFn g_orig_format_a = nullptr, g_orig_format_b = nullptr;        // windup _EXT / winddown _EXT
std::uintptr_t g_ret_type_param[2] = {0, 0};
std::uintptr_t g_ret_key_view_a = 0, g_ret_key_view_b = 0, g_ret_format_a = 0, g_ret_format_b = 0;
struct OrderTextCtx {
    int ftl = -1;                 // Ftl of the fleet whose text is built, -1 = none
    bool jump = false;            // a jump drive fleet (warp subtype)
    std::uintptr_t swap_type = 0;  // bypass type to name instead of the exit's
};
thread_local OrderTextCtx t_order_text;

struct GameStrView {
    const char* ptr;
    std::uint32_t len;
    std::uint8_t flag;
    std::uint8_t pad[3];
};

OrderTextCtx SafeOrderCtx(std::uintptr_t move) {
    OrderTextCtx c;
    __try {
        const std::uintptr_t fleet = *reinterpret_cast<const std::uintptr_t*>(move + 8);
        if (fleet == 0 || !IsFleetObject(fleet)) return c;
        const types::FleetFtlInfo fi = types::FleetFtl(fleet);
        c.ftl = static_cast<int>(fi.type);
        c.jump = fi.jump;
        const std::uintptr_t step = *reinterpret_cast<const std::uintptr_t*>(move + 0x100);
        if (c.ftl == static_cast<int>(Ftl::kWormhole) && step != 0) {
            const std::uintptr_t entry = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(step + 0x2c));
            const std::uintptr_t exit = game::BypassFromId(*reinterpret_cast<const std::uint32_t*>(step + 0x5c));
            if (entry != 0 && exit != 0 &&
                types::ClassifyBypassType(game::BypassType(entry)) == types::BypassClass::kWormholeStation &&
                types::ClassifyBypassType(game::BypassType(exit)) != types::BypassClass::kWormholeStation) {
                c.swap_type = game::BypassType(entry);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        c = OrderTextCtx{};
    }
    return c;
}

std::uintptr_t __fastcall HookWindupText(std::uintptr_t move, std::uintptr_t out, char shrt) {
    const OrderTextCtx saved = t_order_text;
    t_order_text = SafeOrderCtx(move);
    const std::uintptr_t r = g_orig_windup_text(move, out, shrt);
    t_order_text = saved;
    return r;
}

std::uintptr_t __fastcall HookWinddownText(std::uintptr_t move, std::uintptr_t out, char shrt) {
    const OrderTextCtx saved = t_order_text;
    t_order_text = SafeOrderCtx(move);
    const std::uintptr_t r = g_orig_winddown_text(move, out, shrt);
    t_order_text = saved;
    return r;
}

std::uintptr_t __fastcall HookTypeParam(std::uintptr_t type, std::uintptr_t params) {
    const auto ret = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
    if (t_order_text.swap_type != 0 && (ret == g_ret_type_param[0] || ret == g_ret_type_param[1])) {
        type = t_order_text.swap_type;
    }
    return g_orig_type_param(type, params);
}

const char* OrderKey(bool winddown) {
    if (t_order_text.ftl == static_cast<int>(Ftl::kWarp) && t_order_text.jump) {
        return winddown ? "FTL_ORDER_JUMP_WINDDOWN" : "FTL_ORDER_JUMP_WINDUP";
    }
    if (t_order_text.ftl == static_cast<int>(Ftl::kWarp)) return winddown ? "FTL_ORDER_WARP_WINDDOWN" : "FTL_ORDER_WARP_WINDUP";
    if (winddown && t_order_text.ftl == static_cast<int>(Ftl::kWormhole)) return "FTL_ORDER_WORMHOLE_WINDDOWN";
    return nullptr;
}

#define FTL_KV_ARGS std::uintptr_t a, std::uintptr_t view, std::uintptr_t c, std::uintptr_t d, std::uintptr_t e, std::uintptr_t f, std::uintptr_t g, std::uintptr_t h
std::uintptr_t KeyViewSwap(KeyViewFn orig, FTL_KV_ARGS, bool winddown) {
    const char* key = OrderKey(winddown);
    if (key == nullptr || view == 0) return orig(a, view, c, d, e, f, g, h);
    GameStrView v{};
    std::memcpy(&v, reinterpret_cast<const void*>(view), sizeof(v));
    v.ptr = key;
    v.len = static_cast<std::uint32_t>(std::strlen(key));
    return orig(a, reinterpret_cast<std::uintptr_t>(&v), c, d, e, f, g, h);
}

std::uintptr_t __fastcall HookKeyViewA(FTL_KV_ARGS) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_ret_key_view_a) {
        return KeyViewSwap(g_orig_key_view_a, a, view, c, d, e, f, g, h, false);
    }
    return g_orig_key_view_a(a, view, c, d, e, f, g, h);
}

std::uintptr_t __fastcall HookKeyViewB(FTL_KV_ARGS) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_ret_key_view_b) {
        return KeyViewSwap(g_orig_key_view_b, a, view, c, d, e, f, g, h, true);
    }
    return g_orig_key_view_b(a, view, c, d, e, f, g, h);
}
#undef FTL_KV_ARGS

std::uintptr_t __fastcall HookFormatA(char* buf, const char* fmt, const char* arg) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_ret_format_a) {
        const char* key = OrderKey(false);
        if (key != nullptr) arg = key;
    }
    return g_orig_format_a(buf, fmt, arg);
}

std::uintptr_t __fastcall HookFormatB(char* buf, const char* fmt, const char* arg) {
    if (reinterpret_cast<std::uintptr_t>(_ReturnAddress()) == g_ret_format_b) {
        const char* key = OrderKey(true);
        if (key != nullptr) arg = key;
    }
    return g_orig_format_b(buf, fmt, arg);
}

// ---- AI: fleet target search (FleetTargetsBfs 0x140f7b190) ----
// Every two weeks the military minister (0x140d17f50) asks, for each fleet, which target systems
// it "reaches": BFS rings from the fleet's system over hyperlanes + active links of known bypasses
// (read directly: no BuildBypassExits, no fleet FTL rules), depth = FLEET_MAX_DISTANCE_LOOKUP.
// Offensive missions only take fleets that reached the target (depth -> bid = score / (depth+1)).
// The DLL runs the same BFS with the same game checks, but the neighbours of a system follow the
// fleet's FTL rules (the exit filter KeepExit): hyperlanes only for hyperdrive fleets; bypass links
// kept by the fleet's rules (warp: anchors in range; wormhole: own stations, gate links;
// hyperdrive: no FTL Overhaul links).
// Arguments: (params, start System*, &fleet power (int64), cloak, target set, max depth); the
// target set: +8 cells (0xc each: +0 probe byte (0 = empty), +4 system id, +8 depth), +0x10 count,
// +0x14 mask, +0x18 max probe. Returns the number of targets found.
using FleetBfsFn = int(__fastcall*)(std::uintptr_t params, std::uintptr_t start, std::int64_t* power, std::uint32_t cloak,
                                    std::uintptr_t targets, int max_depth);
using BfsLaneOkFn = bool(__fastcall*)(std::uintptr_t from, std::uintptr_t to, std::uintptr_t params);
using BfsSafeFn = bool(__fastcall*)(std::uintptr_t country, std::int64_t* power, std::uint32_t cloak, std::uintptr_t sys, int force);
using BfsAccessFn = bool(__fastcall*)(std::uintptr_t country, std::uintptr_t sys, int kind);
using BfsEnterFn = int(__fastcall*)(std::uintptr_t sys, std::uintptr_t params);
FleetBfsFn g_orig_fleet_bfs = nullptr;
BfsLaneOkFn g_bfs_lane_ok = nullptr;
BfsSafeFn g_bfs_safe = nullptr;
BfsAccessFn g_bfs_access = nullptr;
BfsEnterFn g_bfs_enter = nullptr;
std::atomic<long long> g_bfs_calls{0}, g_bfs_found{0};
thread_local int t_bfs_targets = 0;

struct BfsTargets {
    std::uintptr_t cells = 0;
    std::uint32_t mask = 0;
    int ncells = 0;
    int count = 0;
};

bool SafeBfsTargets(std::uintptr_t t, BfsTargets* out) {
    __try {
        out->cells = *reinterpret_cast<const std::uintptr_t*>(t + 8);
        out->count = *reinterpret_cast<const int*>(t + 0x10);
        out->mask = *reinterpret_cast<const std::uint32_t*>(t + 0x14);
        const int maxprobe = *reinterpret_cast<const std::uint8_t*>(t + 0x18);
        out->ncells = static_cast<int>(out->mask) + 1 + maxprobe;
        return out->cells != 0 && out->ncells > 0 && out->ncells < (1 << 22);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// target system id -> cell index (only targets; read once per call)
void SafeCollectTargets(const BfsTargets& t, std::unordered_map<std::uint32_t, int>* out) {
    __try {
        for (int i = 0; i < t.ncells; ++i) {
            const std::uintptr_t c = t.cells + static_cast<std::uintptr_t>(i) * 0xc;
            if (*reinterpret_cast<const std::uint8_t*>(c) == 0) continue;
            out->emplace(*reinterpret_cast<const std::uint32_t*>(c + 4), i);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out->clear();
    }
}

bool __fastcall HookKnowsBypass(std::uintptr_t country, std::uintptr_t bypass);

// The game's check of a neighbour N, after the hyperlane test: safe, accessible (owned systems),
// then 0 = continue through N / 2 = stop there. Returns 0 (expand), 1 (stop, visited).
int SafeBfsCheck(std::uintptr_t params, std::uintptr_t country, std::int64_t power, std::uint32_t cloak, std::uintptr_t n) {
    __try {
        std::int64_t p = power;
        if (!g_bfs_safe(country, &p, cloak, n, 0)) return 1;
        const std::uint32_t owner_id = *reinterpret_cast<const std::uint32_t*>(n + 0x1598);
        // As the game's BFS: an unowned system is open; for an owned one (also the own country -
        // the game's "own or ally" test there compares with the empty country and is always false)
        // the access check decides.
        const bool owned = game::CountryFromId(owner_id) != 0;
        if (owned && !g_bfs_access(country, n, 3)) return 1;
        return g_bfs_enter(n, params) == 0 ? 0 : 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 1;
    }
}

void SafeResetDepths(const BfsTargets& t) {
    __try {
        for (int i = 0; i < t.ncells; ++i) {
            const std::uintptr_t c = t.cells + static_cast<std::uintptr_t>(i) * 0xc;
            if (*reinterpret_cast<const std::uint8_t*>(c) != 0) *reinterpret_cast<int*>(c + 8) = -1;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

int SafeCellDepth(std::uintptr_t cell) {
    __try {
        return *reinterpret_cast<const int*>(cell + 8);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

bool SafeWriteDepth(std::uintptr_t cell, int d) {
    __try {
        *reinterpret_cast<int*>(cell + 8) = d;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeLaneOk(std::uintptr_t s, std::uintptr_t n, std::uintptr_t params) {
    __try {
        return g_bfs_lane_ok(s, n, params);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

int FleetTargetsBfs(std::uintptr_t params, std::uintptr_t start, std::int64_t power, std::uint32_t cloak,
                    std::uintptr_t targets_obj, int max_depth, const Rules& rules) {
    BfsTargets t;
    if (!SafeBfsTargets(targets_obj, &t)) return -1;
    std::unordered_map<std::uint32_t, int> target_cell;
    SafeCollectTargets(t, &target_cell);
    t_bfs_targets = static_cast<int>(target_cell.size());
    if (target_cell.empty()) return 0;
    const std::uintptr_t country = SafeReadPtr(params + 8);
    std::unordered_set<std::uintptr_t> visited;
    std::vector<std::uintptr_t> front{start}, next;
    visited.insert(start);
    int found = 0;
    const int want = static_cast<int>(target_cell.size());
    for (int d = 0; d <= max_depth && !front.empty() && found < want; ++d) {
        next.clear();
        for (std::uintptr_t s : front) {
            const std::uint32_t sid = game::SystemId(s);
            const auto it = target_cell.find(sid);
            if (it != target_cell.end() && SafeWriteDepth(t.cells + static_cast<std::uintptr_t>(it->second) * 0xc, d)) ++found;
            auto consider = [&](std::uintptr_t n) {
                if (n == 0 || !visited.insert(n).second) return;
                if (SafeBfsCheck(params, country, power, cloak, n) == 0) next.push_back(n);
            };
            // hyperlanes: hyperdrive fleets only (the game's own test first, as in its BFS)
            if (rules.ftl == Ftl::kHyper) {
                const int nl = static_cast<int>(SafeReadPtr(s + 0x65c) & 0xffffffffu);
                const std::uintptr_t lanes = SafeReadPtr(s + 0x650);
                for (int k = 0; k < nl && k < 4096 && lanes != 0; ++k) {
                    const std::uintptr_t n = game::SystemFromId(
                        static_cast<std::uint32_t>(SafeReadPtr(lanes + static_cast<std::uintptr_t>(k) * 0x20 + 8) & 0xffffffffu));
                    if (n == 0 || visited.count(n)) continue;
                    if (SafeLaneOk(s, n, params)) consider(n);
                }
            }
            // bypass links of the system's known bypasses, filtered by the fleet's rules
            game::Pos from{};
            const bool have_from = game::SystemPositionById(sid, &from);
            t_from_system = sid;
            const int nb = static_cast<int>(SafeReadPtr(s + 0x67c) & 0xffffffffu);
            const std::uintptr_t bl = SafeReadPtr(s + 0x670);
            for (int k = 0; k < nb && k < 4096 && bl != 0; ++k) {
                const std::uintptr_t b = game::BypassFromId(static_cast<std::uint32_t>(
                    SafeReadPtr(bl + static_cast<std::uintptr_t>(k) * 4) & 0xffffffffu));
                if (b == 0 || !SafeBypassActive(b) || !HookKnowsBypass(country, b)) continue;
                ForEachLink(b, rules.ftl == Ftl::kWarp ? rules.warp_range : INT64_MAX, rules.ftl == Ftl::kWormhole, [&](std::uint32_t lid) {
                    const std::uintptr_t l = game::BypassFromId(lid);
                    if (l == 0) return;
                    const std::uintptr_t n = game::SystemFromId(game::BypassSystemId(l));
                    if (n == 0 || visited.count(n) || !HookKnowsBypass(country, l)) return;
                    int oor = 0;
                    std::int64_t d2 = -1;
                    bool own_range = false;
                    if (!KeepExit(l, rules, have_from ? &from : nullptr, &oor, &d2, &own_range)) return;
                    consider(n);
                });
            }
        }
        front.swap(next);
    }
    return found;
}

int __fastcall HookFleetBfs(std::uintptr_t params, std::uintptr_t start, std::int64_t* power, std::uint32_t cloak,
                            std::uintptr_t targets, int max_depth) {
    if (params == 0 || start == 0 || power == nullptr || targets == 0) {
        return g_orig_fleet_bfs(params, start, power, cloak, targets, max_depth);
    }
    bool match = t_last.fleet != 0 && SafeReadPtr(params) == t_last.fleet;
    if (!match) match = AdoptSearchFleet(params);
    const Rules rules = match ? t_last.rules : Rules{Ftl::kHyper, 0, 0, 0};
    const std::uint32_t saved_from = t_from_system;
    t_bfs_targets = 0;
    const int r = FleetTargetsBfs(params, start, *power, cloak, targets, max_depth, rules);
    t_from_system = saved_from;
    if (r < 0) return g_orig_fleet_bfs(params, start, power, cloak, targets, max_depth);
    g_bfs_calls.fetch_add(1, std::memory_order_relaxed);
    g_bfs_found.fetch_add(r, std::memory_order_relaxed);
    // log calls that have targets (at peace the sets are often empty): 40 lines, all FTL types
    return r;
}

// ---- AI: enemy wormhole stations as targets ----
// HostileFleetsInSystem (0x140d29c00(mm, system, flag)) registers the AI targets "hostile fleet"
// (type 0xe, Attack missions) of a system: only fleets of some categories (fleet + 0x1280 = 0 / 7,
// 3 only in special cases) and military flags - an unarmed space station ship (our wormhole
// station) never qualifies, so the AI ignores enemy stations even next door. After the game's
// pass, the DLL registers the wormhole stations of the system whose owner is at war with the AI
// country (the game's own war test 0x1407d1850), like the game does: ai->vt+8(ai, 0xe, fleet id,
// 0, weight, flag, 0x165). ai = (mm + 8)->vt+0x30(), country id at ai + 0x3a0, then the country's
// vt+0x40 (as the game).
using HostileFleetsFn = void(__fastcall*)(std::uintptr_t mm, std::uintptr_t system, char flag);
using AtWarFn = bool(__fastcall*)(std::uintptr_t a, std::uintptr_t b);
using AddTargetFn = void(__fastcall*)(std::uintptr_t ai, int type, std::uint32_t id, std::uintptr_t zero, int weight, char flag,
                                      int source);
HostileFleetsFn g_orig_hostile_fleets = nullptr;
AtWarFn g_at_war = nullptr;
constexpr int kStationTargetWeight = 60;  // HOSTILE_FLEETS_TARGET_SCORE is 20: stations matter more
std::atomic<long long> g_station_targets{0};

// ai object and AI country of a military minister (0 on failure)
bool SafeMinisterCountry(std::uintptr_t mm, std::uintptr_t* ai_out, std::uintptr_t* country_out) {
    __try {
        using GetFn = std::uintptr_t(__fastcall*)(std::uintptr_t);
        const std::uintptr_t holder = *reinterpret_cast<const std::uintptr_t*>(mm + 8);
        if (holder == 0) return false;
        const std::uintptr_t ai = reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(
            *reinterpret_cast<const std::uintptr_t*>(holder) + 0x30))(holder);
        if (ai == 0) return false;
        const std::uintptr_t c0 = game::CountryFromId(*reinterpret_cast<const std::uint32_t*>(ai + 0x3a0));
        if (c0 == 0) return false;
        const std::uintptr_t country = reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(
            *reinterpret_cast<const std::uintptr_t*>(c0) + 0x40))(c0);
        if (country == 0) return false;
        *ai_out = ai;
        *country_out = country;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// registers one enemy station as a target; true if registered
bool SafeAddStationTarget(std::uintptr_t ai, std::uintptr_t country, std::uint32_t bypass_id, char flag, std::uint32_t* fleet_out) {
    __try {
        const std::uintptr_t b = game::BypassFromId(bypass_id);
        if (b == 0) return false;
        const auto owner_ref = SafeReadPtr(b + 0x60);
        if ((owner_ref & 0xffffffffu) != 0) return false;  // owner type 0 = ship (the ship's fleet is the target)
        const std::uintptr_t ship = game::ShipFromId(static_cast<std::uint32_t>(owner_ref >> 32));
        if (ship == 0) return false;
        const auto fleet_id = static_cast<std::uint32_t>(SafeReadPtr(ship + 0xa58) & 0xffffffffu);
        const std::uintptr_t enemy = game::CountryFromId(StationOwnerId(b));
        if (enemy == 0 || enemy == country || !g_at_war(enemy, country)) return false;
        reinterpret_cast<AddTargetFn>(*reinterpret_cast<const std::uintptr_t*>(*reinterpret_cast<const std::uintptr_t*>(ai) + 8))(
            ai, 0xe, fleet_id, 0, kStationTargetWeight, flag, 0x165);
        *fleet_out = fleet_id;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void AddStationTargets(std::uintptr_t mm, std::uintptr_t system, char flag) {
    const std::uint32_t sid = game::SystemId(system);
    if (!OwnStationIn(sid, 0xffffffffu)) return;  // any station in the system (also refreshes the index)
    std::uintptr_t ai = 0, country = 0;
    if (!SafeMinisterCountry(mm, &ai, &country)) return;
    std::vector<std::uint32_t> ids;
    AcquireSRWLockShared(&g_st_lock);
    const auto it = g_st_by_system.find(sid);
    if (it != g_st_by_system.end()) ids = it->second;
    ReleaseSRWLockShared(&g_st_lock);
    for (std::uint32_t bid : ids) {
        std::uint32_t fleet = 0;
        if (!SafeAddStationTarget(ai, country, bid, flag, &fleet)) continue;
        g_station_targets.fetch_add(1, std::memory_order_relaxed);
    }
}

void __fastcall HookHostileFleets(std::uintptr_t mm, std::uintptr_t system, char flag) {
    g_orig_hostile_fleets(mm, system, flag);
    if (mm != 0 && system != 0) AddStationTargets(mm, system, flag);
}

// ---- AI: conquest path of warp / wormhole countries ----
// ConquestPath (0x140d2d800(out, country, start, end) -> Dijkstra 0x140d34830): the war route of
// the military minister; neighbours = hyperlanes + bypass exits (BuildBypassExits without a fleet),
// edge cost ConquestEdgeCost (0x140d2d710(out, from, to, edge, country)): bypass 0, hyperlane by
// the owner of "to" (own 75000, at war 125000, other 100000). For a warp / wormhole country the
// route follows its FTL: the exits are filtered by its rules (t_conquest, FilterExitsNoFleet:
// warp - anchors within the country's warp range, wormhole - its stations, gate links),
// hyperlanes cost 10^12 (forbidden unless nothing else), bypass jumps the hyperlane costs by owner.
using ConquestPathFn = std::uintptr_t(__fastcall*)(std::uintptr_t out, std::uintptr_t country, std::uintptr_t start,
                                                   std::uintptr_t end);
using ConquestCostFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge,
                                                  std::uintptr_t country);
ConquestPathFn g_orig_conquest_path = nullptr;
ConquestCostFn g_orig_conquest_cost = nullptr;
std::atomic<long long> g_conquest_paths{0};
constexpr std::int64_t kForbiddenEdge = 1000000000000LL;

// Warp range of a country without a fleet: by its warp technologies (1.9: 50, +40 %, +80 %).
std::int64_t CountryWarpRange(std::uintptr_t country) {
    std::int64_t units = 50;
    if (g_ftl_tech[1][2] != 0 && SafeCountryHasTech(country, g_ftl_tech[1][2])) {
        units = 90;
    } else if (g_ftl_tech[1][1] != 0 && SafeCountryHasTech(country, g_ftl_tech[1][1])) {
        units = 70;
    }
    return units * types::kFixedOne;
}

// ---- Nomad waystation networks by distance (4.6.1) ----
// Two waystations are linked when their systems are one ForEachNeighbour step apart (hyperlanes,
// known bypasses). For warp / wormhole countries the DLL links them by distance instead: within the
// country's warp range (50/70/90) or wormhole station range (65 x (1 + mult)). Three places:
//  - ForEachNeighbour (sys, std::function<bool(System*)>*, country, mode) called from
//    WaystationNetworks::Update / AssignStarbase (by return address): systems within the range;
//  - Network::IsConnected (net): connectivity of the network's stations by the same rule (else the
//    game splits the network every day);
//  - the wayline map lines (built per hyperlane): extra segments along the minimum spanning tree of
//    each distance network, then the line batches are uploaded again.
// Hyperspace nomads keep the vanilla rules. Notes: the author's research notes.
using ForEachNeighbourFn = void(__fastcall*)(std::uintptr_t sys, std::uintptr_t cb, std::uintptr_t country, char mode);
ForEachNeighbourFn g_orig_for_each_neighbour = nullptr;
std::uintptr_t g_ws_ret_update = 0, g_ws_ret_assign = 0;
using NetConnectedFn = char(__fastcall*)(std::uintptr_t net);
NetConnectedFn g_orig_net_connected = nullptr;
using NetOwnerFn = std::uintptr_t(__fastcall*)(std::uintptr_t net);
NetOwnerFn g_net_owner = nullptr;
using WaylineMeshFn = void(__fastcall*)(std::uintptr_t* self);
WaylineMeshFn g_orig_wayline_mesh = nullptr;
using WaylineAddFn = void(__fastcall*)(std::uintptr_t lines, std::uintptr_t a, std::uintptr_t b);
WaylineAddFn g_wayline_add = nullptr;
using WaylineUploadFn = void(__fastcall*)(std::uintptr_t batch);
WaylineUploadFn g_wayline_upload = nullptr;
std::uintptr_t g_network_table_var = 0;
std::atomic<long long> g_ws_neighbour_calls{0}, g_ws_connected_calls{0}, g_ws_lines{0};
constexpr std::uintptr_t kSysWaystation = 0x15d0;  // id of the system's waystation starbase (-1: none)
constexpr std::uintptr_t kSysNetwork = 0x15d4;     // id of the system's waystation network (-1: none)

// Link range of a country's waystations; -1 for hyperspace countries (vanilla rules).
std::int64_t WaystationRange(std::uintptr_t country) {
    if (country == 0 || !CountrySeesByDistance(country)) return -1;
    const std::uint32_t id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    if (SafeCountryHasFlag(country, g_ftl_flag_warp.load(std::memory_order_relaxed))) return CountryWarpRange(country);
    return WormholeRange(id);
}

struct WsSystem {
    std::uintptr_t sys;
    std::uint32_t id;
    std::int64_t x, y;
    std::uint32_t station;
    std::uint32_t network;
};

// All systems (with their position, waystation and network ids), in the game's table order.
std::vector<WsSystem> WsAllSystems() {
    std::vector<WsSystem> out;
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    const auto n = table ? static_cast<std::uint32_t>(SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    const std::uintptr_t entries = table ? SafeReadPtr(table + 0x18) : 0;
    out.reserve(n);
    for (std::uint32_t i = 0; i < n && entries != 0; ++i) {
        const std::uintptr_t sys = SafeReadPtr(entries + static_cast<std::uintptr_t>(i) * 0x10 + 8);
        if (sys == 0) continue;
        game::Pos p{};
        const std::uint32_t id = game::SystemId(sys);
        if (!game::SystemPositionById(id, &p)) continue;
        const std::uint64_t ws = SafeReadPtr(sys + kSysWaystation);
        out.push_back(WsSystem{sys, id, p.x, p.y, static_cast<std::uint32_t>(ws & 0xffffffffu),
                               static_cast<std::uint32_t>(ws >> 32)});
    }
    return out;
}

bool WsWithin(const WsSystem& a, const WsSystem& b, std::int64_t range) {
    const double dx = static_cast<double>(a.x - b.x), dy = static_cast<double>(a.y - b.y);
    const double r = static_cast<double>(range);
    return dx * dx + dy * dy <= r * r;
}

bool WsWithinPos(const WsSystem& a, const game::Pos& p, std::int64_t range) {
    const double dx = static_cast<double>(a.x - p.x), dy = static_cast<double>(a.y - p.y);
    const double r = static_cast<double>(range);
    return dx * dx + dy * dy <= r * r;
}

// Link rule of a country's waystations: warp = within the warp range of each other; wormhole =
// both within the range of one and the same own wormhole station (user decision).
struct WsRule {
    std::int64_t range = -1;
    bool wormhole = false;
    std::vector<game::Pos> stations;           // own wormhole station systems
    std::vector<std::int64_t> station_ranges;  // their ranges (each station: its generator)
};

WsRule WsRuleFor(std::uintptr_t country) {
    WsRule r;
    r.range = WaystationRange(country);
    if (r.range <= 0) return r;
    r.wormhole = !SafeCountryHasFlag(country, g_ftl_flag_warp.load(std::memory_order_relaxed));
    if (r.wormhole) {
        const std::uint32_t owner = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
        EnsureStations();
        std::vector<std::uint32_t> systems;
        AcquireSRWLockShared(&g_st_lock);
        for (const auto& kv : g_st_by_system) systems.push_back(kv.first);
        ReleaseSRWLockShared(&g_st_lock);
        std::sort(systems.begin(), systems.end());
        for (std::uint32_t sys : systems) {
            game::Pos p{};
            const std::int64_t sr = OwnStationRangeIn(sys, owner);
            if (sr > 0 && game::SystemPositionById(sys, &p)) {
                r.stations.push_back(p);
                r.station_ranges.push_back(sr);
            }
        }
    }
    return r;
}

bool WsLinked(const WsRule& r, const WsSystem& a, const WsSystem& b) {
    if (r.range <= 0) return false;
    if (!r.wormhole) return WsWithin(a, b, r.range);
    for (std::size_t i = 0; i < r.stations.size(); ++i) {
        const std::int64_t sr = r.station_ranges[i];
        if (WsWithinPos(a, r.stations[i], sr) && WsWithinPos(b, r.stations[i], sr)) return true;
    }
    return false;
}

// cb->impl (+0x38) ->vt[2](impl, System*): false = stop.
bool SafeCallNeighbourCb(std::uintptr_t cb, std::uintptr_t sys, bool* stop) {
    __try {
        const std::uintptr_t impl = *reinterpret_cast<const std::uintptr_t*>(cb + 0x38);
        if (impl == 0) return false;
        using Fn = bool(__fastcall*)(std::uintptr_t, std::uintptr_t);
        const auto fn = *reinterpret_cast<const Fn*>(*reinterpret_cast<const std::uintptr_t*>(impl) + 0x10);
        *stop = !fn(impl, sys);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// any_country_neighbor_to_system (ForEachNeighbour mode 1 from two script helpers): vanilla counts
// every active link of every bypass, so our warp anchors (linked up to WARP_MAX_JUMP_RANGE) made the
// owners of systems up to ~100 units "neighbours" for everybody. Instead: hyperlane neighbours,
// links of vanilla bypasses, and - if this system's owner or the other system's owner uses warp /
// wormholes - systems within NEIGHBOR_DISTANCE.
std::uintptr_t g_nts_ret1 = 0, g_nts_ret2 = 0;
std::atomic<long long> g_nts_calls{0};

void NeighbourToSystem(std::uintptr_t sys, std::uintptr_t cb) {
    std::vector<std::uintptr_t> out;
    auto add = [&out, sys](std::uintptr_t s2) {
        if (s2 != 0 && s2 != sys && std::find(out.begin(), out.end(), s2) == out.end()) out.push_back(s2);
    };
    const int nl = static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu);
    const std::uintptr_t lanes = SafeReadPtr(sys + 0x650);
    for (int i = 0; i < nl && i < 64 && lanes != 0; ++i) {
        add(game::SystemFromId(static_cast<std::uint32_t>(SafeReadPtr(lanes + static_cast<std::uintptr_t>(i) * 0x20 + 8) & 0xffffffffu)));
    }
    const int nb = static_cast<int>(SafeReadPtr(sys + 0x67c) & 0xffffffffu);
    const std::uintptr_t bids = SafeReadPtr(sys + 0x670);
    for (int i = 0; i < nb && i < 64 && bids != 0; ++i) {
        const std::uintptr_t byp = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(bids + static_cast<std::uintptr_t>(i) * 4) & 0xffffffffu));
        if (byp == 0 || types::ClassifyBypassType(game::BypassType(byp)) != types::BypassClass::kVanilla) continue;
        const int nk = static_cast<int>(SafeReadPtr(byp + 0x4c) & 0xffffffffu);
        const std::uintptr_t links = SafeReadPtr(byp + 0x40);
        for (int k = 0; k < nk && k < 256 && links != 0; ++k) {
            const std::uintptr_t end = game::BypassFromId(static_cast<std::uint32_t>(SafeReadPtr(links + static_cast<std::uintptr_t>(k) * 4) & 0xffffffffu));
            if (end == 0 || types::ClassifyBypassType(game::BypassType(end)) != types::BypassClass::kVanilla) continue;
            add(game::SystemFromId(game::BypassSystemId(end)));
        }
    }
    const std::uint32_t owner = game::SystemOwnerId(game::SystemId(sys));
    const std::uintptr_t oc = owner == 0xffffffffu ? 0 : game::CountryFromId(owner);
    const bool self_distance = oc != 0 && CountrySeesByDistance(oc);
    const std::int64_t r = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    const std::vector<WsSystem> all = WsAllSystems();
    const WsSystem* self = nullptr;
    for (const WsSystem& w : all) {
        if (w.sys == sys) self = &w;
    }
    if (self != nullptr) {
        for (const WsSystem& w : all) {
            if (w.sys == sys || !WsWithin(*self, w, r)) continue;
            const std::uint32_t o2 = game::SystemOwnerId(w.id);
            if (o2 == 0xffffffffu) continue;
            const std::uintptr_t c2 = game::CountryFromId(o2);
            if (self_distance || (c2 != 0 && CountrySeesByDistance(c2))) add(w.sys);
        }
    }
    g_nts_calls.fetch_add(1, std::memory_order_relaxed);
    for (std::uintptr_t s2 : out) {
        bool stop = false;
        if (!SafeCallNeighbourCb(cb, s2, &stop) || stop) break;
    }
}

void __fastcall HookForEachNeighbour(std::uintptr_t sys, std::uintptr_t cb, std::uintptr_t country, char mode) {
    const auto ret = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
    if ((ret == g_nts_ret1 || ret == g_nts_ret2) && ret != 0 && sys != 0 && cb != 0) {
        NeighbourToSystem(sys, cb);
        return;
    }
    if ((ret == g_ws_ret_update || ret == g_ws_ret_assign) && ret != 0 && sys != 0 && cb != 0) {
        const WsRule rule = WsRuleFor(country);
        if (rule.range > 0) {
            const std::vector<WsSystem> all = WsAllSystems();
            const std::uint32_t self_id = game::SystemId(sys);
            const WsSystem* self = nullptr;
            for (const WsSystem& w : all) {
                if (w.id == self_id) self = &w;
            }
            if (self != nullptr) {
                g_ws_neighbour_calls.fetch_add(1, std::memory_order_relaxed);
                for (const WsSystem& w : all) {
                    if (w.id == self_id || !WsLinked(rule, *self, w)) continue;
                    bool stop = false;
                    if (!SafeCallNeighbourCb(cb, w.sys, &stop) || stop) break;
                }
                return;
            }
        }
    }
    g_orig_for_each_neighbour(sys, cb, country, mode);
}

std::uintptr_t SafeNetOwner(std::uintptr_t net) {
    __try {
        return g_net_owner != nullptr ? g_net_owner(net) : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// Stations (starbase ids) of a network: net + 0x338, count + 0x344.
std::vector<std::uint32_t> NetStations(std::uintptr_t net) {
    std::vector<std::uint32_t> ids;
    const int n = static_cast<int>(SafeReadPtr(net + 0x344) & 0xffffffffu);
    const std::uintptr_t data = SafeReadPtr(net + 0x338);
    for (int i = 0; i < n && i < 4096 && data != 0; ++i) {
        ids.push_back(static_cast<std::uint32_t>(SafeReadPtr(data + static_cast<std::uintptr_t>(i) * 4) & 0xffffffffu));
    }
    return ids;
}

// 1 / 0 = connected by distance or not; -1 = not a distance network or not resolvable (vanilla).
int DistanceNetConnected(std::uintptr_t net) {
    const WsRule rule = WsRuleFor(SafeNetOwner(net));
    if (rule.range <= 0) return -1;
    const std::vector<std::uint32_t> ids = NetStations(net);
    if (ids.size() < 2) return 1;
    const std::vector<WsSystem> all = WsAllSystems();
    std::vector<const WsSystem*> members;
    for (std::uint32_t id : ids) {
        const WsSystem* found = nullptr;
        for (const WsSystem& w : all) {
            if (w.station == id) found = &w;
        }
        if (found == nullptr) return -1;
        members.push_back(found);
    }
    std::vector<char> seen(members.size(), 0);
    std::vector<std::size_t> stack{0};
    seen[0] = 1;
    while (!stack.empty()) {
        const std::size_t i = stack.back();
        stack.pop_back();
        for (std::size_t j = 0; j < members.size(); ++j) {
            if (!seen[j] && WsLinked(rule, *members[i], *members[j])) {
                seen[j] = 1;
                stack.push_back(j);
            }
        }
    }
    for (char c : seen) {
        if (!c) return 0;
    }
    return 1;
}

char __fastcall HookNetConnected(std::uintptr_t net) {
    if (net != 0) {
        const int r = DistanceNetConnected(net);
        if (r >= 0) {
            g_ws_connected_calls.fetch_add(1, std::memory_order_relaxed);
            return static_cast<char>(r);
        }
    }
    return g_orig_net_connected(net);
}

bool WsLaneNeighbours(std::uintptr_t a, std::uint32_t b_id) {
    const int n = static_cast<int>(SafeReadPtr(a + 0x65c) & 0xffffffffu);
    const std::uintptr_t lanes = SafeReadPtr(a + 0x650);
    for (int i = 0; i < n && i < 64 && lanes != 0; ++i) {
        if ((SafeReadPtr(lanes + static_cast<std::uintptr_t>(i) * 0x20 + 8) & 0xffffffffu) == b_id) return true;
    }
    return false;
}

std::uintptr_t WsNetwork(std::uint32_t id) {
    const std::uintptr_t table = g_network_table_var ? SafeReadPtr(g_network_table_var) : 0;
    if (table == 0) return 0;
    const std::uint32_t idx = id & 0xffffff;
    if (idx >= (SafeReadPtr(table + 0x20) & 0xffffffffu)) return 0;
    const std::uintptr_t net = SafeReadPtr(SafeReadPtr(table + 0x18) + static_cast<std::uintptr_t>(idx) * 0x10 + 8);
    return net != 0 && (SafeReadPtr(net + 8) & 0xffffffffu) == id ? net : 0;
}

bool SafeWaylineAdd(std::uintptr_t lines, std::uintptr_t a, std::uintptr_t b) {
    __try {
        g_wayline_add(lines, a, b);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void SafeWaylineUploadAll(std::uintptr_t lines) {
    __try {
        const auto batches = *reinterpret_cast<const std::uintptr_t*>(lines + 0x38);
        const int n = *reinterpret_cast<const int*>(lines + 0x44);
        for (int i = 0; i < n && batches != 0; ++i) g_wayline_upload(batches + static_cast<std::uintptr_t>(i) * 0x40);
        g_wayline_upload(lines + 0x48);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

// Waylines without the hyperlane view: the game draws them only inside the hyperlane draw when
// the view shows hyperlanes (map view + 0xf46); with the view off the DLL draws them itself (the
// flag is set for that call only, render thread).
using HyperlaneDrawFn = void(__fastcall*)(std::uintptr_t* self, std::uintptr_t camera, std::uintptr_t ctx);
HyperlaneDrawFn g_orig_hyperlane_draw = nullptr;
using WaylineDrawFn = void(__fastcall*)(std::uintptr_t lines, std::uintptr_t camera, std::uintptr_t ctx);
WaylineDrawFn g_wayline_draw = nullptr;
std::uintptr_t g_map_view_var = 0;
std::atomic<long long> g_wayline_draws{0};

void SafeDrawWaylinesAlone(std::uintptr_t* self, std::uintptr_t camera, std::uintptr_t ctx) {
    __try {
        const std::uintptr_t view = *reinterpret_cast<const std::uintptr_t*>(g_map_view_var);
        const std::uintptr_t lines = self[2];
        if (view == 0 || lines == 0) return;
        auto* flag = reinterpret_cast<char*>(view + 0xf46);
        if (*flag != 0) return;  // drawn by the game
        *flag = 1;
        g_wayline_draw(lines, camera, ctx);
        *flag = 0;
        g_wayline_draws.fetch_add(1, std::memory_order_relaxed);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void __fastcall HookHyperlaneDraw(std::uintptr_t* self, std::uintptr_t camera, std::uintptr_t ctx) {
    if (g_hl_in_draw) HyperlaneHideTick();  // the same function as HyperlaneGraphics::Render
    {
        static std::atomic<int> calls{0};
        static std::atomic<int> last_flag{-1};
        const std::uintptr_t view = g_map_view_var ? SafeReadPtr(g_map_view_var) : 0;
        [[maybe_unused]] const int flag = view ? static_cast<int>(SafeReadPtr(view + 0xf46) & 0xff) : -1;
    }
    g_orig_hyperlane_draw(self, camera, ctx);
    if (self != nullptr && g_wayline_draw != nullptr && g_map_view_var != 0) SafeDrawWaylinesAlone(self, camera, ctx);
}

// Territory::Borders(terr = A + 0x3360, B): B owns a system that is A's own or adjacent to A; the
// daily neighbour update sets the neighbour bit of the A-B relation from Borders(A, B) || Borders(B, A).
// While it runs, Territory::IsOwnOrAdjacent uses the unified rule (SafeOwnOrAdjacentUnified: our FTL
// links only within NEIGHBOR_DISTANCE); the vanilla loop and its recursion over A's subjects stay.
using BordersFn = bool(__fastcall*)(std::uintptr_t terr, std::uintptr_t b);
BordersFn g_orig_borders = nullptr;

bool __fastcall HookBorders(std::uintptr_t terr, std::uintptr_t b) {
    const bool saved = t_in_borders;
    t_in_borders = true;
    const bool r = g_orig_borders(terr, b);
    t_in_borders = saved;
    return r;
}

// Relations::UpdateNeighbours(relmgr, force, x): the daily update recomputes a country's neighbour
// bits only if its system count changed or it is marked dirty (+0x3920). After a game is loaded
// (galaxy changed) every country is recomputed once with force, so the distance rule applies to
// saves made before it (and to countries whose territory does not change).
using UpdateNeighboursFn = std::uintptr_t(__fastcall*)(std::uintptr_t relmgr, char force, std::uintptr_t x);
UpdateNeighboursFn g_orig_update_neighbours = nullptr;
SRWLOCK g_un_lock = SRWLOCK_INIT;
std::uint64_t g_un_gen = 0;
std::vector<std::uintptr_t> g_un_done;  // relation managers forced in this galaxy
std::atomic<long long> g_un_forced{0};
SRWLOCK g_nbc_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, std::int64_t> g_nbc_pending;  // country id -> date of the station change
std::atomic<long long> g_nbc_marks{0};

// ---- Warp / wormhole components available to a country (anchor knowledge) ----
// ComponentTemplate::IsAvailableToCountry(template, country, 0) (0x140720790): the game's rule for the ship
// designer (template flags, valid_for_country, prerequisites; the ship-scope potential is not evaluated).
// For every component with ftl_overhaul_type warp / wormhole / wormhole_generator and at least one
// technology in its prerequisites; computed once per game
// day per country in its daily neighbour update (game thread, before the neighbour bits are recomputed),
// read by CountryKnowsAnchors (worker threads).
using CompAvailableFn = char(__fastcall*)(std::uintptr_t tmpl, std::uintptr_t country, int mode);
CompAvailableFn g_comp_available = nullptr;
SRWLOCK g_fc_lock = SRWLOCK_INIT;
std::unordered_map<std::uint32_t, std::pair<std::int64_t, bool>> g_fc_cache;  // country id -> (date, has)
std::uint64_t g_fc_list_version = ~0ull;
std::vector<std::uintptr_t> g_fc_templates;  // components with a warp / wormhole type

bool SafeCompAvailable(std::uintptr_t tmpl, std::uintptr_t country) {
    __try {
        return g_comp_available(tmpl, country, 0) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Number of technologies in the template's prerequisites (template + 0x2d0; count + 0x1c, as
// Prerequisites::IsMet 0x140b1caf0 reads it: 0 = always met).
int SafePrerequisiteCount(std::uintptr_t tmpl) {
    __try {
        return *reinterpret_cast<const int*>(tmpl + 0x2d0 + 0x1c);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void RefreshFtlComponents(std::uintptr_t country) {
    if (g_comp_available == nullptr || country == 0) return;
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const std::int64_t date = SafeGameDate();
    AcquireSRWLockShared(&g_fc_lock);
    const auto it = g_fc_cache.find(id);
    const bool fresh = it != g_fc_cache.end() && it->second.first == date;
    ReleaseSRWLockShared(&g_fc_lock);
    if (fresh) return;
    const std::uint64_t ver = types::ScriptFieldsVersion();
    std::vector<std::uintptr_t> templates;
    AcquireSRWLockExclusive(&g_fc_lock);  // the neighbour updates may run on several threads
    if (ver != g_fc_list_version) {
        std::vector<std::uintptr_t> list;
        for (const types::ScriptComponentInfo& c : types::ScriptComponents()) {
            // only components that need a technology: the station's FTL_WORMHOLE_GENERATOR_0 (no
            // prerequisites, for the auto-generated station design) would make every country know them
            if (c.has_type && (c.type == Ftl::kWarp || c.type == Ftl::kWormhole) && SafePrerequisiteCount(c.tmpl) > 0) {
                list.push_back(c.tmpl);
            }
        }
        g_fc_templates.swap(list);
        g_fc_list_version = ver;
    }
    templates = g_fc_templates;
    ReleaseSRWLockExclusive(&g_fc_lock);
    bool has = false;
    for (std::uintptr_t t : templates) {
        if (SafeCompAvailable(t, country)) {
            has = true;
            break;
        }
    }
    AcquireSRWLockExclusive(&g_fc_lock);
    const auto prev = g_fc_cache.find(id);
    const bool changed = prev == g_fc_cache.end() || prev->second.second != has;
    g_fc_cache[id] = {date, has};
    ReleaseSRWLockExclusive(&g_fc_lock);
    static std::atomic<int> logs{0};
}

int CountryHasFtlComponentCached(std::uintptr_t country) {
    if (g_comp_available == nullptr || country == 0) return -1;
    const auto id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    AcquireSRWLockShared(&g_fc_lock);
    const auto it = g_fc_cache.find(id);
    const int r = it == g_fc_cache.end() ? -1 : (it->second.second ? 1 : 0);
    ReleaseSRWLockShared(&g_fc_lock);
    return r;
}

std::uintptr_t __fastcall HookUpdateNeighbours(std::uintptr_t relmgr, char force, std::uintptr_t x) {
    if (relmgr != 0) RefreshFtlComponents(SafeReadPtr(relmgr + 0x10));
    if (!force && relmgr != 0) {
        const std::uint64_t gen = game::GalaxyGeneration();
        AcquireSRWLockExclusive(&g_un_lock);
        if (gen != g_un_gen) {
            g_un_gen = gen;
            g_un_done.clear();
        }
        if (std::find(g_un_done.begin(), g_un_done.end(), relmgr) == g_un_done.end()) {
            g_un_done.push_back(relmgr);
            force = 1;
        }
        ReleaseSRWLockExclusive(&g_un_lock);
        if (force) g_un_forced.fetch_add(1, std::memory_order_relaxed);
    }
    if (!force && relmgr != 0) {
        // second pass the day after a station change (the station's links are rebuilt by the game's own
        // connection update, which may come after the first pass)
        const std::uintptr_t country = SafeReadPtr(relmgr + 0x10);
        const auto id = country ? static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu) : 0xffffffffu;
        const std::int64_t date = SafeGameDate();
        AcquireSRWLockExclusive(&g_nbc_lock);
        const auto it = g_nbc_pending.find(id);
        if (it != g_nbc_pending.end() && date > it->second) {
            g_nbc_pending.erase(it);
            force = 1;
        }
        ReleaseSRWLockExclusive(&g_nbc_lock);
    }
    return g_orig_update_neighbours(relmgr, force, x);
}

// Countries whose neighbours a station bypass can change: its owner and the owners of the systems
// within NEIGHBOR_DISTANCE of its system (our links count only that far). They are marked as changed
// (country + 0x3920, the flag the game sets when a system changes hands): the daily update recomputes
// their neighbour bits at once, and once more the next day (g_nbc_pending). Game thread (bypass
// registration, ship destruction, fleet arrival / departure).
void SafeMarkCountryChanged(std::uintptr_t country) {
    __try {
        *reinterpret_cast<volatile std::uint8_t*>(country + 0x3920) = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void MarkNeighboursAround(std::uint32_t system_id, std::uint32_t owner_id) {
    std::vector<std::uint32_t> ids;
    if (owner_id != 0xffffffffu) ids.push_back(owner_id);
    game::Pos c{};
    if (system_id != 0xffffffffu && game::SystemPositionById(system_id, &c)) {
        const std::int64_t r = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
        ForEachSystem([&](std::uintptr_t sys) {
            const std::uint32_t sid = game::SystemId(sys);
            const std::uint32_t o = game::SystemOwnerId(sid);
            if (o == 0xffffffffu || std::find(ids.begin(), ids.end(), o) != ids.end()) return;
            game::Pos p{};
            if (!game::SystemPositionById(sid, &p)) return;
            const std::int64_t dx = p.x - c.x, dy = p.y - c.y;
            if (dx * dx + dy * dy <= r * r) ids.push_back(o);
        });
    }
    const std::int64_t date = SafeGameDate();
    AcquireSRWLockExclusive(&g_nbc_lock);
    for (std::uint32_t id : ids) {
        const std::uintptr_t country = game::CountryFromId(id);
        if (country == 0) continue;
        SafeMarkCountryChanged(country);
        g_nbc_pending[id] = date;
    }
    ReleaseSRWLockExclusive(&g_nbc_lock);
    g_nbc_marks.fetch_add(static_cast<long long>(ids.size()), std::memory_order_relaxed);
    static std::atomic<int> logs{0};
}

// Trigger is_neighbor_of (Evaluate): a country scope reads the neighbour bit; other scopes ask
// IsOwnOrAdjacent directly (the flag lets that hook add the distance rule).
using NeighborOfFn = std::uintptr_t(__fastcall*)(std::uintptr_t self, std::uintptr_t scope, std::uintptr_t a3, std::uintptr_t a4);
NeighborOfFn g_orig_neighbor_of = nullptr;

std::uintptr_t __fastcall HookNeighborOf(std::uintptr_t self, std::uintptr_t scope, std::uintptr_t a3, std::uintptr_t a4) {
    const bool saved = t_is_neighbor_of;
    t_is_neighbor_of = true;
    const std::uintptr_t r = g_orig_neighbor_of(self, scope, a3, a4);
    t_is_neighbor_of = saved;
    return r;
}



void __fastcall HookWaylineMesh(std::uintptr_t* self) {
    g_orig_wayline_mesh(self);
    if (self == nullptr || g_wayline_add == nullptr || g_wayline_upload == nullptr) return;
    const std::uintptr_t lines = SafeReadPtr(reinterpret_cast<std::uintptr_t>(self) + 0x10);
    if (lines == 0) return;
    const std::vector<WsSystem> all = WsAllSystems();
    // networks of distance countries -> their member systems
    std::vector<std::uint32_t> nets;
    for (const WsSystem& w : all) {
        if (w.network == 0xffffffffu || w.station == 0xffffffffu) continue;
        if (std::find(nets.begin(), nets.end(), w.network) == nets.end()) nets.push_back(w.network);
    }
    int added = 0;
    for (std::uint32_t net_id : nets) {
        const std::uintptr_t net = WsNetwork(net_id);
        const WsRule rule = net ? WsRuleFor(SafeNetOwner(net)) : WsRule{};
        if (rule.range <= 0) continue;
        std::vector<const WsSystem*> m;
        for (const WsSystem& w : all) {
            if (w.network == net_id && w.station != 0xffffffffu) m.push_back(&w);
        }
        if (m.size() < 2) continue;
        // Prim's minimum spanning tree over the links within range
        std::vector<char> in(m.size(), 0);
        std::vector<double> best(m.size(), 1e300);
        std::vector<int> from(m.size(), -1);
        best[0] = 0;
        for (std::size_t step = 0; step < m.size(); ++step) {
            int u = -1;
            for (std::size_t i = 0; i < m.size(); ++i) {
                if (!in[i] && best[i] < 1e299 && (u < 0 || best[i] < best[u])) u = static_cast<int>(i);
            }
            if (u < 0) break;
            in[u] = 1;
            if (from[u] >= 0 && !WsLaneNeighbours(m[u]->sys, m[from[u]]->id) && SafeWaylineAdd(lines, m[from[u]]->sys, m[u]->sys)) {
                ++added;
            }
            for (std::size_t v = 0; v < m.size(); ++v) {
                if (in[v] || !WsLinked(rule, *m[u], *m[v])) continue;
                const double dx = static_cast<double>(m[u]->x - m[v]->x), dy = static_cast<double>(m[u]->y - m[v]->y);
                const double d = dx * dx + dy * dy;
                if (d < best[v]) {
                    best[v] = d;
                    from[v] = u;
                }
            }
        }
    }
    if (added > 0) {
        SafeWaylineUploadAll(lines);
        g_ws_lines.fetch_add(added, std::memory_order_relaxed);
        static std::atomic<int> logs{0};
    }
}

std::uintptr_t __fastcall HookConquestPath(std::uintptr_t out, std::uintptr_t country, std::uintptr_t start, std::uintptr_t end) {
    if (country == 0 || !CountrySeesByDistance(country)) return g_orig_conquest_path(out, country, start, end);
    const ConquestCtx saved = t_conquest;
    const std::uint32_t saved_from = t_from_system;
    const std::uint32_t id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const bool warp = SafeCountryHasFlag(country, g_ftl_flag_warp.load(std::memory_order_relaxed));
    t_conquest.on = true;
    t_conquest.rules = warp ? Rules{Ftl::kWarp, CountryWarpRange(country), 0, 0, id}
                            : Rules{Ftl::kWormhole, WormholeRange(id), 0, 0, id};
    [[maybe_unused]] const std::int64_t range = t_conquest.rules.warp_range;
    const std::uintptr_t r = g_orig_conquest_path(out, country, start, end);
    t_conquest = saved;
    t_from_system = saved_from;
    g_conquest_paths.fetch_add(1, std::memory_order_relaxed);
    return r;
}

std::int64_t* __fastcall HookConquestCost(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge, std::uintptr_t country) {
    if (!t_conquest.on || out == nullptr || from == 0 || to == 0) return g_orig_conquest_cost(out, from, to, edge, country);
    const int lanes = static_cast<int>(SafeReadPtr(from + 0x65c) & 0xffffffffu);
    if (edge < lanes) {
        *out = kForbiddenEdge;  // no hyperlanes for warp / wormhole routes
        return out;
    }
    // a bypass jump: the cost the game gives a hyperlane step, by the owner of the target system
    const std::uintptr_t owner = game::CountryFromId(static_cast<std::uint32_t>(SafeReadPtr(to + 0x1598) & 0xffffffffu));
    std::int64_t cost = 100000;
    if (owner != 0 && owner == country) {
        cost = 75000;
    } else if (owner != 0 && g_at_war != nullptr && g_at_war(owner, country)) {
        cost = 125000;
    }
    *out = cost;
    return out;
}

// ---- AI: "interior" system of warp / wormhole countries ----
// IsInterior (0x140bb5d60(Territory* t, System* s), country = *t): true if every system at the
// other end of a hyperlane of s belongs to the country. Used by the AI expansion: the value of an
// adjacent system (0x140cb4630: +EXPANSION_CUT_OFF_SYSTEM_PRIORITY 10 if interior, else
// +EXPANSION_BORDERING_PRIORITY 500) and the system weights (0x140c7cc30). For a warp / wormhole
// country the neighbours are its "one jump" systems instead (NearSystemIds: within NEIGHBOR_DISTANCE on the
// same hyperlane island + hyperlane neighbours; user decision 2026-12-06).
using IsInteriorFn = bool(__fastcall*)(std::uintptr_t* territory, std::uintptr_t system);
IsInteriorFn g_orig_is_interior = nullptr;
std::atomic<long long> g_interior_calls{0};

// "One jump" systems of a warp / wormhole AI country around each system (ids), the one neighbour rule of its AI
// (threat ring, vulnerable planets, interior systems, target border; user decision 2026-12-06): the systems
// within NEIGHBOR_DISTANCE on the same hyperlane island (slot order) + the hyperlane neighbours (lane order),
// no duplicates, any owner. Rebuilt when the galaxy, its hyperlanes or NEIGHBOR_DISTANCE change.
SRWLOCK g_near_lock = SRWLOCK_INIT;
std::uint64_t g_near_sig = 0;
std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> g_near;

void EnsureNearSystems() {
    const std::uintptr_t table = SafeReadPtr(game::SystemTableVar());
    const std::uint64_t n = table ? (SafeReadPtr(table + 0x20) & 0xffffffffu) : 0;
    const std::int64_t r = types::ModDefineFixed(types::ModDefine::kNeighborDistance);
    const std::uint64_t sig = (game::GalaxyGeneration() << 20) ^ n ^ 0x5a5a ^
                              (static_cast<std::uint64_t>(g_lane_total.load(std::memory_order_relaxed)) << 40) ^
                              (static_cast<std::uint64_t>(r) * 0x9E3779B97F4A7C15ULL);
    AcquireSRWLockShared(&g_near_lock);
    const bool fresh = g_near_sig == sig;
    ReleaseSRWLockShared(&g_near_lock);
    if (fresh) return;
    struct Sys {
        std::uint32_t id;
        game::Pos p;
        int island;
        std::uintptr_t ptr;
    };
    std::vector<Sys> all;
    ForEachSystem([&](std::uintptr_t sys) {
        const std::uint32_t id = game::SystemId(sys);
        game::Pos p{};
        if (game::SystemPositionById(id, &p)) all.push_back(Sys{id, p, -1, sys});
    });
    AcquireSRWLockShared(&g_nb_lock);
    for (Sys& x : all) x.island = IslandOfLocked(x.id);
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> near_map;
    for (std::size_t i = 0; i < all.size(); ++i) {
        for (std::size_t j = i + 1; j < all.size(); ++j) {
            const std::int64_t dx = all[j].p.x - all[i].p.x, dy = all[j].p.y - all[i].p.y;
            if (dx > r || dx < -r || dy > r || dy < -r || dx * dx + dy * dy > r * r) continue;
            if (!SameIslandLocked(all[i].island, all[j].island)) continue;
            near_map[all[i].id].push_back(all[j].id);
            near_map[all[j].id].push_back(all[i].id);
        }
    }
    ReleaseSRWLockShared(&g_nb_lock);
    std::size_t lane_links = 0;
    for (const Sys& x : all) {
        std::vector<std::uint32_t>& v = near_map[x.id];
        const int nl = static_cast<int>(SafeReadPtr(x.ptr + 0x65c) & 0xffffffffu);
        const std::uintptr_t lanes = SafeReadPtr(x.ptr + 0x650);
        for (int k = 0; k < nl && k < 4096 && lanes != 0; ++k) {
            const auto nb = static_cast<std::uint32_t>(SafeReadPtr(lanes + static_cast<std::uintptr_t>(k) * 0x20 + 8) & 0xffffffffu);
            if (nb == x.id || std::find(v.begin(), v.end(), nb) != v.end()) continue;
            v.push_back(nb);
            ++lane_links;
        }
    }
    AcquireSRWLockExclusive(&g_near_lock);
    if (g_near_sig != sig) {
        g_near.swap(near_map);
        g_near_sig = sig;
    }
    ReleaseSRWLockExclusive(&g_near_lock);
}

std::vector<std::uint32_t> NearSystemIds(std::uint32_t sid) {
    EnsureNearSystems();
    std::vector<std::uint32_t> out;
    AcquireSRWLockShared(&g_near_lock);
    const auto it = g_near.find(sid);
    if (it != g_near.end()) out = it->second;
    ReleaseSRWLockShared(&g_near_lock);
    return out;
}

// ---- Ideology reach of warp / wormhole countries (user decision 2026-12-06 (c)) ----
// Ideology::SpreadReach (4.6.2 0x140942c40(ctx, system id, source, budget, state)): recursion from a source system
// over the hyperlanes (sys + 0x650, 0x20 each: +0x08 neighbour id, +0x10 length) while the budget lasts; edge cost =
// length x clamp(1 + 0.5 x (m(this) + m(neighbour)), lo, hi) - m per system cached in the state entry (+0x20,
// 0xffffffffffff = not yet; 0x140942f60(ctx, &out, system, *(source) + 0x14)), the clamp globals read by the function.
// State entry per system slot (0x30): +0x00 id, +0x08 source, +0x18 best budget, +0x28 in progress. For a source
// system owned by a warp / wormhole country the DLL lets the game do the system (bookkeeping + hyperlanes) and then
// also walks its other one-jump systems (NearSystemIds: within NEIGHBOR_DISTANCE on the same island) with the straight
// distance as the length. Hyperspace countries: vanilla.
using ReachFn = void(__fastcall*)(std::uintptr_t ctx, std::uint32_t system, std::uintptr_t source, std::int64_t budget,
                                  std::uintptr_t state);
using ReachMultFn = std::int64_t*(__fastcall*)(std::uintptr_t ctx, std::int64_t* out, std::uint32_t system, std::uint32_t id);
ReachFn g_orig_reach = nullptr;
ReachMultFn g_reach_mult = nullptr;
std::uintptr_t g_reach_lo_var = 0, g_reach_hi_var = 0;
thread_local int t_reach_depth = 0;
thread_local bool t_reach_warp = false;
std::atomic<long long> g_reach_extra{0};
bool CountrySeesByDistance(std::uintptr_t country);

std::int64_t SafeReachMult(std::uintptr_t ctx, std::uintptr_t entry, std::uint32_t system, std::uintptr_t source) {
    __try {
        auto* m = reinterpret_cast<std::int64_t*>(entry + 0x20);
        if (*m == 0xffffffffffffLL) {
            std::int64_t out = 0;
            const auto id = *reinterpret_cast<const std::uint32_t*>(*reinterpret_cast<const std::uintptr_t*>(source) + 0x14);
            *m = *g_reach_mult(ctx, &out, system, id);
        }
        return *m;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void __fastcall HookReach(std::uintptr_t ctx, std::uint32_t system, std::uintptr_t source, std::int64_t budget, std::uintptr_t state);

void ReachExtra(std::uintptr_t ctx, std::uint32_t system, std::uintptr_t source, std::int64_t budget, std::uintptr_t state) {
    const std::uintptr_t entries = SafeReadPtr(state + 8);
    if (entries == 0) return;
    const std::uintptr_t self = entries + static_cast<std::uintptr_t>(system & 0xffffffu) * 0x30;
    const std::uintptr_t sys = game::SystemFromId(system);
    if (sys == 0) return;
    // hyperlane neighbours: the game walked them already
    std::vector<std::uint32_t> lanes;
    const int nl = static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu);
    const std::uintptr_t la = SafeReadPtr(sys + 0x650);
    for (int k = 0; k < nl && k < 4096 && la != 0; ++k) {
        lanes.push_back(static_cast<std::uint32_t>(SafeReadPtr(la + static_cast<std::uintptr_t>(k) * 0x20 + 8) & 0xffffffffu));
    }
    const std::int64_t m_self = SafeReachMult(ctx, self, system, source);
    const std::int64_t lo = static_cast<std::int64_t>(SafeReadPtr(g_reach_lo_var));
    const std::int64_t hi = static_cast<std::int64_t>(SafeReadPtr(g_reach_hi_var));
    for (std::uint32_t nb : NearSystemIds(system)) {
        if (nb == system || std::find(lanes.begin(), lanes.end(), nb) != lanes.end()) continue;
        const std::uintptr_t ne = entries + static_cast<std::uintptr_t>(nb & 0xffffffu) * 0x30;
        if ((SafeReadPtr(ne + 0x28) & 0xff) != 0) continue;  // in progress
        const std::uintptr_t nsys = game::SystemFromId(nb);
        if (nsys == 0) continue;
        const std::int64_t d2 = SafeSystemDistance2(sys, nsys);
        if (d2 < 0) continue;
        const auto dist = static_cast<std::int64_t>(ISqrt(static_cast<std::uint64_t>(d2)));  // fixed point, as a lane length
        const std::int64_t m_nb = SafeReachMult(ctx, ne, nb, source);
        std::int64_t factor = (m_self + m_nb) / 2 + types::kFixedOne;  // 1 + 0.5 x (m + m)
        if (factor < lo) factor = lo;
        if (hi > 0 && factor > hi) factor = hi;
        const std::int64_t cost = dist / 100 * factor / 1000;  // dist x factor / 100000 without overflow
        g_reach_extra.fetch_add(1, std::memory_order_relaxed);
        HookReach(ctx, nb, source, budget - cost, state);
    }
}

void __fastcall HookReach(std::uintptr_t ctx, std::uint32_t system, std::uintptr_t source, std::int64_t budget, std::uintptr_t state) {
    if (t_reach_depth == 0) {
        const std::uint32_t owner = game::SystemOwnerId(system);
        const std::uintptr_t country = owner == 0xffffffffu ? 0 : game::CountryFromId(owner);
        t_reach_warp = country != 0 && CountrySeesByDistance(country);
    }
    ++t_reach_depth;
    bool expand = false;
    if (t_reach_warp && budget > 0 && state != 0) {
        const std::uintptr_t entries = SafeReadPtr(state + 8);
        if (entries != 0) {
            const auto best = static_cast<std::int64_t>(SafeReadPtr(entries + static_cast<std::uintptr_t>(system & 0xffffffu) * 0x30 + 0x18));
            expand = best < budget;
        }
    }
    g_orig_reach(ctx, system, source, budget, state);
    if (expand) ReachExtra(ctx, system, source, budget, state);
    --t_reach_depth;
}

bool __fastcall HookIsInterior(std::uintptr_t* territory, std::uintptr_t system) {
    const std::uintptr_t country = territory ? SafeReadPtr(reinterpret_cast<std::uintptr_t>(territory)) : 0;
    if (country == 0 || system == 0 || !CountrySeesByDistance(country)) return g_orig_is_interior(territory, system);
    const auto cid = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const std::uint32_t sid = game::SystemId(system);
    bool interior = true;
    for (std::uint32_t nb : NearSystemIds(sid)) {
        if (game::SystemOwnerId(nb) != cid) {
            interior = false;
            break;
        }
    }
    g_interior_calls.fetch_add(1, std::memory_order_relaxed);
    return interior;
}

// ---- AI: transport path and threat sort of warp / wormhole countries ----
// TransportPath (Dijkstra 0x140cb6680(out, start, ?, ?, Country** pc), called from 0x140d26de0 +
// 0x356): the route of army transports; edge cost 0x140cb3f60(out, from, to, edge, pc) as the
// conquest path (bypass 0, hyperlane 75000 / 100000 / 125000 by the owner). Same treatment as the
// conquest path: the country's FTL exits (t_conquest), hyperlanes forbidden, bypass jumps cost by
// owner. ThreatSort (0x140cd0350(?, ?, ?, country)): hostile fleets sorted by hyperlane jumps
// (JumpMatrix::Get at +0x2b9): for a warp / wormhole country, jumps by distance (10 units each).
using TransportPathFn = std::uintptr_t(__fastcall*)(std::uintptr_t out, std::uintptr_t start, std::uintptr_t a3,
                                                    std::uintptr_t a4, std::uintptr_t pcountry);
using TransportCostFn = std::int64_t*(__fastcall*)(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge,
                                                   std::uintptr_t pcountry);
using ThreatSortFn = std::uint64_t(__fastcall*)(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t country);
TransportPathFn g_orig_transport_path = nullptr;
TransportCostFn g_orig_transport_cost = nullptr;
ThreatSortFn g_orig_threat_sort = nullptr;
std::atomic<long long> g_transport_paths{0}, g_threat_sorts{0};

ConquestCtx MakeFtlRouteCtx(std::uintptr_t country) {
    ConquestCtx c;
    if (country == 0 || !CountrySeesByDistance(country)) return c;
    const std::uint32_t id = static_cast<std::uint32_t>(SafeReadPtr(country + 0x20) & 0xffffffffu);
    const bool warp = SafeCountryHasFlag(country, g_ftl_flag_warp.load(std::memory_order_relaxed));
    c.on = true;
    c.rules = warp ? Rules{Ftl::kWarp, CountryWarpRange(country), 0, 0, id} : Rules{Ftl::kWormhole, WormholeRange(id), 0, 0, id};
    return c;
}

std::int64_t* FtlRouteCost(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge, std::uintptr_t country) {
    const int lanes = static_cast<int>(SafeReadPtr(from + 0x65c) & 0xffffffffu);
    if (edge < lanes) {
        *out = kForbiddenEdge;
        return out;
    }
    const std::uintptr_t owner = game::CountryFromId(static_cast<std::uint32_t>(SafeReadPtr(to + 0x1598) & 0xffffffffu));
    std::int64_t cost = 100000;
    if (owner != 0 && owner == country) {
        cost = 75000;
    } else if (owner != 0 && g_at_war != nullptr && g_at_war(owner, country)) {
        cost = 125000;
    }
    *out = cost;
    return out;
}

std::uintptr_t __fastcall HookTransportPath(std::uintptr_t out, std::uintptr_t start, std::uintptr_t a3, std::uintptr_t a4,
                                            std::uintptr_t pcountry) {
    const ConquestCtx c = MakeFtlRouteCtx(pcountry ? SafeReadPtr(pcountry) : 0);
    if (!c.on) return g_orig_transport_path(out, start, a3, a4, pcountry);
    const ConquestCtx saved = t_conquest;
    const std::uint32_t saved_from = t_from_system;
    t_conquest = c;
    const std::uintptr_t r = g_orig_transport_path(out, start, a3, a4, pcountry);
    t_conquest = saved;
    t_from_system = saved_from;
    g_transport_paths.fetch_add(1, std::memory_order_relaxed);
    return r;
}

std::int64_t* __fastcall HookTransportCost(std::int64_t* out, std::uintptr_t from, std::uintptr_t to, int edge, std::uintptr_t pcountry) {
    if (!t_conquest.on || out == nullptr || from == 0 || to == 0 || pcountry == 0) {
        return g_orig_transport_cost(out, from, to, edge, pcountry);
    }
    return FtlRouteCost(out, from, to, edge, SafeReadPtr(pcountry));
}

std::uint64_t __fastcall HookThreatSort(std::uintptr_t a1, std::uintptr_t a2, std::uintptr_t a3, std::uintptr_t country) {
    const std::uintptr_t saved = t_threat_country;
    t_threat_country = (country != 0 && CountrySeesByDistance(country)) ? country : 0;
    if (t_threat_country != 0) g_threat_sorts.fetch_add(1, std::memory_order_relaxed);
    const std::uint64_t r = g_orig_threat_sort(a1, a2, a3, country);
    t_threat_country = saved;
    return r;
}

// ---- AI: border multipliers of military targets for warp / wormhole countries ----
// TargetScore (0x140d0e280(target, country, &weight)): the score of a military target system
// (target + 0x18) is multiplied by a "border" factor from its HYPERLANE neighbours (inline loop):
// a neighbour owned by the country -> WAR_OWN_BORDER (or WAR_OCCUPIED_BORDER), else an ally ->
// WAR_ALLY_BORDER, no neighbour that is neither hostile nor allied and no bypass in the system ->
// WAR_NO_BORDER (x0.01). For a warp / wormhole country the DLL computes this factor twice - with
// the hyperlane neighbours and with its one-jump systems (NearSystemIds) - and rescales the score by their
// ratio (the other factors are multiplicative too). Owner instead of controller in both (same
// approximation on both sides). Fleet targets (kind 4, +0x28) are left as they are (their system
// part is a nested call, rescaled there).
using TargetScoreFn = void(__fastcall*)(std::int64_t* target, std::uintptr_t country, std::int64_t* weight);
using AllyFn = bool(__fastcall*)(std::uintptr_t a, std::uintptr_t b);
TargetScoreFn g_orig_target_score = nullptr;
AllyFn g_is_ally = nullptr;
std::uintptr_t g_mult_ally = 0, g_mult_occupied = 0, g_mult_own = 0, g_mult_noborder = 0;  // define cells (int64 Q15)
std::atomic<long long> g_border_rescaled{0};

std::int64_t BorderFactor(std::uintptr_t country, std::uintptr_t system, const std::uint32_t* nbs, int n) {
    bool ally = false, open = false;
    for (int i = 0; i < n; ++i) {
        const std::uintptr_t o = game::CountryFromId(game::SystemOwnerId(nbs[i]));
        if (o != 0 && o == country) return static_cast<std::int64_t>(SafeReadPtr(g_mult_own));
        if (o != 0 && g_is_ally != nullptr && g_is_ally(o, country)) {
            ally = true;
        } else if (o != 0 && g_at_war != nullptr && g_at_war(o, country)) {
        } else {
            open = true;
        }
    }
    if (ally) return static_cast<std::int64_t>(SafeReadPtr(g_mult_ally));
    if (!open && (SafeReadPtr(system + 0x67c) & 0xffffffffu) == 0) return static_cast<std::int64_t>(SafeReadPtr(g_mult_noborder));
    return 0x8000;
}

void __fastcall HookTargetScore(std::int64_t* target, std::uintptr_t country, std::int64_t* weight) {
    g_orig_target_score(target, country, weight);
    if (target == nullptr || country == 0 || !CountrySeesByDistance(country)) return;
    const auto kind = static_cast<std::uint32_t>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(target) + 0x28) & 0xffffffffu);
    if (kind == 4) return;
    const auto sid = static_cast<std::uint32_t>(SafeReadPtr(reinterpret_cast<std::uintptr_t>(target) + 0x18) & 0xffffffffu);
    const std::uintptr_t sys = game::SystemFromId(sid);
    if (sys == 0) return;
    std::vector<std::uint32_t> lanes;
    const int nl = static_cast<int>(SafeReadPtr(sys + 0x65c) & 0xffffffffu);
    const std::uintptr_t ld = SafeReadPtr(sys + 0x650);
    for (int k = 0; k < nl && k < 4096 && ld != 0; ++k) {
        lanes.push_back(static_cast<std::uint32_t>(SafeReadPtr(ld + static_cast<std::uintptr_t>(k) * 0x20 + 8) & 0xffffffffu));
    }
    const std::vector<std::uint32_t> near_list = NearSystemIds(sid);
    const std::int64_t fv = BorderFactor(country, sys, lanes.data(), static_cast<int>(lanes.size()));
    const std::int64_t fd = BorderFactor(country, sys, near_list.data(), static_cast<int>(near_list.size()));
    if (fv <= 0 || fv == fd) return;
    const std::int64_t before = *target;
    *target = before / fv * fd + (before % fv) * fd / fv;
    g_border_rescaled.fetch_add(1, std::memory_order_relaxed);
}

// ---- Map filter button "wormhole station ranges" (off / near / all) ----
// The mod's main_bottom.gui adds ftl_wormhole_circles_button + _icon (3 frames) to
// map_filters_window (toolbar + 0x378). Toolbar::Bind finds them and gives the button the
// toolbar's own filter listener (toolbar + 0x398), so a click arrives in
// Toolbar::OnFilterClick(toolbar, button), which ignores unknown buttons; the DLL handles
// it there. Toolbar::Update shows the frame and enables the button only with
// tech_wormhole_generation_1. The mode is saved in stellaris_ftl.ini [ui] wormhole_circles.
using ToolbarBindFn = void(__fastcall*)(std::uintptr_t toolbar, std::uintptr_t window);
using FilterClickFn = void(__fastcall*)(std::uintptr_t toolbar, std::uintptr_t button);
Target g_whc_targets[] = {
    {"Toolbar::Bind",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 54 41 55 41 56 41 57 48 8D 6C 24 F0 48 81 EC 10 01 00 00 4C 8B E2",
     0},
    {"Toolbar::OnFilterClick", "48 83 EC 28 45 33 C0 66 0F 1F 84 00 00 00 00 00", 0},
};
ToolbarBindFn g_orig_toolbar_bind = nullptr;
FilterClickFn g_orig_filter_click = nullptr;
bool g_whc_on = false;
std::uintptr_t g_whc_button = 0, g_whc_icon = 0;
std::uintptr_t g_whc_toolbar = 0;  // the toolbar the button belongs to (the GUI is rebuilt on load)
int g_whc_base_frame = 0;

std::wstring ModIniPath() {
    PWSTR docs = nullptr;
    std::wstring ini;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &docs)) && docs != nullptr) {
        ini = std::wstring(docs) + L"/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul/stellaris_ftl.ini";
    }
    if (docs != nullptr) CoTaskMemFree(docs);
    return ini;
}

std::uintptr_t SafeFindChild(std::uintptr_t win, std::uintptr_t vt_has, std::uintptr_t vt_get, const char* name) {
    __try {
        using HasFn = bool(__fastcall*)(std::uintptr_t, void*);
        using GetFn = std::uintptr_t(__fastcall*)(std::uintptr_t, void*);
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(win);
        GameStr n1;
        MakeGameStr(&n1, name);
        if (!reinterpret_cast<HasFn>(*reinterpret_cast<const std::uintptr_t*>(vt + vt_has))(win, &n1)) return 0;
        GameStr n2;
        MakeGameStr(&n2, name);
        return reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(vt + vt_get))(win, &n2);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void SafeButtonListener(std::uintptr_t button, std::uintptr_t listener, bool add) {
    __try {
        using Fn = void(__fastcall*)(std::uintptr_t, std::uintptr_t);
        const std::uintptr_t list = button + 0xd8;
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(list);
        reinterpret_cast<Fn>(*reinterpret_cast<const std::uintptr_t*>(vt + (add ? 8 : 0x10)))(list, listener);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

int SafeIconFrame(std::uintptr_t icon, int set) {
    __try {
        const std::uintptr_t vt = *reinterpret_cast<const std::uintptr_t*>(icon);
        if (set < 0) {
            using GetFn = int(__fastcall*)(std::uintptr_t);
            return reinterpret_cast<GetFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0xb8))(icon);
        }
        using SetFn = void(__fastcall*)(std::uintptr_t, int);
        reinterpret_cast<SetFn>(*reinterpret_cast<const std::uintptr_t*>(vt + 0xb0))(icon, set);
        return set;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

bool PlayerHasWormholeTech() {
    if (!g_re_on) return true;
    if (g_ftl_tech_found < 0) SafeFindFtlTechs();
    const std::uintptr_t tech = g_ftl_tech[2][0];  // tech_wormhole_generation_1
    if (tech == 0) return true;
    const std::uintptr_t country = game::CountryFromId(SafePlayerCountryId());
    return country != 0 && SafeCountryHasTech(country, tech);
}

void __fastcall HookToolbarBind(std::uintptr_t toolbar, std::uintptr_t window) {
    // like the game does for its filter buttons: detach from the old button first — only if it
    // belongs to this toolbar and the toolbar still has its filter window (loading a game builds
    // a new GUI: the old button is gone, touching it crashed the game)
    if (g_whc_button != 0 && toolbar != 0 && toolbar == g_whc_toolbar) {
        const std::uintptr_t filters = SafeReadPtr(toolbar + 0x378);
        if (filters != 0 && SafeFindChild(filters, 0x78, 0xc0, "ftl_wormhole_circles_button") == g_whc_button) {
            SafeButtonListener(g_whc_button, toolbar + 0x398, false);
        }
    }
    g_whc_button = g_whc_icon = 0;
    g_whc_toolbar = 0;
    g_orig_toolbar_bind(toolbar, window);
    if (toolbar == 0 || window == 0) return;
    g_whc_toolbar = toolbar;
    const std::uintptr_t filters = SafeReadPtr(toolbar + 0x378);
    if (filters == 0) return;
    g_whc_button = SafeFindChild(filters, 0x78, 0xc0, "ftl_wormhole_circles_button");
    g_whc_icon = SafeFindChild(filters, 0x80, 0xe0, "ftl_wormhole_circles_icon");
    if (g_whc_button != 0) SafeButtonListener(g_whc_button, toolbar + 0x398, true);
    if (g_whc_icon != 0) g_whc_base_frame = SafeIconFrame(g_whc_icon, -1);
    static std::atomic<int> logs{0};
}

void __fastcall HookFilterClick(std::uintptr_t toolbar, std::uintptr_t button) {
    if (button != 0 && button == g_whc_button) {
        if (PlayerHasWormholeTech()) {
            g_wh_circle_mode = (g_wh_circle_mode + 1) % 3;
            const std::wstring ini = ModIniPath();
            if (!ini.empty()) {
                const wchar_t v[2] = {static_cast<wchar_t>(L'0' + g_wh_circle_mode), 0};
                WritePrivateProfileStringW(L"ui", L"wormhole_circles", v, ini.c_str());
            }
        }
        return;
    }
    g_orig_filter_click(toolbar, button);
}

void WhcToolbarUpdate(std::uintptr_t toolbar) {
    (void)toolbar;
    if (!g_whc_on || g_whc_button == 0) return;
    const bool unlocked = PlayerHasWormholeTech();
    SafeEnableWidget(g_whc_button, unlocked);
    if (g_whc_icon != 0) {
        SafeEnableWidget(g_whc_icon, unlocked);
        SafeIconFrame(g_whc_icon, g_whc_base_frame + (unlocked ? g_wh_circle_mode : 0));
    }
}

bool ResolveWormholeCirclesButton() {
    for (Target& t : g_whc_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    const std::wstring ini = ModIniPath();
    if (!ini.empty()) {
        const int v = static_cast<int>(GetPrivateProfileIntW(L"ui", L"wormhole_circles", 2, ini.c_str()));
        g_wh_circle_mode = v < 0 || v > 2 ? 2 : v;
    }
    FTL_LOG("wormhole circles: mode %d at start", g_wh_circle_mode);
    return true;
}

bool ResolveHyperlaneHiding() {
    for (Target& t : g_hl_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    const auto* r = reinterpret_cast<const unsigned char*>(g_hl_targets[0].address);
    // Render +0x44: 48 8B 1D disp (MOV RBX,[idler]); +0x58: 80 BB 46 0F 00 00 00 (CMP [RBX+0xf46],0)
    if (r[0x44] != 0x48 || r[0x45] != 0x8B || r[0x46] != 0x1D || r[0x58] != 0x80 || r[0x5a] != 0x46 || r[0x5b] != 0x0F) {
        FTL_LOG("hyperlanes: unexpected bytes in HyperlaneGraphics::Render");
        return false;
    }
    g_idler_var = sig::RipTarget(g_hl_targets[0].address + 0x47, g_hl_targets[0].address + 0x4b);
    // Player object: "MOV RCX,[player var]; CALL PlayerObject; MOV RDX,[country table]; TEST; JZ; MOV R8D,[RAX+0x5c]"
    // (108 identical uses; all with the same targets).
    const auto all = sig::FindAll("48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 48 85 D2 74 2A 44 8B 40 5C", 4);
    if (all.empty()) {
        FTL_LOG("hyperlanes: player accessor not found");
        return false;
    }
    g_player_var = sig::RipTarget(all[0] + 3, all[0] + 7);
    g_player_obj = reinterpret_cast<PlayerObjFn>(sig::RipTarget(all[0] + 8, all[0] + 12));
    return true;
}

bool ResolveReverseEngineering() {
    for (Target& t : g_re_targets) {
        const sig::Match m = sig::Find(t.sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx expected(4.6.0)=0x%llx", t.name, m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0),
                static_cast<unsigned long long>(t.expected_rva));
        if (m.count != 1) return false;
        t.address = m.address;
    }
    const std::uintptr_t rd = ReAddr("TechDbReader");
    const auto* b = reinterpret_cast<const unsigned char*>(rd);
    const auto* d = reinterpret_cast<const unsigned char*>(ReAddr("DebrisAnalyze"));
    // TechDbReader +0x13: 48 8B 1D disp (MOV RBX,[tech db]); DebrisAnalyze +0x1c7: F6 87 60 0A 00 00 01
    if (b[0x13] != 0x48 || b[0x14] != 0x8B || b[0x15] != 0x1D || d[0x1c7] != 0xF6 || d[0x1c9] != 0x60 ||
        d[0x1ca] != 0x0A || d[0x1cd] != 0x01) {
        FTL_LOG("ftl reverse engineering: unexpected bytes");
        return false;
    }
    g_tech_db_var = sig::RipTarget(rd + 0x16, rd + 0x1a);
    g_tech_cost = reinterpret_cast<TechCostFn>(ReAddr("Tech::Cost"));
    const std::uintptr_t rq = ReAddr("TechReq::Reversible");
    g_tech_potential = reinterpret_cast<TechPotentialFn>(sig::RipTarget(rq + 0x12, rq + 0x16));
    return true;
}

// ---------------------------------------------------------------------------

bool ResolveTables() {
    // FleetCanUseHyperlanes +0x1b: 48 8B 15 disp32  MOV RDX,[rip+disp] (ship table)
    const std::uintptr_t f = Addr("FleetCanUseHyperlanes");
    const auto* c = reinterpret_cast<const unsigned char*>(f);
    if (c[0x1b] != 0x48 || c[0x1c] != 0x8B || c[0x1d] != 0x15) {
        FTL_LOG("ship table: unexpected bytes at FleetCanUseHyperlanes+0x1b");
        return false;
    }
    const std::uintptr_t ships = sig::RipTarget(f + 0x1e, f + 0x22);
    game::SetShipTableVar(ships);

    // BuildBypassExits +0x63: 48 8B 1D disp32  MOV RBX,[rip+disp] (bypass table)
    const std::uintptr_t b = Addr("BuildBypassExits");
    const auto* d = reinterpret_cast<const unsigned char*>(b);
    // +0x3d: BD imm32  MOV EBP,<offset of the exit array object in the exe's TLS block>
    if (d[0x3d] != 0xBD) {
        FTL_LOG("exit array: unexpected bytes at BuildBypassExits+0x3d");
        return false;
    }
    std::uint32_t arr = 0;
    std::memcpy(&arr, d + 0x3e, 4);
    if (arr < 0x100 || arr > 0x10000) {
        FTL_LOG("exit array: implausible TLS offset 0x%x", arr);
        return false;
    }
    kTlsExitData = arr + 0x08;
    kTlsExitCount = arr + 0x14;
    // its insert call: MOV R9D,[RBX+0x4c]; MOV RCX,RBP; MOV R8,[RBX+0x40]; MOV EDX,[RBP+0x14]; CALL insert
    {
        static const unsigned char pat[] = {0x44, 0x8B, 0x4B, 0x4C, 0x48, 0x8B, 0xCD, 0x4C, 0x8B, 0x43, 0x40, 0x8B, 0x55, 0x14, 0xE8};
        for (int k = 0; k + static_cast<int>(sizeof(pat)) + 4 < 0x200; ++k) {
            if (std::memcmp(d + k, pat, sizeof(pat)) == 0) {
                g_exit_insert = reinterpret_cast<ExitInsertFn>(CallTarget(b + k + sizeof(pat) - 1));
                break;
            }
        }
        FTL_LOG("links by rules: exit insert %s", g_exit_insert ? "found" : "NOT FOUND (long links lost)");
        // link list contains (0x1406f3040): the CALL in the search edge checks, LEA RCX,[RBX+0x38]; LEA RDX,[RSP+0x50];
        // MOV [RSP+0x50],EAX; CALL (6 sites, one target)
        const std::vector<std::uintptr_t> cs = sig::FindAll("48 8D 4B 38 48 8D 54 24 50 89 44 24 50 E8");
        std::uintptr_t contains = 0;
        bool same = !cs.empty();
        for (std::uintptr_t s : cs) {
            const std::uintptr_t c = CallTarget(s + 0xd);
            if (contains == 0) contains = c;
            else if (c != contains) same = false;
        }
        FTL_LOG("links by rules: link list contains %s (%zu call sites)", same && contains ? "found" : "NOT FOUND", cs.size());
        g_link_contains_addr = same ? contains : 0;
    }
    FTL_LOG("exit array: TLS + 0x%x (data +0x%llx, count +0x%llx)", arr,
            static_cast<unsigned long long>(kTlsExitData), static_cast<unsigned long long>(kTlsExitCount));
    if (d[0x63] != 0x48 || d[0x64] != 0x8B || d[0x65] != 0x1D) {
        FTL_LOG("bypass table: unexpected bytes at BuildBypassExits+0x63");
        return false;
    }
    const std::uintptr_t bypasses = sig::RipTarget(b + 0x66, b + 0x6a);
    game::SetBypassTableVar(bypasses);

    // PathParams::Init +0x63: 48 8B 15 disp32  MOV RDX,[rip+disp] (star system table)
    const std::uintptr_t pp = Addr("PathParams::Init");
    const auto* q = reinterpret_cast<const unsigned char*>(pp);
    if (q[0x63] != 0x48 || q[0x64] != 0x8B || q[0x65] != 0x15) {
        FTL_LOG("system table: unexpected bytes at PathParams::Init+0x63");
        return false;
    }
    const std::uintptr_t systems = sig::RipTarget(pp + 0x66, pp + 0x6a);
    game::SetSystemTableVar(systems);

    // RegisterBypassInSystem: first CALL = spatial object resolver (type, id) -> object
    {
        const std::uintptr_t reg = Addr("RegisterBypassInSystem");
        std::uintptr_t resolver = 0;
        for (std::uintptr_t i = 0; i < 0x20 && resolver == 0; ++i) {
            if (reinterpret_cast<const unsigned char*>(reg)[i] == 0xE8) resolver = CallTarget(reg + i);
        }
        if (resolver == 0) {
            FTL_LOG("RegisterBypassInSystem: no CALL in the first 0x20 bytes");
            return false;
        }
        game::SetSpatialResolver(resolver);
        FTL_LOG("spatial resolver rva 0x%llx (expected 0x9298d0)",
                static_cast<unsigned long long>(resolver - sig::ModuleBase()));
    }

    // Modifier registry: base = ShipModifierValue+0x24 (4C 8B 3D disp), count =
    // ModifierRegister+0x33 (44 8B 15 disp); reader = ShipModifierValue itself.
    {
        const std::uintptr_t rd = Addr("ShipModifierValue");
        const std::uintptr_t rg = Addr("ModifierRegister");
        const auto* r = reinterpret_cast<const unsigned char*>(rd);
        const auto* g = reinterpret_cast<const unsigned char*>(rg);
        if (r[0x24] != 0x4C || r[0x25] != 0x8B || r[0x26] != 0x3D || g[0x33] != 0x44 || g[0x34] != 0x8B ||
            g[0x35] != 0x15) {
            FTL_LOG("modifiers: unexpected bytes at reader+0x24 / register+0x33");
            return false;
        }
        const std::uintptr_t base_var = sig::RipTarget(rd + 0x27, rd + 0x2b);
        const std::uintptr_t count_var = sig::RipTarget(rg + 0x36, rg + 0x3a);
        game::SetModifierRegistry(base_var, count_var);
        game::SetModifierReader(rd);
        FTL_LOG("modifiers: registry rva 0x%llx, count rva 0x%llx (expected 0x2a29cf0 / 0x2a29cfc)",
                static_cast<unsigned long long>(base_var - sig::ModuleBase()),
                static_cast<unsigned long long>(count_var - sig::ModuleBase()));
    }

    // GetConnections +0x32: CALL "same type via CanConnect" (the any_other list builder)
    const std::uintptr_t same = CallTarget(Addr("GetConnections") + 0x32);
    if (same == 0) {
        FTL_LOG("GetConnections: unexpected bytes at +0x32");
        return false;
    }
    g_same_type_connections = reinterpret_cast<GetConnectionsFn>(same);
    {
        // GetConnections + 0x96: E9 rel32  JMP sorted-append(list, &id)
        const auto* gc = reinterpret_cast<const unsigned char*>(Addr("GetConnections"));
        if (gc[0x96] != 0xE9) {
            FTL_LOG("GetConnections: unexpected bytes at +0x96 (append)");
            return false;
        }
        std::int32_t rel = 0;
        std::memcpy(&rel, gc + 0x97, 4);
        const std::uintptr_t append = Addr("GetConnections") + 0x9b + static_cast<std::intptr_t>(rel);
        g_append_id = reinterpret_cast<AppendIdFn>(append);
        FTL_LOG("GetConnections +0x96 -> append rva 0x%llx (expected 0x33bb90)",
                static_cast<unsigned long long>(append - sig::ModuleBase()));
    }
    FTL_LOG("GetConnections +0x32 -> rva 0x%llx (expected 0x6ecd90)",
            static_cast<unsigned long long>(same - sig::ModuleBase()));

    // TickTransit +0x38e: CALL GetFleetHyperlaneSpeed, +0x3fa: CALL MoveToward
    const std::uintptr_t tt = Addr("TickTransit");
    const std::uintptr_t speed_fn = CallTarget(tt + 0x38e);
    const std::uintptr_t move_fn = CallTarget(tt + 0x3fa);
    if (speed_fn == 0 || move_fn == 0) {
        FTL_LOG("TickTransit: unexpected bytes at +0x38e / +0x3fa");
        return false;
    }
    g_fleet_speed = reinterpret_cast<FleetSpeedFn>(speed_fn);
    {
        // GetFleetHyperlaneSpeed +0x1d: 48 8B 1D disp  MOV RBX,[HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED]
        const auto* sp = reinterpret_cast<const unsigned char*>(speed_fn);
        if (sp[0x1d] != 0x48 || sp[0x1e] != 0x8B || sp[0x1f] != 0x1D) {
            FTL_LOG("speed define: unexpected bytes at GetFleetHyperlaneSpeed+0x1d");
            return false;
        }
        const std::uintptr_t var = sig::RipTarget(speed_fn + 0x20, speed_fn + 0x24);
        game::SetHyperdriveSpeedVar(var);
        FTL_LOG("speed define rva 0x%llx (expected 0x337d560), value %lld",
                static_cast<unsigned long long>(var - sig::ModuleBase()),
                static_cast<long long>(game::HyperdriveSpeed()));
    }
    g_move_toward = reinterpret_cast<MoveTowardFn>(move_fn);
    {
        // PathArrowPoints +0x87: E8 rel32  CALL BuildFleetRoute
        const std::uintptr_t pa = Addr("PathArrowPoints");
        const std::uintptr_t route = CallTarget(pa + 0x87);
        if (route == 0) {
            FTL_LOG("PathArrowPoints: unexpected bytes at +0x87");
            return false;
        }
        g_fleet_route_addr = route;
        const std::uintptr_t rc = Addr("RangeCircles");
        const std::uintptr_t allowed = CallTarget(rc + 0x177);
        const std::uintptr_t range = CallTarget(rc + 0x18b);
        if (allowed == 0 || range == 0) {
            FTL_LOG("RangeCircles: unexpected bytes at +0x177 / +0x18b");
            return false;
        }
        g_jump_allowed_addr = allowed;
        g_jump_range_addr = range;
        {
            // CanMoveTo: CALL [vt + 0x110]; TEST AL, AL; JZ; MOV RCX, fleet; CALL JumpDriveAllowed
            const sig::Match fb = sig::Find("FF 90 10 01 00 00 84 C0 0F 84 ?? ?? ?? ?? 48 8B ?? E8");
            if (fb.count == 1 && CallTarget(fb.address + 0x11) == allowed) g_move_jump_fallback_ret = fb.address + 0x11 + 5;
            FTL_LOG("move order jump fallback: matches %d, %s", fb.count, g_move_jump_fallback_ret ? "found" : "not found");
        }
        g_circle_allowed_ret = rc + 0x177 + 5;
        g_circle_range_ret = rc + 0x18b + 5;
        FTL_LOG("RangeCircles -> JumpDriveAllowed rva 0x%llx, JumpDriveRange rva 0x%llx "
                "(4.6.0 0xd7e7a0 / 0xd7ec40, 4.6.1 0xd80200 / 0xd806a0)",
                static_cast<unsigned long long>(allowed - sig::ModuleBase()),
                static_cast<unsigned long long>(range - sig::ModuleBase()));
        g_arrow_route_ret = pa + 0x87 + 5;
        FTL_LOG("PathArrowPoints +0x87 -> BuildFleetRoute rva 0x%llx (4.6.0 0xf49110, 4.6.1 0xf4ac70)",
                static_cast<unsigned long long>(route - sig::ModuleBase()));
    }
    g_exit_transit = reinterpret_cast<ExitTransitFn>(Addr("ExitTransit"));
    FTL_LOG("TickTransit calls: speed rva 0x%llx (expected 0xf45850), move rva 0x%llx (expected 0x3e07c0)",
            static_cast<unsigned long long>(speed_fn - sig::ModuleBase()),
            static_cast<unsigned long long>(move_fn - sig::ModuleBase()));

    // MergeFleetsCommand::IsValid +0x30c: 4C 8B 3D disp32  MOV R15,[rip+disp] (fleet table)
    const std::uintptr_t m = Addr("MergeFleetsCommand::IsValid");
    const auto* e = reinterpret_cast<const unsigned char*>(m);
    if (e[0x30c] != 0x4C || e[0x30d] != 0x8B || e[0x30e] != 0x3D) {
        FTL_LOG("fleet table: unexpected bytes at MergeFleetsCommand::IsValid+0x30c");
        return false;
    }
    const std::uintptr_t fleets = sig::RipTarget(m + 0x30f, m + 0x313);
    game::SetFleetTableVar(fleets);

    const std::uintptr_t base = sig::ModuleBase();
    FTL_LOG("tables: systems rva 0x%llx, ships rva 0x%llx, bypasses rva 0x%llx, fleets rva 0x%llx, exe TLS block %p",
            static_cast<unsigned long long>(systems - base),
            static_cast<unsigned long long>(ships - base),
            static_cast<unsigned long long>(bypasses - base),
            static_cast<unsigned long long>(fleets - base),
            reinterpret_cast<void*>(game::ExeTlsBlock()));
    return true;
}

bool CreateHook(const char* name, std::uintptr_t target, void* detour, void** orig) {
    MH_STATUS st = MH_CreateHook(reinterpret_cast<LPVOID>(target), detour, orig);
    if (st != MH_OK) FTL_LOG("hook %s: create failed: %s", name, MH_StatusToString(st));
    return st == MH_OK;
}

}  // namespace

// ---- Real numbers in our localisation: keys FTLO_VAL_* ----
// Texts reference $FTLO_VAL_<COMPONENT>_RANGE$ (_SPEED / _WINDUP / _WINDDOWN / _INHIBITOR_RADIUS) and
// $FTLO_VAL_DEFINE_<NAME>$; the yml has fallback values ("?"). LocTable::Find(table, out, hash) is
// hooked: for our keys (hash = MurmurHash3_x86_32(key, seed 0), high 32 bits 0) it returns the DLL's
// text (an immutable table published through an atomic pointer, rebuilt when script fields / defines
// change); nothing in the game's localisation database is written. Notes:
// the author's research notes.
struct LocView {
    const char* ptr;
    std::int32_t len;
    std::uint8_t not_null_terminated;
};
using LocFindFn = LocView*(__fastcall*)(std::uintptr_t table, LocView* out, std::uint64_t hash);
LocFindFn g_orig_loc_find = nullptr;
struct LocValueTable {
    std::unordered_map<std::uint32_t, std::string> values;
    std::uint64_t version = 0;
    bool complete = true;  // every component key was known
};
std::atomic<LocValueTable*> g_loc_values{nullptr};
SRWLOCK g_loc_build_lock = SRWLOCK_INIT;
std::atomic<std::uint32_t> g_loc_retry{0};
std::atomic<long long> g_loc_hits{0};

std::uint32_t Murmur3(const char* data, std::size_t len) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(data);
    const std::uint32_t c1 = 0xcc9e2d51u, c2 = 0x1b873593u;
    std::uint32_t h = 0;
    const std::size_t nblocks = len / 4;
    for (std::size_t i = 0; i < nblocks; ++i) {
        std::uint32_t k;
        std::memcpy(&k, p + i * 4, 4);
        k *= c1;
        k = (k << 15) | (k >> 17);
        k *= c2;
        h ^= k;
        h = (h << 13) | (h >> 19);
        h = h * 5 + 0xe6546b64u;
    }
    const std::uint8_t* tail = p + nblocks * 4;
    std::uint32_t k = 0;
    switch (len & 3) {
        case 3: k ^= static_cast<std::uint32_t>(tail[2]) << 16; [[fallthrough]];
        case 2: k ^= static_cast<std::uint32_t>(tail[1]) << 8; [[fallthrough]];
        case 1:
            k ^= tail[0];
            k *= c1;
            k = (k << 15) | (k >> 17);
            k *= c2;
            h ^= k;
    }
    h ^= static_cast<std::uint32_t>(len);
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

// fixed point -> "70", "1.5", "0.75"
std::string FixedText(std::int64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.2f", static_cast<double>(v) / types::kFixedOne);
    std::string t(buf);
    while (!t.empty() && t.back() == '0') t.pop_back();
    if (!t.empty() && t.back() == '.') t.pop_back();
    return t;
}

void LocPut(LocValueTable* t, const std::string& key, const std::string& value) {
    t->values[Murmur3(key.data(), key.size())] = value;
}

LocValueTable* BuildLocValues(std::uint64_t version) {
    auto* t = new LocValueTable();
    t->version = version;
    for (const types::ScriptComponentInfo& c : types::ScriptComponents()) {
        const std::string key = game::TemplateKey(c.tmpl);
        if (key.empty()) {
            t->complete = false;
            continue;
        }
        const std::string base = "FTLO_VAL_" + key + "_";
        if (c.range > 0) LocPut(t, base + "RANGE", FixedText(c.range));
        if (c.has_type && c.type == Ftl::kWarp && !c.generator) {
            LocPut(t, base + "SPEED", FixedText(c.speed));
            LocPut(t, base + "WINDUP", FixedText(c.windup));
            LocPut(t, base + "WINDDOWN", FixedText(c.winddown));
        }
        if (c.inhibitor_radius > 0) LocPut(t, base + "INHIBITOR_RADIUS", FixedText(c.inhibitor_radius));
    }
    for (int i = 0; i < static_cast<int>(types::ModDefine::kCount); ++i) {
        const auto d = static_cast<types::ModDefine>(i);
        LocPut(t, std::string("FTLO_VAL_DEFINE_") + types::ModDefineKey(d), FixedText(types::ModDefineFixed(d)));
    }
    return t;
}

const LocValueTable* CurrentLocValues() {
    const std::uint64_t version = types::ScriptFieldsVersion();
    LocValueTable* t = g_loc_values.load(std::memory_order_acquire);
    const bool retry = t != nullptr && !t->complete && (g_loc_retry.fetch_add(1, std::memory_order_relaxed) & 0x3fff) == 0;
    if (t != nullptr && t->version == version && !retry) return t;
    if (version == 0) return t;  // nothing parsed yet
    AcquireSRWLockExclusive(&g_loc_build_lock);
    t = g_loc_values.load(std::memory_order_acquire);
    if (t == nullptr || t->version != version || retry) {
        LocValueTable* fresh = BuildLocValues(version);
        g_loc_values.store(fresh, std::memory_order_release);  // the old table stays (lock-free readers)
        static std::atomic<int> logs{0};
        if (logs.fetch_add(1, std::memory_order_relaxed) < 10) {
            FTL_LOG("localisation values: %zu FTLO_VAL_* keys (%s)", fresh->values.size(),
                    fresh->complete ? "complete" : "some component keys not known yet");
        }
        t = fresh;
    }
    ReleaseSRWLockExclusive(&g_loc_build_lock);
    return t;
}

// ---- Reasons in tooltips ----
// The tooltip of a check (CanTransferShip, MergeFleetsCommand::IsValid, ...) is a game string
// (CString, may be null); vanilla appends a red localised line: NewLine(tooltip, 1), Localize(key),
// Append(0x11 'R', text, 0x11 '!'), free the localised text. Notes: the author's research notes.
using TooltipNewLineFn = void(__fastcall*)(std::uintptr_t s, int n);
using StringAppendFn = std::uintptr_t(__fastcall*)(std::uintptr_t s, const char* p, std::size_t n);
using TtLocalizeFn = LocView*(__fastcall*)(LocView* out, const LocView* key, std::uintptr_t params, int nparams);
using TtLocFreeFn = void(__fastcall*)(LocView* v);
TooltipNewLineFn g_tooltip_newline = nullptr;
StringAppendFn g_string_append = nullptr;
TtLocalizeFn g_tt_localize = nullptr;
TtLocFreeFn g_tt_loc_free = nullptr;

void SafeAppendRefusal(std::uintptr_t tooltip, const char* key) {
    __try {
        const LocView k{key, static_cast<std::int32_t>(std::strlen(key)), 0};
        alignas(16) LocView out{};
        g_tt_localize(&out, &k, 0, 0);
        g_tooltip_newline(tooltip, 1);
        g_string_append(tooltip, "\x11R", 2);
        if (out.ptr != nullptr && out.len > 0) g_string_append(tooltip, out.ptr, static_cast<std::size_t>(out.len));
        g_string_append(tooltip, "\x11!", 2);
        if (g_tt_loc_free != nullptr) g_tt_loc_free(&out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void AppendRefusal(std::uintptr_t tooltip, const char* key) {
    if (tooltip == 0 || g_tooltip_newline == nullptr || g_string_append == nullptr || g_tt_localize == nullptr) return;
    SafeAppendRefusal(tooltip, key);
}

// "No route" for a warp / wormhole fleet: while the map system tooltip / the move order check runs
// for such a fleet, the key FLEET_NO_PATH is served as a reference to our more specific text.
thread_local const char* t_no_path_text = nullptr;
std::uint32_t g_no_path_hash = 0;
using MapSystemTooltipFn = void(__fastcall*)(std::uintptr_t system, std::uintptr_t tooltip);
MapSystemTooltipFn g_orig_map_tooltip = nullptr;
using CanMoveToFn = bool(__fastcall*)(std::uintptr_t order, std::uintptr_t fleet, const std::uint32_t* system, std::uintptr_t tooltip);
CanMoveToFn g_orig_can_move_to = nullptr;
using SelectedFleetFn = std::uintptr_t(__fastcall*)(std::uintptr_t ui);
SelectedFleetFn g_selected_fleet = nullptr;
std::uintptr_t g_ui_var = 0;

const char* FtlNoPathText(std::uintptr_t fleet) {
    if (fleet == 0 || !IsFleetObject(fleet)) return nullptr;
    switch (types::FleetFtl(fleet).type) {
        case Ftl::kWarp: return "$FTL_NO_PATH_WARP$";
        case Ftl::kWormhole: return "$FTL_NO_PATH_WORMHOLE$";
        default: return nullptr;
    }
}

std::uintptr_t SafeSelectedFleet() {
    __try {
        const std::uintptr_t ui = *reinterpret_cast<const std::uintptr_t*>(g_ui_var);
        return ui ? g_selected_fleet(ui) : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

void __fastcall HookMapSystemTooltip(std::uintptr_t system, std::uintptr_t tooltip) {
    const char* saved = t_no_path_text;
    if (g_selected_fleet != nullptr && g_ui_var != 0) t_no_path_text = FtlNoPathText(SafeSelectedFleet());
    g_orig_map_tooltip(system, tooltip);
    t_no_path_text = saved;
}

bool __fastcall HookCanMoveTo(std::uintptr_t order, std::uintptr_t fleet, const std::uint32_t* system, std::uintptr_t tooltip) {
    if (tooltip == 0) return g_orig_can_move_to(order, fleet, system, tooltip);  // AI / simulation: no text
    const char* saved = t_no_path_text;
    t_no_path_text = FtlNoPathText(fleet);
    const bool r = g_orig_can_move_to(order, fleet, system, tooltip);
    t_no_path_text = saved;
    return r;
}

LocView* __fastcall HookLocFind(std::uintptr_t table, LocView* out, std::uint64_t hash) {
    if (t_no_path_text != nullptr && out != nullptr && hash == g_no_path_hash && g_no_path_hash != 0) {
        out->ptr = t_no_path_text;
        out->len = static_cast<std::int32_t>(std::strlen(t_no_path_text));
        out->not_null_terminated = 0;
        return out;
    }
    if ((hash >> 32) == 0 && out != nullptr) {
        const LocValueTable* t = CurrentLocValues();
        if (t != nullptr) {
            const auto it = t->values.find(static_cast<std::uint32_t>(hash));
            if (it != t->values.end()) {
                out->ptr = it->second.c_str();
                out->len = static_cast<std::int32_t>(it->second.size());
                out->not_null_terminated = 0;
                g_loc_hits.fetch_add(1, std::memory_order_relaxed);
                return out;
            }
        }
    }
    return g_orig_loc_find(table, out, hash);
}

// ---- Mod defines (namespace NFTLOverhaul in common/defines) ----
// The game reads common/defines with a DefinesReader (namespaces + their key/value records), lets
// its own define callbacks pick known keys, then destroys the reader. Unknown namespaces / keys are
// kept silently, so the DLL reads its keys at the destructor's entry (the reader is complete then).
// Layout (4.6.1): reader +0x10 namespace* array, +0x1c count; namespace +0x08 name string; scalar
// records +0x40 (0x150 bytes each), count +0x4c; record +0x00 key string, +0x40 value text.
// Strings: buffer +0x10, capacity +0x28 (> 15: pointer). Notes: the author's research notes.
using DefinesDtorFn = void(__fastcall*)(std::uintptr_t reader);
DefinesDtorFn g_orig_defines_dtor = nullptr;
std::uintptr_t g_defines_reader_vtbl = 0;

const char* SafePdxStr(std::uintptr_t str) {
    __try {
        return *reinterpret_cast<const std::uint64_t*>(str + 0x28) > 0xf ? *reinterpret_cast<const char* const*>(str + 0x10)
                                                                         : reinterpret_cast<const char*>(str + 0x10);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

void ReadModDefines(std::uintptr_t reader) {
    if (g_defines_reader_vtbl != 0 && SafeReadPtr(reader) != g_defines_reader_vtbl) return;
    const int nns = static_cast<int>(SafeReadPtr(reader + 0x1c) & 0xffffffffu);
    const std::uintptr_t arr = SafeReadPtr(reader + 0x10);
    std::vector<std::string> seen;  // the last file wins, as for the game's own defines
    int found = 0;
    for (int i = nns - 1; i >= 0 && arr != 0 && i < 100000; --i) {
        const std::uintptr_t ns = SafeReadPtr(arr + static_cast<std::uintptr_t>(i) * 8);
        const char* name = ns ? SafePdxStr(ns + 0x08) : nullptr;
        if (name == nullptr) continue;
        // vanilla NGameplay: only FTL_MAGNET_DISTANCE (the game's own value for snares, 1.9 / 4.6.1)
        const bool gameplay = std::strcmp(name, "NGameplay") == 0;
        if (!gameplay && std::strcmp(name, "NFTLOverhaul") != 0) continue;
        const int n = static_cast<int>(SafeReadPtr(ns + 0x4c) & 0xffffffffu);
        const std::uintptr_t recs = SafeReadPtr(ns + 0x40);
        for (int j = 0; j < n && j < 4096 && recs != 0; ++j) {
            const std::uintptr_t e = recs + static_cast<std::uintptr_t>(j) * 0x150;
            const char* key = SafePdxStr(e);
            const auto val = reinterpret_cast<const char*>(SafeReadPtr(e + 0x40));
            if (key == nullptr || val == nullptr) continue;
            if (gameplay && std::strcmp(key, "FTL_MAGNET_DISTANCE") != 0) continue;
            char k[64] = {}, v[64] = {};
            for (int c = 0; c < 63 && key[c]; ++c) k[c] = key[c];
            for (int c = 0; c < 63 && val[c]; ++c) v[c] = val[c];
            if (!gameplay && std::strcmp(k, "FTL_MAGNET_DISTANCE") == 0) continue;  // only the vanilla one
            if (std::find(seen.begin(), seen.end(), std::string(k)) != seen.end()) continue;
            seen.emplace_back(k);
            char* end = nullptr;
            const double units = std::strtod(v, &end);
            if (end == v || !types::SetModDefine(k, units)) {
                FTL_LOG("defines: %s %s = %s not used (unknown key or not a positive number)", name, k, v);
                continue;
            }
            ++found;
            FTL_LOG("defines: %s %s = %s", name, k, v);
        }
    }
    if (found > 0) FTL_LOG("defines: %d values read (NFTLOverhaul + NGameplay.FTL_MAGNET_DISTANCE)", found);
}

void __fastcall HookDefinesDtor(std::uintptr_t reader) {
    if (reader != 0) ReadModDefines(reader);
    g_orig_defines_dtor(reader);
}

bool Install(bool dry_run) {
    const std::uintptr_t base = sig::ModuleBase();
    FTL_LOG("module base %p", reinterpret_cast<void*>(base));
    if (!dry_run) {
        // script fields in component templates (the base parser of all component kinds)
        const sig::Match cp = sig::Find(
            "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 00 FF FF FF 48 81 EC 00 02 00 00 48 8B FA");
        const sig::Match mf = sig::Find(
            "40 53 48 83 EC 50 33 C0 89 44 24 20 48 89 44 24 28 48 C7 44 24 48 0F 00 00 00 48 C7 44 24 40 0F 00 00 00");
        if (mf.count == 1) g_report_malformed = reinterpret_cast<ReportMalformedFn>(mf.address);
        // jump trigger blocks (ftl_overhaul_jump_from / _to): the game's trigger parser / AND container / scope objects
        {
            const sig::Match pt = sig::Find("48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 60 49 8B F0 48 8B DA 48 8B F9 83 BA 8C 00 00 00 00");
            const sig::Match ac = sig::Find("40 53 48 83 EC 20 48 8B D9 E8 ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? 48 89 43 78");
            const sig::Match sc = sig::Find("40 53 48 83 EC 20 48 8B D9 48 8D 05 ?? ?? ?? ?? 33 C9 33 D2");
            const sig::Match sd = sig::Find("40 53 48 83 EC 20 48 8B D9 48 83 C1 70 E8 ?? ?? ?? ?? 48 8B 4B 60");
            FTL_LOG("jump triggers: parse %d (rva 0x%llx), and-trigger ctor %d, scope ctor %d, scope dtor %d", pt.count,
                    static_cast<unsigned long long>(pt.address ? pt.address - base : 0), ac.count, sc.count, sd.count);
            if (pt.count == 1 && ac.count == 1 && sc.count == 1 && sd.count == 1) {
                g_parse_trigger = reinterpret_cast<ParseTriggerFn>(pt.address);
                g_and_trigger_ctor = reinterpret_cast<ObjCtorFn>(ac.address);
                g_scope_ctor = reinterpret_cast<ObjCtorFn>(sc.address);
                g_scope_dtor = reinterpret_cast<ObjCtorFn>(sd.address);
            } else {
                FTL_LOG("jump triggers: not available on this build (the blocks are reported as unknown keys)");
            }
        }
        if (cp.count == 1 && CreateHook("ComponentTemplate::ParseKey", cp.address, reinterpret_cast<void*>(&HookComponentParseKey),
                                        reinterpret_cast<void**>(&g_orig_component_parse))) {
            const MH_STATUS st = MH_EnableHook(reinterpret_cast<LPVOID>(cp.address));
            FTL_LOG("script fields: component parser rva 0x%llx hooked: %s, malformed report %p",
                    static_cast<unsigned long long>(cp.address - base), MH_StatusToString(st),
                    reinterpret_cast<void*>(g_report_malformed));
        } else {
            FTL_LOG("script fields: component parser signature %d matches: ftl_overhaul_* fields of components NOT read",
                    cp.count);
        }
        // localisation values (FTLO_VAL_*)
        {
            const sig::Match lf = sig::Find("48 83 EC 18 48 63 41 44 4D 8B D8 4C 8B CA 85 C0 75 14 33 C0 C6 42 0C 01 48 89 02 89 42 08");
            g_no_path_hash = Murmur3("FLEET_NO_PATH", 13);
            if (lf.count == 1 && CreateHook("LocTable::Find", lf.address, reinterpret_cast<void*>(&HookLocFind),
                                            reinterpret_cast<void**>(&g_orig_loc_find))) {
                const MH_STATUS st = MH_EnableHook(reinterpret_cast<LPVOID>(lf.address));
                FTL_LOG("localisation values: LocTable::Find rva 0x%llx hooked: %s", static_cast<unsigned long long>(lf.address - base),
                        MH_StatusToString(st));
            } else {
                FTL_LOG("localisation values: LocTable::Find signature %d matches: FTLO_VAL_* keys keep their yml values", lf.count);
            }
        }
        // reasons in tooltips
        {
            const sig::Match nl = sig::Find("40 57 48 83 EC 20 48 63 41 20 48 8B F9");
            const sig::Match ap = sig::Find("40 53 56 57 41 55 48 83 EC 28 48 8B F1 49 8B F8");
            const sig::Match lo = sig::Find("48 89 6C 24 10 48 89 74 24 20 4C 89 44 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 50 65 48 8B 04 25 ?? ?? ?? ??");
            const sig::Match fr = sig::Find("48 89 6C 24 18 57 41 56 41 57 48 83 EC 20 65 48 8B 04 25 58 00 00 00 48 63 69 08");
            if (nl.count == 1) g_tooltip_newline = reinterpret_cast<TooltipNewLineFn>(nl.address);
            if (ap.count == 1) g_string_append = reinterpret_cast<StringAppendFn>(ap.address);
            if (lo.count == 1) g_tt_localize = reinterpret_cast<TtLocalizeFn>(lo.address);
            if (fr.count == 1) g_tt_loc_free = reinterpret_cast<TtLocFreeFn>(fr.address);
            const sig::Match mt = sig::Find("48 89 54 24 10 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 48 FA FF FF");
            const sig::Match sf = sig::Find("48 83 EC 28 83 B9 1C 0B 00 00 00 7E 27");
            const sig::Match cm = sig::Find("48 89 5C 24 08 48 89 74 24 18 48 89 7C 24 20 55 41 56 41 57 48 8D 6C 24 B9 48 81 EC E0 00 00 00 49 8B F1");
            if (mt.count == 1 && sf.count == 1 && *reinterpret_cast<const unsigned char*>(mt.address + 0xe7f) == 0x48 &&
                *reinterpret_cast<const unsigned char*>(mt.address + 0xe80) == 0x8b &&
                *reinterpret_cast<const unsigned char*>(mt.address + 0xe81) == 0x0d) {
                g_ui_var = sig::RipTarget(mt.address + 0xe82, mt.address + 0xe86);
                g_selected_fleet = reinterpret_cast<SelectedFleetFn>(sf.address);
                if (CreateHook("MapSystemTooltip", mt.address, reinterpret_cast<void*>(&HookMapSystemTooltip),
                               reinterpret_cast<void**>(&g_orig_map_tooltip))) {
                    MH_EnableHook(reinterpret_cast<LPVOID>(mt.address));
                }
            }
            if (cm.count == 1 && CreateHook("CanMoveTo", cm.address, reinterpret_cast<void*>(&HookCanMoveTo),
                                            reinterpret_cast<void**>(&g_orig_can_move_to))) {
                MH_EnableHook(reinterpret_cast<LPVOID>(cm.address));
            }
            FTL_LOG("tooltips: newline %d, append %d, localize %d, free %d, map tooltip %d (ui var %p), can move to %d", nl.count,
                    ap.count, lo.count, fr.count, mt.count, reinterpret_cast<void*>(g_ui_var), cm.count);
        }
        // first: the game may load its defines soon after start
        const sig::Match dm = sig::Find("40 53 48 83 EC 20 48 89 7C 24 38 48 8D 05 ?? ?? ?? ??");
        if (dm.count == 1) {
            g_defines_reader_vtbl = sig::RipTarget(dm.address + 0xe, dm.address + 0x12);
            if (CreateHook("DefinesReader::dtor", dm.address, reinterpret_cast<void*>(&HookDefinesDtor),
                           reinterpret_cast<void**>(&g_orig_defines_dtor))) {
                const MH_STATUS st = MH_EnableHook(reinterpret_cast<LPVOID>(dm.address));
                FTL_LOG("defines: reader dtor rva 0x%llx hooked: %s", static_cast<unsigned long long>(dm.address - base),
                        MH_StatusToString(st));
            }
        } else {
            FTL_LOG("defines: reader dtor signature: %d matches, mod defines use their defaults", dm.count);
        }
    }

    bool all_ok = true;
    for (Target& t : g_targets) {
        const sig::Match m = sig::Find(t.sig);
        const std::uintptr_t rva = m.address ? m.address - base : 0;
        const char* status = m.count == 1 ? (rva == t.expected_rva ? "ok" : "ok (moved)")
                                          : (m.count == 0 ? "NOT FOUND" : "NOT UNIQUE");
        FTL_LOG("sig %-22s matches=%d rva=0x%llx expected=0x%llx %s", t.name, m.count,
                static_cast<unsigned long long>(rva),
                static_cast<unsigned long long>(t.expected_rva), status);
        if (m.count == 1) {
            t.address = m.address;
        } else {
            all_ok = false;
        }
    }
    if (!all_ok) {
        FTL_LOG("some signatures failed: no hooks installed");
        return false;
    }

    // The 9 fleet searches: 5 by signature, 4 through call sites.
    std::uintptr_t searches[kSearchCount] = {};
    const char* search_names[kSearchCount] = {"FleetSearch_c580", "FleetSearch_d250",
                                              "FleetSearch_dd60", "FleetSearch_e7e0",
                                              "FleetSearch_fd90"};
    for (int i = 0; i < 5; ++i) searches[i] = Addr(search_names[i]);
    int n = 5;
    for (const CallSite& cs : kSearchCallSites) {
        const std::uintptr_t t = CallTarget(Addr(cs.caller) + cs.offset);
        const bool ok = t != 0 && std::memcmp(reinterpret_cast<const void*>(t), kSearchPrologue,
                                              sizeof(kSearchPrologue)) == 0;
        FTL_LOG("call %-22s via %s+0x%llx rva=0x%llx expected=0x%llx %s", cs.name, cs.caller,
                static_cast<unsigned long long>(cs.offset),
                static_cast<unsigned long long>(t ? t - base : 0),
                static_cast<unsigned long long>(cs.expected_rva),
                ok ? (t - base == cs.expected_rva ? "ok" : "ok (moved)") : "BAD");
        if (!ok) {
            FTL_LOG("search not located: no hooks installed");
            return false;
        }
        searches[n] = t;
        search_names[n] = cs.name;
        ++n;
    }

    {
        // FleetSearch_a4d0 + 0xa50: B9 20 00 00 00 = MOV ECX,0x20 at +0xa4b; E8 = node allocation
        const std::uintptr_t a4d0 = searches[5];
        g_main_search_addr = a4d0;
        const auto* c = reinterpret_cast<const unsigned char*>(a4d0);
        if (c[0xa4b] == 0xB9 && c[0xa4c] == 0x20 && c[0xa50] == 0xE8) {
            g_alloc = reinterpret_cast<AllocFn>(CallTarget(a4d0 + 0xa50));
            FTL_LOG("ui cache: node allocator rva 0x%llx (expected 0x21da170)",
                    static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(g_alloc) - base));
        } else {
            FTL_LOG("ui cache: allocator call not found: cache disabled");
        }
    }

    if (!ResolveTables()) {
        FTL_LOG("tables not resolved: no hooks installed");
        return false;
    }
    if (!ResolveFtlMode() || !ResolveFtlModeUi()) {
        FTL_LOG("ftl mode not resolved: no hooks installed");
        return false;
    }

    if (dry_run) {
        FTL_LOG("dry run: all signatures and byte checks passed on this exe build; nothing installed");
        return true;
    }

    const MH_STATUS init = MH_Initialize();  // already done by the WinMain hook in DllMain
    if (init != MH_OK && init != MH_ERROR_ALREADY_INITIALIZED) {
        FTL_LOG("MH_Initialize failed: %s", MH_StatusToString(init));
        return false;
    }

    // Create all hooks first; enable them together only if every one was created.
    bool created = true;
    created &= CreateHook("PathParams::Init", Addr("PathParams::Init"),
                          reinterpret_cast<void*>(&HookPathParamsInit),
                          reinterpret_cast<void**>(&g_orig_params_init));
    created &= CreateHook("PathQueryParams::Init", Addr("PathQueryParams::Init"),
                          reinterpret_cast<void*>(&HookPathQueryParamsInit),
                          reinterpret_cast<void**>(&g_orig_query_init));
    created &= CreateHook("PathCache::Get", Addr("PathCache::Get"), reinterpret_cast<void*>(&HookCacheGet),
                          reinterpret_cast<void**>(&g_orig_cache_get));
    created &= CreateHook("PathCache::Find", Addr("PathCache::Find"), reinterpret_cast<void*>(&HookCacheFind),
                          reinterpret_cast<void**>(&g_orig_cache_find));
    created &= CreateHook("ComputePath", Addr("ComputePath"), reinterpret_cast<void*>(&HookComputePath),
                          reinterpret_cast<void**>(&g_orig_compute_path));
    created &= CreateHook("BuildBypassExits", Addr("BuildBypassExits"),
                          reinterpret_cast<void*>(&HookBuildBypassExits),
                          reinterpret_cast<void**>(&g_orig_build_exits));
    created &= CreateHook("CanTransferShip", Addr("CanTransferShip"),
                          reinterpret_cast<void*>(&HookCanTransferShip),
                          reinterpret_cast<void**>(&g_orig_can_transfer));
    created &= CreateHook("MergeFleetsCommand::IsValid", Addr("MergeFleetsCommand::IsValid"),
                          reinterpret_cast<void*>(&HookMergeIsValid),
                          reinterpret_cast<void**>(&g_orig_merge_valid));
    created &= CreateHook("TickTransit", Addr("TickTransit"), reinterpret_cast<void*>(&HookTickTransit),
                          reinterpret_cast<void**>(&g_orig_tick_transit));
    // FTL inhibitors: catch at the start of a jump, cancel orders + message on arrival
    created &= CreateHook("StartJump", Addr("BeginJump"), reinterpret_cast<void*>(&HookStartJump),
                          reinterpret_cast<void**>(&g_orig_start_jump));
    created &= CreateHook("ExitTransit", Addr("ExitTransit"), reinterpret_cast<void*>(&HookExitTransit),
                          reinterpret_cast<void**>(&g_orig_exit_transit));
    {
        for (Target& t : g_ws_targets) {
            const sig::Match m = sig::Find(t.sig);
            if (m.count == 1) t.address = m.address;
            else FTL_LOG("sig %s: %d matches", t.name, m.count);
        }
        auto WsAddr = [](const char* name) -> std::uintptr_t {
            for (const Target& t : g_ws_targets) {
                if (std::strcmp(t.name, name) == 0) return t.address;
            }
            return 0;
        };
        const std::uintptr_t fen = WsAddr("System::ForEachNeighbour");
        const std::uintptr_t c1 = WsAddr("WsUpdateNeighbourCall"), c2 = WsAddr("WsAssignNeighbourCall");
        const std::uintptr_t conn = WsAddr("WsNetwork::IsConnected"), mesh = WsAddr("WaylineMesh::Build");
        const std::uintptr_t add = WsAddr("WaylineLines::AddLane");
        g_net_owner = reinterpret_cast<NetOwnerFn>(WsAddr("WsNetwork::Owner"));
        g_wayline_upload = reinterpret_cast<WaylineUploadFn>(WsAddr("WaylineBatch::Upload"));
        g_wayline_add = reinterpret_cast<WaylineAddFn>(add);
        const bool calls_ok = c1 && c2 && CallTarget(c1 + 0xe) == fen && CallTarget(c2 + 0xe) == fen;
        const bool table_ok = add && *reinterpret_cast<const unsigned char*>(add + 0x68) == 0x48 &&
                              *reinterpret_cast<const unsigned char*>(add + 0x69) == 0x8b &&
                              *reinterpret_cast<const unsigned char*>(add + 0x6a) == 0x15;
        if (table_ok) g_network_table_var = sig::RipTarget(add + 0x6b, add + 0x6f);
        if (fen && calls_ok && g_net_owner) {
            g_ws_ret_update = c1 + 0xe + 5;
            g_ws_ret_assign = c2 + 0xe + 5;
            if (CreateHook("System::ForEachNeighbour", fen, reinterpret_cast<void*>(&HookForEachNeighbour),
                           reinterpret_cast<void**>(&g_orig_for_each_neighbour))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(fen));
            }
            if (conn && CreateHook("WsNetwork::IsConnected", conn, reinterpret_cast<void*>(&HookNetConnected),
                                   reinterpret_cast<void**>(&g_orig_net_connected))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(conn));
            }
        }
        if (mesh && g_wayline_add && g_wayline_upload && g_network_table_var && g_net_owner &&
            CreateHook("WaylineMesh::Build", mesh, reinterpret_cast<void*>(&HookWaylineMesh),
                       reinterpret_cast<void**>(&g_orig_wayline_mesh))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(mesh));
        }
        // country neighbours by distance
        {
            const sig::Match bm = sig::Find("48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B 9A 88 33 00 00");  // country + 0x3388 (4.6.2)
            if (bm.count == 1 && CreateHook("Territory::Borders", bm.address, reinterpret_cast<void*>(&HookBorders),
                                            reinterpret_cast<void**>(&g_orig_borders))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(bm.address));
            }
            const sig::Match nm = sig::Find(
                "48 89 5C 24 10 57 48 83 EC 20 4C 8D 41 40 48 8B DA 48 83 E9 80 4C 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 4C 8B 40 18 "
                "48 8B F8 48 8D 48 18 41 FF 50 08 84 C0 0F 84 ?? ?? ?? ?? 48 8B 4B 08 48 83 F9 04");
            if (nm.count == 1 && CreateHook("Trigger::is_neighbor_of", nm.address, reinterpret_cast<void*>(&HookNeighborOf),
                                            reinterpret_cast<void**>(&g_orig_neighbor_of))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(nm.address));
            }
            // ComponentTemplate::IsAvailableToCountry (anchor knowledge by available warp / wormhole components)
            const sig::Match cm = sig::Find(
                "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 60 41 8B F8 "
                "48 8B DA 4C 8B F9");
            FTL_LOG("sig %-26s matches=%d rva=0x%llx", "Component::IsAvailable", cm.count,
                    static_cast<unsigned long long>(cm.address ? cm.address - sig::ModuleBase() : 0));
            if (cm.count == 1) g_comp_available = reinterpret_cast<CompAvailableFn>(cm.address);
            const sig::Match um = sig::Find("48 83 EC 38 48 8B 41 10 44 0F B6 88 20 39 00 00");  // country + 0x3920 (4.6.2)
            if (um.count == 1 && CreateHook("Relations::UpdateNeighbours", um.address, reinterpret_cast<void*>(&HookUpdateNeighbours),
                                            reinterpret_cast<void**>(&g_orig_update_neighbours))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(um.address));
            }
            // any_country_neighbor_to_system: the two ForEachNeighbour calls (CALL at +0x12)
            const auto calls = sig::FindAll("4C 8B 05 ?? ?? ?? ?? 48 8D 94 24 90 00 00 00 48 8B C8 E8", 4);
            int ok_calls = 0;
            for (std::uintptr_t c : calls) {
                if (CallTarget(c + 0x12) != fen) continue;
                (ok_calls == 0 ? g_nts_ret1 : g_nts_ret2) = c + 0x12 + 5;
                if (++ok_calls == 2) break;
            }
            FTL_LOG("neighbours: borders %d, is_neighbor_of %d, neighbor_to_system calls %d (ForEachNeighbour hook %s)", bm.count,
                    nm.count, ok_calls, g_orig_for_each_neighbour ? "on" : "OFF");
        }
        const std::uintptr_t hdraw = WsAddr("HyperlaneMesh::Draw"), wdraw = WsAddr("WaylineLines::Draw");
        if (hdraw && wdraw && *reinterpret_cast<const unsigned char*>(wdraw + 0x34) == 0x48 &&
            *reinterpret_cast<const unsigned char*>(wdraw + 0x35) == 0x8b &&
            *reinterpret_cast<const unsigned char*>(wdraw + 0x36) == 0x1d) {
            g_map_view_var = sig::RipTarget(wdraw + 0x37, wdraw + 0x3b);
            g_wayline_draw = reinterpret_cast<WaylineDrawFn>(wdraw);
            if (CreateHook("HyperlaneMesh::Draw", hdraw, reinterpret_cast<void*>(&HookHyperlaneDraw),
                           reinterpret_cast<void**>(&g_orig_hyperlane_draw))) {
                g_hyperlane_draw_addr = hdraw;
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(hdraw));
            }
        }
        FTL_LOG("waystations: wayline draw without hyperlanes %s (map view var %p)", g_wayline_draw ? "on" : "NOT FOUND",
                reinterpret_cast<void*>(g_map_view_var));
        FTL_LOG("waystations: neighbour calls %s, connected %p, mesh %p, add %p, upload %p, network table var %p",
                calls_ok ? "ok" : "NOT FOUND", reinterpret_cast<void*>(conn), reinterpret_cast<void*>(mesh),
                reinterpret_cast<void*>(add), reinterpret_cast<void*>(g_wayline_upload),
                reinterpret_cast<void*>(g_network_table_var));
    }
    for (Target& t : g_inh_targets) {
        const sig::Match m = sig::Find(t.sig);
        // String::Dtor has three identical copies: any of them
        if (m.count == 1 || (m.count > 1 && std::strcmp(t.name, "String::Dtor") == 0)) t.address = m.address;
        if (m.count != 1) FTL_LOG("sig %s: %d matches", t.name, m.count);
    }
    auto InhAddr = [](const char* name) -> std::uintptr_t {
        for (const Target& t : g_inh_targets) {
            if (std::strcmp(t.name, name) == 0) return t.address;
        }
        return 0;
    };
    g_clear_orders = reinterpret_cast<ClearOrdersFn>(InhAddr("Fleet::ClearOrders"));
    g_clear_queue = reinterpret_cast<ClearQueueFn>(InhAddr("Fleet::ClearOrderQueue"));
    g_move_stop = reinterpret_cast<MoveStopFn>(InhAddr("Movement::Stop"));
    g_create_message = reinterpret_cast<CreateMessageFn>(InhAddr("CreateMessage"));
    g_msg_add_var = reinterpret_cast<AddVarFn>(InhAddr("Message::AddVar"));
    g_post_message = reinterpret_cast<PostMessageFn>(InhAddr("PostMessage"));
    g_str_dtor = reinterpret_cast<StrDtorFn>(InhAddr("String::Dtor"));
    if (const std::uintptr_t ml = InhAddr("MessageManagerLoad")) g_msg_mgr_var = sig::RipTarget(ml + 23, ml + 27);
    FTL_LOG("inhibitor: orders %p/%p/%p, message %p/%p/%p, manager var %p", reinterpret_cast<void*>(g_clear_orders),
            reinterpret_cast<void*>(g_clear_queue), reinterpret_cast<void*>(g_move_stop),
            reinterpret_cast<void*>(g_create_message), reinterpret_cast<void*>(g_msg_add_var),
            reinterpret_cast<void*>(g_post_message), reinterpret_cast<void*>(g_msg_mgr_var));
    created &= CreateHook("CountryKnowsBypass", Addr("CountryKnowsBypass"), reinterpret_cast<void*>(&HookKnowsBypass),
                          reinterpret_cast<void**>(&g_orig_knows_bypass));
    created &= CreateHook("GalaxyMap::BuildBypassIcons", Addr("GalaxyMap::BuildBypassIcons"),
                          reinterpret_cast<void*>(&HookBuildIcons), reinterpret_cast<void**>(&g_orig_build_icons));
    created &= CreateHook("RegisterBypassInSystem", Addr("RegisterBypassInSystem"),
                          reinterpret_cast<void*>(&HookRegisterBypass),
                          reinterpret_cast<void**>(&g_orig_register_bypass));
    created &= CreateHook("BypassType::ParseKey", Addr("BypassType::ParseKey"),
                          reinterpret_cast<void*>(&HookParseKey), reinterpret_cast<void**>(&g_orig_parse_key));
    created &= CreateHook("GetConnections", Addr("GetConnections"), reinterpret_cast<void*>(&HookGetConnections),
                          reinterpret_cast<void**>(&g_orig_get_connections));
    created &= CreateHook("CanConnect", Addr("CanConnect"), reinterpret_cast<void*>(&HookCanConnect),
                          reinterpret_cast<void**>(&g_orig_can_connect));
    // FTL mode of the game (galaxy setup setting ftl_mode).
    g_ftl_mode_token = MakeToken("ftl_mode");
    g_ftl_reveng_token = MakeToken("ftl_reverse_eng");
    FTL_LOG("ftl mode: token ftl_mode = %d, ftl_reverse_eng = %d", g_ftl_mode_token, g_ftl_reveng_token);
    created &= g_ftl_mode_token >= 0;
    created &= CreateHook("GalaxySetup::ctor", Addr("GalaxySetup::ctor"), reinterpret_cast<void*>(&HookSetupCtor),
                          reinterpret_cast<void**>(&g_orig_setup_ctor));
    created &= CreateHook("GalaxySetup::copy", Addr("GalaxySetup::copy"), reinterpret_cast<void*>(&HookSetupCopy),
                          reinterpret_cast<void**>(&g_orig_setup_copy));
    created &= CreateHook("GameState::ApplyGalaxySetup", Addr("GameState::ApplyGalaxySetup"),
                          reinterpret_cast<void*>(&HookApplySetup), reinterpret_cast<void**>(&g_orig_apply_setup));
    created &= CreateHook("GalaxySetup::Write", Addr("GalaxySetup::Write"), reinterpret_cast<void*>(&HookSetupWrite),
                          reinterpret_cast<void**>(&g_orig_setup_write));
    created &= CreateHook("GalaxySetup::ReadKey", Addr("GalaxySetup::ReadKey"),
                          reinterpret_cast<void*>(&HookSetupReadKey), reinterpret_cast<void**>(&g_orig_setup_read));
    created &= CreateHook("GalaxySetupValueType", Addr("GalaxySetupValueType"),
                          reinterpret_cast<void*>(&HookSetupValueType), reinterpret_cast<void**>(&g_orig_setup_value_type));
    created &= CreateHook("GalaxySetupGetInt", Addr("GalaxySetupGetInt"), reinterpret_cast<void*>(&HookSetupGetInt),
                          reinterpret_cast<void**>(&g_orig_setup_get_int));
    // FTL method of empires (optional group).
    g_ftl_method_on = ResolveFtlMethod();
    if (g_ftl_method_on) {
        g_ftl_method_token = MakeToken("ftl_method");
        FTL_LOG("ftl method: token ftl_method = %d", g_ftl_method_token);
        bool ok = g_ftl_method_token >= 0;
        struct H { const char* name; void* detour; void** orig; };
        const H hs[] = {
            {"Design::ctor", reinterpret_cast<void*>(&HookDesignCtor), reinterpret_cast<void**>(&g_orig_design_ctor)},
            {"Design::ctorArgs", reinterpret_cast<void*>(&HookDesignCtorArgs), reinterpret_cast<void**>(&g_orig_design_ctor_args)},
            {"Design::copy", reinterpret_cast<void*>(&HookDesignCopy), reinterpret_cast<void**>(&g_orig_design_copy)},
            {"Design::copyReset", reinterpret_cast<void*>(&HookDesignCopyReset), reinterpret_cast<void**>(&g_orig_design_copy_reset)},
            {"Design::move", reinterpret_cast<void*>(&HookDesignMove), reinterpret_cast<void**>(&g_orig_design_move)},
            {"Design::assign", reinterpret_cast<void*>(&HookDesignAssign), reinterpret_cast<void**>(&g_orig_design_assign)},
            {"Design::moveAssign", reinterpret_cast<void*>(&HookDesignMoveAssign), reinterpret_cast<void**>(&g_orig_design_move_assign)},
            {"Design::Write", reinterpret_cast<void*>(&HookDesignWrite), reinterpret_cast<void**>(&g_orig_design_write)},
            {"Design::ReadToken", reinterpret_cast<void*>(&HookDesignRead), reinterpret_cast<void**>(&g_orig_design_read)},
            {"ApplyDesignToCountry", reinterpret_cast<void*>(&HookApplyDesign), reinterpret_cast<void**>(&g_orig_apply_design)},
            {"RandomizeDesign", reinterpret_cast<void*>(&HookRandomizeDesign), reinterpret_cast<void**>(&g_orig_randomize_design)},
            {"DesignerView::ctor", reinterpret_cast<void*>(&HookViewCtor), reinterpret_cast<void**>(&g_orig_view_ctor)},
            {"DesignerView::OnMenuClick", reinterpret_cast<void*>(&HookViewClick), reinterpret_cast<void**>(&g_orig_view_click)},
            {"DesignerView::OpenEditor", reinterpret_cast<void*>(&HookViewOpen), reinterpret_cast<void**>(&g_orig_view_open)},
            {"DesignerView::Update", reinterpret_cast<void*>(&HookViewUpdate), reinterpret_cast<void**>(&g_orig_view_update)},
            {"DesignerView::Close", reinterpret_cast<void*>(&HookViewClose), reinterpret_cast<void**>(&g_orig_view_close)},
            {"DesignerView::dtor", reinterpret_cast<void*>(&HookViewDtor), reinterpret_cast<void**>(&g_orig_view_dtor)},
            {"ValidateDesignEditor", reinterpret_cast<void*>(&HookValidate), reinterpret_cast<void**>(&g_orig_validate)},
        };
        for (const H& h : hs) {
            if (ok) ok = CreateHook(h.name, OptAddr(h.name), h.detour, h.orig);
        }
        if (!ok) {
            for (const H& h : hs) MH_RemoveHook(reinterpret_cast<LPVOID>(OptAddr(h.name)));
            g_ftl_method_on = false;
            FTL_LOG("ftl method: hooks not created: feature disabled");
        } else {
            for (const H& h : hs) MH_QueueEnableHook(reinterpret_cast<LPVOID>(OptAddr(h.name)));
            // the FTL method in the empire preview (optional)
            const sig::Match pm = sig::Find(g_preview_targets[0].sig);
            FTL_LOG("sig %-26s matches=%d rva=0x%llx", g_preview_targets[0].name, pm.count,
                    static_cast<unsigned long long>(pm.address ? pm.address - sig::ModuleBase() : 0));
            if (pm.count == 1 && CreateHook("SpeciesPreview::Fill", pm.address, reinterpret_cast<void*>(&HookPreviewFill),
                                            reinterpret_cast<void**>(&g_orig_preview_fill))) {
                g_preview_targets[0].address = pm.address;
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(pm.address));
            } else {
                FTL_LOG("empire preview: the FTL method is not shown on this build");
            }
        }
    } else {
        FTL_LOG("ftl method: signatures not found: the designer tab is disabled");
    }
    // FTL reverse engineering (optional group).
    g_re_on = ResolveReverseEngineering();
    if (g_re_on) {
        bool ok = CreateHook("DebrisAnalyze", ReAddr("DebrisAnalyze"), reinterpret_cast<void*>(&HookDebrisAnalyze),
                             reinterpret_cast<void**>(&g_orig_debris));
        if (ok) ok = CreateHook("TechStatus::AddProgress", ReAddr("TechStatus::AddProgress"),
                                reinterpret_cast<void*>(&HookAddProgress), reinterpret_cast<void**>(&g_orig_add_progress));
        if (ok) ok = CreateHook("TechStatus::AddOption", ReAddr("TechStatus::AddOption"),
                                reinterpret_cast<void*>(&HookAddOption), reinterpret_cast<void**>(&g_orig_add_option));
        if (ok) ok = CreateHook("TechReq::Reversible", ReAddr("TechReq::Reversible"),
                                reinterpret_cast<void*>(&HookTechReqReversible), reinterpret_cast<void**>(&g_orig_tech_req));
        const char* const names[] = {"DebrisAnalyze", "TechStatus::AddProgress", "TechStatus::AddOption",
                                     "TechReq::Reversible"};
        for (const char* hn : names) {
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(ReAddr(hn)));
            } else {
                MH_RemoveHook(reinterpret_cast<LPVOID>(ReAddr(hn)));
            }
        }
        if (!ok) g_re_on = false;
    }
    if (!g_re_on) FTL_LOG("ftl reverse engineering: not available on this build");
    if (!ResolveMegaTable()) FTL_LOG("wormhole gate: megastructure table not found (link wormholes stay where spawned)");
    // Unlink through the Link action (own system as target).
    {
        const sig::Match m = sig::Find(
            "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 54 41 55 41 56 41 57 48 8D AC 24 D0 FB FF FF");
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", "StartScriptedAction", m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count == 1 && CreateHook("StartScriptedAction", m.address, reinterpret_cast<void*>(&HookStartAction),
                                       reinterpret_cast<void**>(&g_orig_start_action))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // Path caches of countries by distance for empires without hyperlanes.
    {
        const auto all = sig::FindAll(
            "48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55 41 56 41 57 48 8D 6C 24 C1 48 81 EC B0 00 00 00 49 8B F1 "
            "4D 8B F0 48 8B FA 4C 8B D1 83 B9 84 39 00 00 00 75 15 48 C7 02 60 79 FE FF B9 FF FF 00 00 66 89 4A 08 "
            "E9 7C 02 00 00 48 8D 99 ?? 39 00 00 4C 8D B9 ?? ?? 00 00 45 8B 40 08 41 8B 49 08",  // country + 0x3984 (4.6.2)
            8);
        FTL_LOG("sig %-26s matches=%zu", "Country::PathCache", all.size());
        if (all.size() == 4) {
            void* hooks[4] = {reinterpret_cast<void*>(&HookPathCache0), reinterpret_cast<void*>(&HookPathCache1),
                              reinterpret_cast<void*>(&HookPathCache2), reinterpret_cast<void*>(&HookPathCache3)};
            for (int i = 0; i < 4; ++i) {
                if (CreateHook("Country::PathCache", all[i], hooks[i], reinterpret_cast<void**>(&g_orig_path_cache[i]))) {
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(all[i]));
                }
            }
            // edge filters of the country path searches (all three, or the straight-distance answers stay)
            const char* const fsig[3] = {
                "48 89 5C 24 18 48 89 6C 24 20 56 57 41 54 41 56 41 57 48 83 EC 20 4C 8B 31 4D 8B E1 41 8B D8 4C 3B F2 "
                "0F 84 2F 01 00 00",
                "48 89 5C 24 10 4C 89 4C 24 20 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 20 4C 8B 31 41 8B D8 4C 3B F2 "
                "0F 84 5A 01 00 00",
                "48 89 5C 24 18 48 89 6C 24 20 56 57 41 54 41 56 41 57 48 83 EC 20 4C 8B 31 4D 8B E1 41 8B D8 4C 3B F2 "
                "0F 84 3C 01 00 00"};
            void* fhooks[3] = {reinterpret_cast<void*>(&HookEdgeFilterAB), reinterpret_cast<void*>(&HookEdgeFilterB2),
                               reinterpret_cast<void*>(&HookEdgeFilterC)};
            std::uintptr_t faddr[3] = {};
            bool fok = true;
            for (int i = 0; i < 3; ++i) {
                const sig::Match m = sig::Find(fsig[i]);
                FTL_LOG("sig %-26s matches=%d rva=0x%llx", i == 0 ? "PathSearch::EdgeFilterAB" : i == 1 ? "PathSearch::EdgeFilterB2" : "PathSearch::EdgeFilterC",
                        m.count, static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
                fok = fok && m.count == 1;
                faddr[i] = m.count == 1 ? m.address : 0;
            }
            for (int i = 0; i < 3 && fok; ++i) {
                fok = CreateHook("PathSearch::EdgeFilter", faddr[i], fhooks[i], reinterpret_cast<void**>(&g_orig_edge_filter[i]));
            }
            // variables of the edge cost (anchor edges cost like hyperlanes of the same length); optional
            const sig::Match ec = sig::Find(
                "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 49 63 D9 48 8B F9 8B 8A 5C 06 00 00 48 8B F2 3B D9 0F 8D "
                "?? ?? ?? ?? 48 8B 82 50 06 00 00 4C 8B C3 48 8B 1D ?? ?? ?? ?? 4C 8B 15 ?? ?? ?? ?? 48 81 C3 A0 86 01 00");
            FTL_LOG("sig %-26s matches=%d rva=0x%llx", "PathSearch::EdgeCost", ec.count,
                    static_cast<unsigned long long>(ec.address ? ec.address - sig::ModuleBase() : 0));
            if (ec.count == 1) {  // same function as EstimatePathStepTime (hooked there): only its variables
                g_edge_cost_base_var = sig::RipTarget(ec.address + 0x33, ec.address + 0x37);
                g_edge_cost_divisor_var = sig::RipTarget(ec.address + 0x3a, ec.address + 0x3e);
            }
            if (fok) {
                for (int i = 0; i < 3; ++i) MH_QueueEnableHook(reinterpret_cast<LPVOID>(faddr[i]));
                g_country_ftl_paths.store(true, std::memory_order_relaxed);
                FTL_LOG("country paths: warp / wormhole countries use their own edges (anchors within NEIGHBOR_DISTANCE)");
            } else {
                FTL_LOG("country paths: edge filters not available (straight-distance answers stay)");
            }
        }
    }
    // Script trigger distance (max_jumps / max_distance) for empires without hyperlanes.
    {
        const sig::Match tr = sig::Find(
            "48 89 5C 24 18 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 A0 FE FF FF 48 81 EC 60 02 00 00 "
            "4C 8B F2 48 8B D9 4C 8D B9 80 00 00 00 80 B9 18 02 00 00 00");
        const std::uintptr_t gj = tr.count == 1 ? CallTarget(tr.address + 0x866) : 0;
        const std::uintptr_t pd = tr.count == 1 ? CallTarget(tr.address + 0x769) : 0;
        FTL_LOG("sig %-26s matches=%d, GetJumps %p, PathDistance %p", "Trigger::distance", tr.count,
                reinterpret_cast<void*>(gj), reinterpret_cast<void*>(pd));
        if (gj != 0 && pd != 0) {
            g_trig_jumps_ret = tr.address + 0x866 + 5;
            g_trig_dist_ret = tr.address + 0x769 + 5;
            bool ok = CreateHook("Country::GetJumps", gj, reinterpret_cast<void*>(&HookGetJumps),
                                 reinterpret_cast<void**>(&g_orig_get_jumps));
            ok = ok && CreateHook("PathDistance", pd, reinterpret_cast<void*>(&HookPathDistance),
                                  reinterpret_cast<void**>(&g_orig_path_distance));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(gj));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(pd));
            }
            // AI Jump order around inhibitors: AI::TryJumpDrive and its GetJumps call
            const sig::Match aj = sig::Find(
                "44 88 44 24 18 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 F8 48 81 EC 08 01 00 00 "
                "48 8B FA 48 8B D9 48 8D 4A 18 48 8B 01 FF 50 20");
            std::uintptr_t call = 0;
            if (aj.count == 1) {
                const auto* f = reinterpret_cast<const unsigned char*>(aj.address);
                for (int i = 0x40; i < 0x540 && call == 0; ++i) {
                    if (f[i] == 0xE8 && CallTarget(aj.address + i) == gj) call = aj.address + i;
                }
            }
            FTL_LOG("sig %-26s matches=%d, GetJumps call %s", "AI::TryJumpDrive", aj.count, call ? "found" : "NOT FOUND");
            if (ok && call != 0 && CreateHook("AI::TryJumpDrive", aj.address, reinterpret_cast<void*>(&HookAiJump),
                                              reinterpret_cast<void**>(&g_orig_ai_jump))) {
                g_ai_jump_ret = call + 5;
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(aj.address));
            }
        }
    }
    // Automated orders: pause failed target picks (needs the daily counter, below).
    const sig::Match auto_pick = sig::Find(
        "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 55 41 56 41 57 48 8D 6C 24 B9 48 81 EC 90 00 00 00 48 8B F2 48 8B F9 E8");
    // AI asks for Wormhole Station Access in its trade deal proposals.
    {
        const sig::Match fw = sig::Find("41 54 41 55 41 57 48 83 EC 30 48 8B 15 ?? ?? ?? ?? 4C 8B E1");
        const sig::Match ap = sig::Find(
            "48 89 5C 24 10 48 89 74 24 18 55 57 41 54 41 56 41 57 48 8D AC 24 90 FD FF FF 48 81 EC 70 03 00 00 41 8B F8");
        const sig::Match bl = sig::Find("40 56 57 41 57 48 83 EC 40 4C 8B 0D");
        const sig::Match pb = sig::Find("49 8D 4E 58 48 8D 95 78 13 00 00 E8");
        // Database getters share one template (139 matches): take the one whose loader (call at + 0x5d) reads the
        // string "common/tradable_actions" (MOV EDX, [string + 0x10] at loader + 0x57).
        sig::Match db{};
        {
            const std::uintptr_t str = sig::FindCString("common/tradable_actions");
            const auto cands = sig::FindAll("40 53 48 83 EC 20 48 8B 1D ?? ?? ?? ?? 48 85 DB 74 24 48 8D 8B 98 00 00 00 E8", 400);
            for (const std::uintptr_t c : cands) {
                const auto* call = reinterpret_cast<const unsigned char*>(c + 0x5d);
                if (str == 0 || call[0] != 0xE8) continue;
                const std::uintptr_t loader = CallTarget(c + 0x5d);
                const auto* m = reinterpret_cast<const unsigned char*>(loader + 0x57);
                if (loader != 0 && m[0] == 0x8B && m[1] == 0x15 && sig::RipTarget(loader + 0x59, loader + 0x5d) == str + 0x10) {
                    db.address = c;
                    ++db.count;
                }
            }
        }
        FTL_LOG("ai deals: fill war %d, action potential %d, balance %d, push site %d, tradable db %d", fw.count, ap.count, bl.count,
                pb.count, db.count);
        if (fw.count == 1 && ap.count == 1 && bl.count == 1 && pb.count >= 1 && db.count == 1) {
            g_action_potential = reinterpret_cast<ActionPotentialFn>(ap.address);
            g_deal_balance = reinterpret_cast<DealBalanceFn>(bl.address);
            g_ptr_push = reinterpret_cast<PtrPushFn>(CallTarget(pb.address + 11));
            g_tradable_db_var = sig::RipTarget(db.address + 9, db.address + 0xd);
            const sig::Match sv = sig::Find(
                "4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 28 FC FF FF 48 81 EC D8 04 00 00 4D 8B D0");
            FTL_LOG("ai deals: side value %d", sv.count);
            if (sv.count == 1 && CreateHook("Deal::SideValue", sv.address, reinterpret_cast<void*>(&HookDealSideValue),
                                            reinterpret_cast<void**>(&g_orig_deal_side_value))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(sv.address));
            }
            if (CreateHook("AI::DealFillWar", fw.address, reinterpret_cast<void*>(&HookAiFillWar),
                           reinterpret_cast<void**>(&g_orig_ai_fill_war))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(fw.address));
            }
        }
    }
    // Mixed FTL fleets: daily split, create_ship, fleet manager design list (4.6.2 signatures).
    {
        const sig::Match du = sig::Find("48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 B8 18 2B 00 00");
        const sig::Match mc = sig::Find("48 89 5C 24 10 48 89 74 24 18 48 89 4C 24 08 57 48 83 EC 20 49 8B F9 4D 8B 48 08");
        const sig::Match cs = sig::Find("48 89 54 24 10 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 C8 F5 FF FF");
        const sig::Match ff = sig::Find(
            "4C 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 81 EC A8 00 00 00 "
            "48 8D 6C 24 20 0F 29 75 70 4D 8B E8 49 63 58 34");
        const sig::Match fa = sig::Find(
            "48 89 5C 24 10 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 60 05 00 00 4D 8B E8 4C 8B F2 4C 8B 21");
        const sig::Match av = sig::Find(
            "40 56 41 54 41 55 48 83 EC 40 4C 8B 05 ?? ?? ?? ?? 4C 8B E2 4C 8B E9 4D 85 C0 74 2B 8B 91 60 05 00 00");
        FTL_LOG("mixed fleets: daily %d, move-ships ctor %d, create_ship %d, fleet manager fill %d / append %d / add-design %d",
                du.count, mc.count, cs.count, ff.count, fa.count, av.count);
        if (du.count == 1 && mc.count == 1 && game::FleetTableVar() != 0 &&
            CreateHook("GameState::DailyUpdate", du.address, reinterpret_cast<void*>(&HookDailyUpdate),
                       reinterpret_cast<void**>(&g_orig_daily_update))) {
            g_move_ships_ctor = reinterpret_cast<MoveShipsCtorFn>(mc.address);
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(du.address));
            const sig::Match up = sig::Find("48 8B 90 C8 02 00 00 44 8B 42 18 41 81 F8 ?? ?? ?? ?? 74 ?? 41 81 F8 ?? ?? ?? ??");
            if (up.count == 1) {
                std::int32_t a = 0, b = 0;
                std::uint32_t off = 0;
                std::memcpy(&off, reinterpret_cast<const void*>(up.address + 3), 4);
                std::memcpy(&a, reinterpret_cast<const void*>(up.address + 0xe), 4);
                std::memcpy(&b, reinterpret_cast<const void*>(up.address + 0x17), 4);
                g_upgrade_order_off = off;
                g_upgrade_order_a = a;
                g_upgrade_order_b = b;
            }
            FTL_LOG("mixed fleets: is_upgrading %d (order + 0x%x, types 0x%x / 0x%x)", up.count, g_upgrade_order_off,
                    g_upgrade_order_a, g_upgrade_order_b);
            FTL_LOG("auto orders: sig AutoOrder::PickTarget matches=%d", auto_pick.count);
            if (auto_pick.count == 1 && CreateHook("AutoOrder::PickTarget", auto_pick.address, reinterpret_cast<void*>(&HookAutoPick),
                                                   reinterpret_cast<void**>(&g_orig_auto_pick))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(auto_pick.address));
            }
        }
        if (cs.count == 1 && CreateHook("Effect::create_ship", cs.address, reinterpret_cast<void*>(&HookCreateShip),
                                        reinterpret_cast<void**>(&g_orig_create_ship))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(cs.address));
        }
        // design table: AppendAvailableDesigns + 0x46 "4C 8B 05 disp32"; template table: AddDesign IsValid + 0xa4 "48 8B 15 disp32"
        if (fa.count == 1 && ff.count == 1) {
            const auto* f = reinterpret_cast<const unsigned char*>(fa.address);
            if (f[0x46] == 0x4C && f[0x47] == 0x8B && f[0x48] == 0x05) g_design_table_var = sig::RipTarget(fa.address + 0x49, fa.address + 0x4d);
            if (g_design_table_var != 0 &&
                CreateHook("FleetManager::Fill", ff.address, reinterpret_cast<void*>(&HookFmFill), reinterpret_cast<void**>(&g_orig_fm_fill)) &&
                CreateHook("FleetManager::AppendDesigns", fa.address, reinterpret_cast<void*>(&HookFmAppend),
                           reinterpret_cast<void**>(&g_orig_fm_append))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(ff.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(fa.address));
            }
        }
        if (av.count == 1) {
            const auto* f = reinterpret_cast<const unsigned char*>(av.address);
            if (f[0xa4] == 0x48 && f[0xa5] == 0x8B && f[0xa6] == 0x15) g_template_table_var = sig::RipTarget(av.address + 0xa7, av.address + 0xab);
            if (g_template_table_var != 0 && CreateHook("AddDesignToFleetTemplate::IsValid", av.address,
                                                        reinterpret_cast<void*>(&HookAddDesignValid),
                                                        reinterpret_cast<void**>(&g_orig_add_design_valid))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(av.address));
            }
        }
        FTL_LOG("mixed fleets: split %s, fleet manager filter %s (design table %s, template table %s)",
                g_move_ships_ctor ? "on" : "OFF", g_orig_fm_append ? "on" : "OFF", g_design_table_var ? "ok" : "NOT FOUND",
                g_template_table_var ? "ok" : "NOT FOUND");
    }
    // Outpost influence cost by distance for empires without hyperlanes.
    {
        const sig::Match m = sig::Find(
            "48 89 5C 24 18 4C 89 4C 24 20 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 C0 FE FF FF 48 81 EC 40 02 00 00 49 8B F8 48 8B DA");
        const std::uintptr_t jf = m.count == 1 ? CallTarget(m.address + 0xca) : 0;
        FTL_LOG("sig %-26s matches=%d, jumps-from-empire %p", "OutpostCost", m.count, reinterpret_cast<void*>(jf));
        // ClaimCost +0xb2: CALL JumpsFromEmpire (same target)
        const sig::Match cl = sig::Find(
            "48 89 5C 24 20 4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 00 FF FF FF "
            "48 81 EC 00 02 00 00 49 63 F1 4D 8B E0 48 8B FA 48 8B D9");
        if (cl.count == 1 && jf != 0 && CallTarget(cl.address + 0xb2) == jf) {
            g_claim_jumps_ret = cl.address + 0xb2 + 5;
        } else {
            FTL_LOG("claim cost: not found (claims keep the hyperlane distance)");
        }
        if (jf != 0) {
            g_outpost_jumps_ret = m.address + 0xca + 5;
            if (CreateHook("JumpsFromEmpire", jf, reinterpret_cast<void*>(&HookJumpsFromEmpire),
                           reinterpret_cast<void**>(&g_orig_jumps_from_empire))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(jf));
            }
        }
    }
    // Sectors by distance for empires without hyperlanes.
    {
        const sig::Match pr = sig::Find("40 53 55 57 41 55 48 83 EC 58 48 8B 15 ?? ?? ?? ??");
        const sig::Match as = sig::Find(
            "48 89 54 24 10 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 C8 FE FF FF 48 81 EC 38 02 00 00 4C 8B F9");
        const sig::Match c1 = sig::Find(
            "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 B8 F0 12 00 00 E8 ?? ?? ?? ?? "
            "48 2B E0 48 8D 6C 24 30 48 89 9D 08 13 00 00 0F 29 B5 B0 12 00 00 4D 8B F8 4C 8B EA 4C 8B E1");
        const sig::Match c2 = sig::Find(
            "4C 89 4C 24 20 4C 89 44 24 18 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 B8 F0 12 00 00 E8 ?? ?? ?? ?? "
            "48 2B E0 48 8D 6C 24 30 48 89 9D 08 13 00 00 0F 29 B5 B0 12 00 00 4D 8B F8 4C 8B EA 48 8B F9");
        FTL_LOG("sig sectors: prune %d, assign %d, capital %d / %d", pr.count, as.count, c1.count, c2.count);
        if (pr.count == 1 && as.count == 1 && c1.count == 1 && c2.count == 1) {
            const std::uintptr_t a_prune = CallTarget(pr.address + 0x20b);
            const std::uintptr_t a_assign = CallTarget(as.address + 0x34e);
            const std::uintptr_t a_cap = CallTarget(c1.address + 0xb4a);
            const std::uintptr_t a_cap2 = CallTarget(c2.address + 0xb12);
            const std::uintptr_t a_jm = CallTarget(c1.address + 0xb03);
            const std::uintptr_t a_jm2 = CallTarget(c2.address + 0xacb);
            if (a_prune && a_assign && a_cap && a_cap == a_cap2 && a_jm && a_jm == a_jm2) {
                g_jm_ret1 = c1.address + 0xb03 + 5;
                g_jm_addr = a_jm;
                g_jm_ret2 = c2.address + 0xacb + 5;
                bool ok = CreateHook("SectorAStar::Prune", a_prune, reinterpret_cast<void*>(&HookSectorPrune),
                                     reinterpret_cast<void**>(&g_orig_sector_prune));
                ok = ok && CreateHook("SectorAStar::Assign", a_assign, reinterpret_cast<void*>(&HookSectorAssign),
                                      reinterpret_cast<void**>(&g_orig_sector_assign));
                ok = ok && CreateHook("SectorAStar::Capital", a_cap, reinterpret_cast<void*>(&HookSectorCapital),
                                      reinterpret_cast<void**>(&g_orig_sector_capital));
                ok = ok && CreateHook("JumpMatrix::Get", a_jm, reinterpret_cast<void*>(&HookJumpMatrix),
                                      reinterpret_cast<void**>(&g_orig_jump_matrix));
                if (ok) {
                    for (std::uintptr_t t : {a_prune, a_assign, a_cap, a_jm}) MH_QueueEnableHook(reinterpret_cast<LPVOID>(t));
                }
            } else {
                FTL_LOG("sectors: unexpected call targets (prune %p assign %p capital %p/%p matrix %p/%p)",
                        reinterpret_cast<void*>(a_prune), reinterpret_cast<void*>(a_assign), reinterpret_cast<void*>(a_cap),
                        reinterpret_cast<void*>(a_cap2), reinterpret_cast<void*>(a_jm), reinterpret_cast<void*>(a_jm2));
            }
        }
    }
    // AI transport path, threat sort and target border multipliers of warp / wormhole countries.
    {
        const sig::Match tc = sig::Find("48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 D8 EF FF FF B8 28 11 00 00 E8 ?? ?? ?? ?? 48 2B E0 48 8B F2");
        const sig::Match cost = sig::Find("40 53 48 83 EC 20 48 8B D9 44 3B 8A 5C 06 00 00 7C 10 48 C7 01 00 00 00 00 48 8B C1 48 83 C4 20 5B C3");
        const sig::Match ts = sig::Find("48 89 5C 24 20 4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 30 F0 FF FF B8 D0 10 00 00");
        const sig::Match sc = sig::Find("48 89 4C 24 08 53 56 57 41 56 48 83 EC 68 48 8B F2 49 8B D8 48 8B 15 ?? ?? ?? ?? 48 8B F9 48 85 D2 74 2A 44 8B 41 18");
        FTL_LOG("sig AI routes: transport caller %d, transport cost %d, threat sort %d, target score %d", tc.count, cost.count, ts.count,
                sc.count);
        const auto* tcb = reinterpret_cast<const unsigned char*>(tc.address);
        if (tc.count == 1 && cost.count == 1 && tcb[0x356] == 0xE8) {
            const std::uintptr_t tp = CallTarget(tc.address + 0x356);
            bool ok = CreateHook("TransportPath", tp, reinterpret_cast<void*>(&HookTransportPath),
                                 reinterpret_cast<void**>(&g_orig_transport_path));
            ok = ok && CreateHook("TransportEdgeCost", cost.address, reinterpret_cast<void*>(&HookTransportCost),
                                  reinterpret_cast<void**>(&g_orig_transport_cost));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(tp));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(cost.address));
            }
        }
        const auto* tsb = reinterpret_cast<const unsigned char*>(ts.address);
        if (ts.count == 1 && tsb[0x2b9] == 0xE8 && g_jm_addr != 0 && CallTarget(ts.address + 0x2b9) == g_jm_addr) {
            g_jm_ret_threat = ts.address + 0x2b9 + 5;
            if (CreateHook("ThreatSort", ts.address, reinterpret_cast<void*>(&HookThreatSort),
                           reinterpret_cast<void**>(&g_orig_threat_sort))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(ts.address));
            }
        } else {
            FTL_LOG("ai threat sort: not hooked (jump matrix %p)", reinterpret_cast<void*>(g_jm_addr));
        }
        const auto* scb = reinterpret_cast<const unsigned char*>(sc.address);
        auto imul_target = [&](std::size_t off) -> std::uintptr_t {
            // IMUL r64, [rip + disp32]: 4x 0F AF modrm disp32 (8 bytes)
            if ((scb[off] & 0xF0) != 0x40 || scb[off + 1] != 0x0F || scb[off + 2] != 0xAF) return 0;
            const std::int32_t disp = *reinterpret_cast<const std::int32_t*>(scb + off + 4);
            return sc.address + off + 8 + static_cast<std::intptr_t>(disp);
        };
        if (sc.count == 1 && scb[0x1c8] == 0xE8) {
            g_is_ally = reinterpret_cast<AllyFn>(CallTarget(sc.address + 0x1c8));
            g_mult_ally = imul_target(0x1ee);
            g_mult_occupied = imul_target(0x238);
            g_mult_own = imul_target(0x242);
            g_mult_noborder = imul_target(0x25d);
            FTL_LOG("ai target border: multipliers own %lld ally %lld no border %lld (Q15)",
                    static_cast<long long>(g_mult_own ? SafeReadPtr(g_mult_own) : -1),
                    static_cast<long long>(g_mult_ally ? SafeReadPtr(g_mult_ally) : -1),
                    static_cast<long long>(g_mult_noborder ? SafeReadPtr(g_mult_noborder) : -1));
            if (g_mult_ally && g_mult_occupied && g_mult_own && g_mult_noborder &&
                CreateHook("TargetScore", sc.address, reinterpret_cast<void*>(&HookTargetScore),
                           reinterpret_cast<void**>(&g_orig_target_score))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(sc.address));
            }
        }
    }
    // AI "interior" system of warp / wormhole countries.
    {
        const sig::Match m = sig::Find("48 89 5C 24 08 4C 8B 82 50 06 00 00 4C 63 9A 5C 06 00 00 49 C1 E3 05 4D 03 D8 4D 3B C3 74 56 48 8B 01");
        FTL_LOG("sig %-26s matches=%d", "IsInterior", m.count);
        if (m.count == 1 && CreateHook("IsInterior", m.address, reinterpret_cast<void*>(&HookIsInterior),
                                       reinterpret_cast<void**>(&g_orig_is_interior))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // AI conquest path of warp / wormhole countries.
    {
        const sig::Match p = sig::Find("48 89 5C 24 08 48 89 74 24 20 48 89 54 24 10 55 57 41 56 48 8D 6C 24 B9 48 81 EC E0 00 00 00 49 8B F9 49 8B F0 48 8B D9");
        const sig::Match c = sig::Find("40 53 48 83 EC 20 4D 8B D8 48 8B D9 44 3B 8A 5C 06 00 00 7C 10 48 C7 01 00 00 00 00 48 8B C1 48 83 C4 20 5B C3");
        FTL_LOG("sig %-26s path %d, edge cost %d", "ConquestPath", p.count, c.count);
        if (p.count == 1 && c.count == 1) {
            bool ok = CreateHook("ConquestPath", p.address, reinterpret_cast<void*>(&HookConquestPath),
                                 reinterpret_cast<void**>(&g_orig_conquest_path));
            ok = ok && CreateHook("ConquestEdgeCost", c.address, reinterpret_cast<void*>(&HookConquestCost),
                                  reinterpret_cast<void**>(&g_orig_conquest_cost));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(p.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(c.address));
            }
        }
    }
    // AI: enemy wormhole stations as "hostile fleet" targets.
    {
        const sig::Match m = sig::Find("48 89 5C 24 20 44 88 44 24 18 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 40 48 8B FA 48 8B D9 48 8B 49 08 48 8B 01 FF 50 30");
        const auto* b = reinterpret_cast<const unsigned char*>(m.address);
        const bool ok = m.count == 1 && b[0x1f3] == 0xE8;
        FTL_LOG("sig %-26s matches=%d, war test call %s", "HostileFleetsInSystem", m.count, ok ? "ok" : "unexpected");
        if (ok) {
            g_at_war = reinterpret_cast<AtWarFn>(CallTarget(m.address + 0x1f3));
            if (CreateHook("HostileFleetsInSystem", m.address, reinterpret_cast<void*>(&HookHostileFleets),
                           reinterpret_cast<void**>(&g_orig_hostile_fleets))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
            }
        }
    }
    // AI fleet target search by the fleet's FTL rules.
    {
        const sig::Match m = sig::Find(
            "48 8B C4 44 89 48 20 4C 89 40 18 48 89 50 10 55 53 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 B8 48 81 EC 48 01 00 00 0F 29 70 A8 48 8B F2");
        const auto* b = reinterpret_cast<const unsigned char*>(m.address);
        const bool ok_bytes = m.count == 1 && b[0x4bd] == 0xE8 && b[0x4f5] == 0xE8 && b[0x554] == 0xE8 && b[0x56b] == 0xE8 &&
                              b[0x57e] == 0xE8;
        FTL_LOG("sig %-26s matches=%d, call sites %s", "FleetTargetsBfs", m.count, ok_bytes ? "ok" : "unexpected");
        if (ok_bytes) {
            g_bfs_lane_ok = reinterpret_cast<BfsLaneOkFn>(CallTarget(m.address + 0x4bd));
            {
                const auto* lb = reinterpret_cast<const unsigned char*>(g_bfs_lane_ok);
                if (lb != nullptr && lb[0x161] == 0xE8) {
                    g_is_hostile = reinterpret_cast<IsHostileFn>(CallTarget(reinterpret_cast<std::uintptr_t>(g_bfs_lane_ok) + 0x161));
                }
                FTL_LOG("inhibitor: hostility test %p", reinterpret_cast<void*>(g_is_hostile));
            }
            g_bfs_safe = reinterpret_cast<BfsSafeFn>(CallTarget(m.address + 0x4f5));
            g_bfs_access = reinterpret_cast<BfsAccessFn>(CallTarget(m.address + 0x56b));
            g_bfs_enter = reinterpret_cast<BfsEnterFn>(CallTarget(m.address + 0x57e));
            if (CreateHook("FleetTargetsBfs", m.address, reinterpret_cast<void*>(&HookFleetBfs),
                           reinterpret_cast<void**>(&g_orig_fleet_bfs))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
            }
        }
    }
    // Fleet order texts: warp wind-up / wind-down, wormhole wind-down, station name at wormhole wind-up.
    {
        const sig::Match u = sig::Find(
            "48 89 5C 24 10 48 89 74 24 18 55 57 41 54 41 56 41 57 48 8D AC 24 20 FF FF FF 48 81 EC E0 01 00 00 45 0F B6 E0 48 8B DA 48 8B F1 83 B9 0C 01 00");
        const sig::Match w = sig::Find(
            "48 89 5C 24 10 55 56 57 41 56 41 57 48 8D AC 24 20 FF FF FF 48 81 EC E0 01 00 00 45 0F B6 F0 48 8B FA 48 8B F1 45 33 FF");
        const auto* ub = reinterpret_cast<const unsigned char*>(u.address);
        const auto* wb = reinterpret_cast<const unsigned char*>(w.address);
        const bool ok_bytes = u.count == 1 && w.count == 1 && ub[0x33d] == 0xE8 && ub[0x3a0] == 0xE8 && ub[0x388] == 0xE8 &&
                              ub[0x3b6] == 0xE8 && wb[0x236] == 0xE8 && wb[0x310] == 0xE8;
        FTL_LOG("sig %-26s windup %d, winddown %d, call sites %s", "FleetOrderTexts", u.count, w.count, ok_bytes ? "ok" : "unexpected");
        if (ok_bytes) {
            const std::uintptr_t tp = CallTarget(u.address + 0x33d);
            const std::uintptr_t kva = CallTarget(u.address + 0x388);
            const std::uintptr_t fa = CallTarget(u.address + 0x3b6);
            const std::uintptr_t kvb = CallTarget(w.address + 0x236);
            const std::uintptr_t fb = CallTarget(w.address + 0x310);
            const bool same_tp = CallTarget(u.address + 0x3a0) == tp;
            g_ret_type_param[0] = u.address + 0x33d + 5;
            g_ret_type_param[1] = u.address + 0x3a0 + 5;
            g_ret_key_view_a = u.address + 0x388 + 5;
            g_ret_format_a = u.address + 0x3b6 + 5;
            g_ret_key_view_b = w.address + 0x236 + 5;
            g_ret_format_b = w.address + 0x310 + 5;
            // the four callees must differ (one hook per function)
            const bool distinct = same_tp && kva != kvb && fa != fb && kva != fa && kvb != fb && fa != kvb && kva != fb;
            FTL_LOG("fleet order texts: type param %p, key view %p / %p, format %p / %p%s", reinterpret_cast<void*>(tp),
                    reinterpret_cast<void*>(kva), reinterpret_cast<void*>(kvb), reinterpret_cast<void*>(fa),
                    reinterpret_cast<void*>(fb), distinct ? "" : " (not distinct: left vanilla)");
            if (distinct) {
                bool ok = CreateHook("WindupText", u.address, reinterpret_cast<void*>(&HookWindupText),
                                     reinterpret_cast<void**>(&g_orig_windup_text));
                ok = ok && CreateHook("WinddownText", w.address, reinterpret_cast<void*>(&HookWinddownText),
                                      reinterpret_cast<void**>(&g_orig_winddown_text));
                ok = ok && CreateHook("BypassTypeParam", tp, reinterpret_cast<void*>(&HookTypeParam),
                                      reinterpret_cast<void**>(&g_orig_type_param));
                ok = ok && CreateHook("OrderKeyViewA", kva, reinterpret_cast<void*>(&HookKeyViewA),
                                      reinterpret_cast<void**>(&g_orig_key_view_a));
                ok = ok && CreateHook("OrderKeyViewB", kvb, reinterpret_cast<void*>(&HookKeyViewB),
                                      reinterpret_cast<void**>(&g_orig_key_view_b));
                ok = ok && CreateHook("OrderFormatA", fa, reinterpret_cast<void*>(&HookFormatA),
                                      reinterpret_cast<void**>(&g_orig_format_a));
                ok = ok && CreateHook("OrderFormatB", fb, reinterpret_cast<void*>(&HookFormatB),
                                      reinterpret_cast<void**>(&g_orig_format_b));
                if (ok) {
                    for (std::uintptr_t a : {u.address, w.address, tp, kva, kvb, fa, fb}) MH_QueueEnableHook(reinterpret_cast<LPVOID>(a));
                }
            }
        }
    }
    // Fleet UI: "Wormhole entry" instead of the anchor for wormhole fleets.
    {
        const sig::Match m = sig::Find(
            "48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 C8 FE FF FF 48 81 EC 38 02 00 00 49 8B F0 4C 8B CA 48 8B F9");
        const std::uintptr_t app = m.count == 1 ? CallTarget(m.address + 0x52a) : 0;
        FTL_LOG("sig %-26s matches=%d, append %p", "BypassEntryName", m.count, reinterpret_cast<void*>(app));
        if (app != 0) {
            g_entry_append_ret = m.address + 0x52a + 5;
            bool ok = CreateHook("BypassEntryName", m.address, reinterpret_cast<void*>(&HookEntryName),
                                 reinterpret_cast<void**>(&g_orig_entry_name));
            ok = ok && CreateHook("String::Append", app, reinterpret_cast<void*>(&HookStrAppend),
                                  reinterpret_cast<void**>(&g_orig_str_append));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(app));
            }
        }
    }
    // Script closest_system by distance.
    {
        const auto calls = sig::FindAll("80 ?? 60 08 00 00 00 74 07 E8 ?? ?? ?? ?? EB 05 E8 ?? ?? ?? ??", 8);
        const sig::Match fl = sig::Find("40 55 41 54 41 55 41 56 41 57 48 83 EC 20 48 8B 01");  // SensorSources::Fleets
        const std::uintptr_t by = calls.empty() ? 0 : CallTarget(calls[0] + 9);
        const std::uintptr_t ln = calls.empty() ? 0 : CallTarget(calls[0] + 0x10);
        const auto* l = reinterpret_cast<const unsigned char*>(ln);
        const auto* f = reinterpret_cast<const unsigned char*>(fl.address);
        FTL_LOG("sig %-26s calls=%zu, bypass %p, lanes %p", "closest_system", calls.size(), reinterpret_cast<void*>(by),
                reinterpret_cast<void*>(ln));
        if (calls.size() == 3 && by != 0 && ln != 0 && l[0x25] == 0xE8 && l[0xed] == 0xE8 && fl.count == 1 && f[0xde] == 0x48 &&
            f[0xdf] == 0x8B && f[0xe0] == 0x3D) {
            g_scope_copy = reinterpret_cast<ScopeCopyFn>(CallTarget(ln + 0x25));
            g_scope_destroy = reinterpret_cast<ScopeDestroyFn>(CallTarget(ln + 0xed));
            g_dummy_system_var = sig::RipTarget(fl.address + 0xe1, fl.address + 0xe5);
            bool ok = CreateHook("ClosestSystem::Lanes", ln, reinterpret_cast<void*>(&HookClosestLanes),
                                 reinterpret_cast<void**>(&g_orig_closest_lanes));
            ok = ok && CreateHook("ClosestSystem::Bypass", by, reinterpret_cast<void*>(&HookClosestBypass),
                                  reinterpret_cast<void**>(&g_orig_closest_bypass));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(ln));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(by));
            }
        } else {
            FTL_LOG("closest_system: unexpected code, left vanilla");
        }
    }
    // AI hostile fleets nearby (threat ring) by distance.
    {
        const sig::Match r1 = sig::Find(
            "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 4C 89 64 24 20 55 41 56 41 57 48 8D 6C 24 E0 48 81 EC 20 01 00 00 4D 8B E1");
        const sig::Match r2 = sig::Find(
            "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 4C 89 64 24 20 55 41 56 41 57 48 8D 6C 24 D0 48 81 EC 30 01 00 00 4D 8B F9");
        const std::uintptr_t ins = r1.count == 1 ? CallTarget(r1.address + 0x16e) : 0;
        FTL_LOG("sig %-26s matches=%d / %d, set insert %p", "AI threat ring", r1.count, r2.count, reinterpret_cast<void*>(ins));
        if (r1.count == 1 && r2.count == 1 && ins != 0) {
            g_set_insert = reinterpret_cast<SetInsertFn>(ins);
            bool ok = CreateHook("AI::ThreatRingFirst", r1.address, reinterpret_cast<void*>(&HookRingFirst),
                                 reinterpret_cast<void**>(&g_orig_ring_first));
            ok = ok && CreateHook("AI::ThreatRingExpand", r2.address, reinterpret_cast<void*>(&HookRingExpand),
                                  reinterpret_cast<void**>(&g_orig_ring_expand));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(r1.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(r2.address));
            }
        }
    }
    // AI vulnerable planets by distance.
    {
        const sig::Match up = sig::Find(
            "48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 E1 48 81 EC 98 00 00 00 0F 29 B4 24 80 00 00 00 48 8B F9");
        const sig::Match wk = sig::Find("45 85 C9 0F 84 ?? ?? ?? ?? 48 89 4C 24 08");
        FTL_LOG("sig %-26s matches=%d, walker matches=%d", "AI::UpdateVulnerablePlanets", up.count, wk.count);
        const auto* w = reinterpret_cast<const unsigned char*>(wk.address);
        if (up.count == 1 && wk.count == 1 && CallTarget(up.address + 0x42e) == wk.address && w[0x14e] == 0x48 &&
            w[0x14f] == 0x8B && w[0x150] == 0x3D) {
            const std::uintptr_t adj = CallTarget(up.address + 0x1f8);
            g_ai_country = reinterpret_cast<AiCountryFn>(CallTarget(wk.address + 0x31));
            g_ptrvec_insert = reinterpret_cast<PtrVecInsertFn>(CallTarget(wk.address + 0x10e));
            g_planet_table_var = sig::RipTarget(wk.address + 0x151, wk.address + 0x155);
            g_adjacent_seed_ret = up.address + 0x1f8 + 5;
            if (adj != 0 && g_ai_country != nullptr && g_ptrvec_insert != nullptr) {
                bool ok = CreateHook("Territory::IsOwnOrAdjacent", adj, reinterpret_cast<void*>(&HookOwnOrAdjacent),
                                     reinterpret_cast<void**>(&g_orig_own_or_adjacent));
                ok = ok && CreateHook("AI::VulnerablePlanetsWalk", wk.address, reinterpret_cast<void*>(&HookVulnWalk),
                                      reinterpret_cast<void**>(&g_orig_vuln_walk));
                if (ok) {
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(adj));
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(wk.address));
                    // distance_to_empire: Territory::PathDistanceTo (its first call is this IsOwnOrAdjacent)
                    const sig::Match pd = sig::Find("40 53 57 41 56 48 83 EC 50 41 0F B6 F8 41 B1 01 45 33 C0 4C 8B F2 48 8B D9 E8");
                    const bool pd_ok = pd.count == 1 && CallTarget(pd.address + 0x19) == adj;
                    FTL_LOG("sig %-26s matches=%d, calls IsOwnOrAdjacent %s", "Territory::PathDistanceTo", pd.count,
                            pd_ok ? "yes" : "no");
                    // exploration limits of hyperlane edges (warp / wormhole exits get the same rule)
                    {
                        const sig::Match ex = sig::Find(
                            "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC 20 49 8B D8 48 8B FA 4C 8B F9 49 3B 50 10 0F 84");
                        const auto* f = reinterpret_cast<const unsigned char*>(ex.address);
                        const bool ex_ok = ex.count == 1 && f[0x5c] == 0xE8 && f[0x92] == 0xE8;
                        if (ex_ok) {
                            g_sys_visited = reinterpret_cast<SysCheckFn>(CallTarget(ex.address + 0x5c));
                            g_sys_unexplored = reinterpret_cast<SysCheckFn>(CallTarget(ex.address + 0x92));
                            // PathParams::Init + 0xda: CALL Fleet::CanExplore
                            const std::uintptr_t pi = Addr("PathParams::Init");
                            if (pi != 0 && reinterpret_cast<const unsigned char*>(pi)[0xda] == 0xE8) {
                                g_fleet_can_explore = reinterpret_cast<FleetCanExploreFn>(CallTarget(pi + 0xda));
                            }
                            FTL_LOG("exploration: Fleet::CanExplore %s", g_fleet_can_explore ? "found" : "NOT found");
                        }
                        FTL_LOG("sig %-26s matches=%d, layout %s", "Path::ExplorationEdge", ex.count, ex_ok ? "ok" : "unexpected");
                    }
                    // ideology reach (warp / wormhole countries)
                    const sig::Match rc = sig::Find("4D 85 C9 0F 8E ?? ?? ?? ?? 48 89 4C 24 08 53 57 41 55 48 83 EC 50 8B DA 48 89 B4 24 80 00 00 00");
                    bool rc_ok = rc.count == 1;
                    if (rc_ok) {
                        const auto* f = reinterpret_cast<const unsigned char*>(rc.address);
                        rc_ok = f[0x14f] == 0xE8 && f[0x1fc] == 0x4C && f[0x1fd] == 0x8B && f[0x1fe] == 0x0D && f[0x20a] == 0x48 &&
                                f[0x20b] == 0x8B && f[0x20c] == 0x05 && CallTarget(rc.address + 0x2b3) == rc.address;
                        if (rc_ok) {
                            g_reach_mult = reinterpret_cast<ReachMultFn>(CallTarget(rc.address + 0x14f));
                            g_reach_lo_var = sig::RipTarget(rc.address + 0x1ff, rc.address + 0x203);
                            g_reach_hi_var = sig::RipTarget(rc.address + 0x20d, rc.address + 0x211);
                        }
                    }
                    FTL_LOG("sig %-26s matches=%d, layout %s", "Ideology::SpreadReach", rc.count, rc_ok ? "ok" : "unexpected");
                    if (rc_ok && CreateHook("Ideology::SpreadReach", rc.address, reinterpret_cast<void*>(&HookReach),
                                            reinterpret_cast<void**>(&g_orig_reach))) {
                        MH_QueueEnableHook(reinterpret_cast<LPVOID>(rc.address));
                    }
                    if (pd_ok && CreateHook("Territory::PathDistanceTo", pd.address, reinterpret_cast<void*>(&HookPathDistanceTo),
                                            reinterpret_cast<void**>(&g_orig_path_distance_to))) {
                        g_pathdist_adj_ret = pd.address + 0x1e;
                        MH_QueueEnableHook(reinterpret_cast<LPVOID>(pd.address));
                    }
                    // system tooltip "no route": reason from jump conditions (site: IsRestricted call, then the key choice)
                    const sig::Match nt = sig::Find(
                        "49 8B D6 48 8B 4D 50 E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 84 C0 48 0F 45 D1 48 8D 4D D8 E8");
                    FTL_LOG("sig %-26s matches=%d", "Tooltip FLEET_NO_PATH", nt.count);
                    if (nt.count == 1) {
                        const std::uintptr_t restricted = CallTarget(nt.address + 7);
                        const std::uintptr_t keyview = CallTarget(nt.address + 0x24);
                        if (restricted != 0 && keyview != 0 &&
                            CreateHook("Country::IsRestricted", restricted, reinterpret_cast<void*>(&HookIsRestricted),
                                       reinterpret_cast<void**>(&g_orig_is_restricted)) &&
                            CreateHook("KeyView::Build", keyview, reinterpret_cast<void*>(&HookKeyViewBuild),
                                       reinterpret_cast<void**>(&g_orig_key_view_build))) {
                            g_tip_restricted_ret = nt.address + 0xc;
                            g_tip_key_ret = nt.address + 0x29;
                            MH_QueueEnableHook(reinterpret_cast<LPVOID>(restricted));
                            MH_QueueEnableHook(reinterpret_cast<LPVOID>(keyview));
                        }
                    }
                }
            }
        } else {
            FTL_LOG("ai vulnerable planets: unexpected code, left vanilla");
        }
    }
    // AI claims by distance.
    {
        const sig::Match m = sig::Find("44 89 44 24 18 48 89 54 24 10 55 41 56");
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", "AiClaims::Collect", m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count == 1 && CreateHook("AiClaims::Collect", m.address, reinterpret_cast<void*>(&HookAiClaims),
                                       reinterpret_cast<void**>(&g_orig_ai_claims))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // Sector editor / sector map: the fourth sector A* clone.
    {
        const sig::Match m = sig::Find("4C 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 55 53 56 57 41 54 41 55 41 56 41 57 48 83 EC 78");
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", "SectorAStar::Ui", m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count == 1 && CreateHook("SectorAStar::Ui", m.address, reinterpret_cast<void*>(&HookSectorUi),
                                       reinterpret_cast<void**>(&g_orig_sector_ui))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // Sensors by distance for ships that do not use hyperlanes.
    {
        const sig::Match fl = sig::Find("40 55 41 54 41 55 41 56 41 57 48 83 EC 20 48 8B 01");
        const sig::Match sp = sig::Find(
            "40 55 41 54 41 55 41 56 41 57 48 81 EC 70 03 00 00 48 8D 6C 24 20 48 89 9D 80 03 00 00 48 89 B5 88 03 00 00");
        FTL_LOG("sig %-26s matches=%d / Spread matches=%d", "SensorSources::Fleets", fl.count, sp.count);
        const auto* f = reinterpret_cast<const unsigned char*>(fl.address);
        if (fl.count == 1 && sp.count == 1 && f[0x7f] == 0xE8 && f[0x11c] == 0xE8 && Addr("FleetCanUseHyperlanes") != 0) {
            g_fleet_sensor_skip = reinterpret_cast<FleetBoolFn>(CallTarget(fl.address + 0x7f));
            g_fleet_sensor_range = reinterpret_cast<FleetIntFn>(CallTarget(fl.address + 0x11c));
            g_fleet_can_hyper = reinterpret_cast<FleetBoolFn>(Addr("FleetCanUseHyperlanes"));
            bool ok = CreateHook("SensorSources::Fleets", fl.address, reinterpret_cast<void*>(&HookSensorFleets),
                                 reinterpret_cast<void**>(&g_orig_sensor_fleets));
            ok = ok && CreateHook("SensorCtx::Spread", sp.address, reinterpret_cast<void*>(&HookSensorSpread),
                                  reinterpret_cast<void**>(&g_orig_sensor_spread));
            if (ok) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(fl.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(sp.address));
            }
        } else {
            FTL_LOG("sensors: distance sensors not available on this build");
        }
    }
    // ftl_bypass_effect for ship-owned bypasses (wormhole stations).
    {
        const sig::Match m = sig::Find("48 89 74 24 18 48 89 54 24 10 57 48 83 EC 30 48 8B 41 50");
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", "Bypass::PlayEffect", m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count == 1 && ResolvePlayEffect(m.address) &&
            CreateHook("Bypass::PlayEffect", m.address, reinterpret_cast<void*>(&HookPlayEffect),
                       reinterpret_cast<void**>(&g_orig_play_effect))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // No ship class icon for fleets of ship sizes with ftl_class_icon = no.
    {
        const sig::Match rk = sig::Find(
            "48 89 5C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 30 FF FF FF 48 81 EC D0 01 00 00 48 8B DA 48 8B F1 41 81 F8 ?? ?? 00 00");  // token id (4.6.2: 0x3b18)
        const auto* f = reinterpret_cast<const unsigned char*>(rk.address);
        // +0x15a5: 48 8D 8A 78 02 00 00 (LEA RCX,[RDX+0x278] = lexer), +0x15b3: E8 (CALL ParseBool)
        if (rk.count == 1 && f[0x15a5] == 0x48 && f[0x15a6] == 0x8D && f[0x15a7] == 0x8A && f[0x15a8] == 0x78 &&
            f[0x15a9] == 0x02 && f[0x15b3] == 0xE8 && g_read_error != nullptr) {
            g_parse_bool = reinterpret_cast<ParseBoolFn>(CallTarget(rk.address + 0x15b3));
            g_class_icon_token = MakeToken("ftl_class_icon");
            if (g_class_icon_token >= 0 &&
                CreateHook("ShipSize::ReadKey", rk.address, reinterpret_cast<void*>(&HookSizeReadKey),
                           reinterpret_cast<void**>(&g_orig_size_read_key))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(rk.address));
            }
            FTL_LOG("ship size key ftl_class_icon: token %d", g_class_icon_token);
        } else {
            FTL_LOG("ship size key ftl_class_icon: not available on this build (matches=%d)", rk.count);
        }
    }
    {
        const sig::Match m = sig::Find("48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 83 B9 2C 03 00 00 00");
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", "FleetShowsClassIcon", m.count,
                static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
        if (m.count == 1 && CreateHook("FleetShowsClassIcon", m.address, reinterpret_cast<void*>(&HookFleetIcon),
                                       reinterpret_cast<void**>(&g_orig_fleet_icon))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(m.address));
        }
    }
    // Unlink button without map targeting.
    {
        const sig::Match click = sig::Find("40 53 48 81 EC 80 00 00 00 48 8B D9 48 8B 89 30 02 00 00 48 8B 01 FF 50 08 84 C0 0F 84");
        const sig::Match fac = sig::Find(
            "48 83 EC 28 B9 38 00 00 00 E8 ?? ?? ?? ?? 48 8B C8 48 89 44 24 30 33 D2 C7 40 08 FF FF FF FF 89 50 0C 66 89 50 "
            "10 C7 40 12 FF FF 00 00 88 50 16 89 50 18 48 8D 05 ?? ?? ?? ?? 48 89 01 33 C0 48 C7 41 20 FF FF FF FF 88 41 2C");
        FTL_LOG("sig %-26s matches=%d / factory matches=%d", "MegaActionClick", click.count, fac.count);
        if (click.count == 1 && fac.count == 1 && g_post_command != nullptr) {
            g_mega_action_cmd_factory = reinterpret_cast<CmdFactoryFn>(fac.address);
            if (CreateHook("MegaActionClick", click.address, reinterpret_cast<void*>(&HookActionClick),
                           reinterpret_cast<void**>(&g_orig_action_click))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(click.address));
            }
        }
    }
    // Wormhole gate links by marker flags (optional).
    if (OptAddr("Flags::Set") != 0 && OptAddr("FlagId") != 0 && g_mega_table_var != 0) {
        g_flag_id = reinterpret_cast<FlagIdFn>(OptAddr("FlagId"));
        if (CreateHook("Flags::Set", OptAddr("Flags::Set"), reinterpret_cast<void*>(&HookFlagsSet),
                       reinterpret_cast<void**>(&g_orig_flags_set))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(OptAddr("Flags::Set")));
        }
    } else {
        FTL_LOG("wormhole gate: links by flags not available on this build");
    }
    // Bypasses owned by ships: deleted with the ship (optional group).
    if (ResolveShipBypasses()) {
        bool ok = CreateHook("Ship::Destroy", g_sb_targets[0].address, reinterpret_cast<void*>(&HookShipDestroy),
                             reinterpret_cast<void**>(&g_orig_ship_destroy));
        ok = ok && CreateHook("RecalcBypassCaches", g_sb_targets[3].address, reinterpret_cast<void*>(&HookRecalcBypass),
                              reinterpret_cast<void**>(&g_orig_recalc_bypass));
        if (ok) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_sb_targets[0].address));
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_sb_targets[3].address));
        }
        {
            {
            // "where to return" searches: MOV dword [RBP + 0x58], 1; MOV [RSP + 0x20], RAX; CALL search; MOV RSI, [RBP + 0x60]
            const auto sites = sig::FindAll("C7 45 58 01 00 00 00 48 89 44 24 20 E8 ?? ?? ?? ?? 48 8B 75 60", 8);
            int hooked = 0;
            for (std::size_t k = 0; k < sites.size() && k < 3; ++k) {
                const std::uintptr_t target = CallTarget(sites[k] + 0xc);
                if (target == 0) continue;
                if (CreateHook("Fleet::HomeSearch", target, reinterpret_cast<void*>(kHomeDetours[hooked]),
                               reinterpret_cast<void**>(&g_orig_home_search[hooked]))) {
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(target));
                    ++hooked;
                }
            }
            FTL_LOG("home searches: %zu call sites, %d hooked", sites.size(), hooked);
        }
        {
            // searches without a fleet outside the dispatcher; Scourge invasion planning by warp
            const sig::Match st = sig::Find("48 89 54 24 10 48 89 4C 24 08 55 53 56 57 41 54 41 55 41 56 41 57 B8 D8 12 00 00");
            const sig::Match sn = sig::Find("48 8D 8D 00 13 00 00 48 89 4C 24 28 4C 8D 8D 08 13 00 00 48 8B D0 48 8D 8D 98 00 00 00 E8");
            const sig::Match pn = sig::Find("48 8D 8D C0 00 00 00 48 89 4C 24 20 4C 8D 4D 18 48 8B D0 48 8D 8D D0 00 00 00 E8");
            const sig::Match sw = sig::Find("41 B1 02 44 8B 05 ?? ?? ?? ?? 48 8D 4D 07 E8");
            const std::uintptr_t script_nearest = sn.count == 1 ? CallTarget(sn.address + 0x1d) : 0;
            const std::uintptr_t planner_nearest = pn.count == 1 ? CallTarget(pn.address + 0x1a) : 0;
            const std::uintptr_t within = sw.count == 1 ? CallTarget(sw.address + 0xe) : 0;
            FTL_LOG("no-fleet searches: scripted target %s, its search %s, planner search %s, swarm planning %s",
                    st.count == 1 ? "found" : "not found", script_nearest ? "found" : "not found",
                    planner_nearest ? "found" : "not found", within ? "found" : "not found");
            if (st.count == 1 && script_nearest != 0 &&
                CreateHook("ScriptedFleetTarget", st.address, reinterpret_cast<void*>(&HookScriptTarget),
                           reinterpret_cast<void**>(&g_orig_script_target)) &&
                CreateHook("ScriptedNearestFleets", script_nearest, reinterpret_cast<void*>(&HookScriptNearest),
                           reinterpret_cast<void**>(&g_orig_script_nearest))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(st.address));
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(script_nearest));
            }
            if (planner_nearest != 0 && CreateHook("PlannerNearestShipyard", planner_nearest, reinterpret_cast<void*>(&HookPlannerNearest),
                                                   reinterpret_cast<void**>(&g_orig_planner_nearest))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(planner_nearest));
            }
            if (within != 0) {
                // the set insert: in SystemsWithinJumps, LEA R9,[RDI+8]; MOV R8D,[RDI]; LEA RDX,[RBP-0x49]; LEA RCX,[RBP-0x29]; CALL
                static const unsigned char pat[] = {0x4C, 0x8D, 0x4F, 0x08, 0x44, 0x8B, 0x07, 0x48, 0x8D, 0x55, 0xB7, 0x48, 0x8D, 0x4D, 0xD7, 0xE8};
                const auto* fb = reinterpret_cast<const unsigned char*>(within);
                for (int k = 0; k < 0x400; ++k) {
                    if (std::memcmp(fb + k, pat, sizeof(pat)) == 0) {
                        g_sys_set_insert = reinterpret_cast<SysSetInsertFn>(CallTarget(within + k + sizeof(pat) - 1));
                        break;
                    }
                }
                g_swarm_plan_ret = sw.address + 0x13;
                if (g_sys_set_insert != nullptr &&
                    CreateHook("SystemsWithinJumps", within, reinterpret_cast<void*>(&HookSystemsWithinJumps),
                               reinterpret_cast<void**>(&g_orig_within_jumps))) {
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(within));
                }
                FTL_LOG("swarm planning: set insert %s", g_sys_set_insert ? "found" : "not found");
            }
        }
        {
            // Links by rules: the edge checks must accept the generated links (else no generated exits at all)
            if (g_link_contains_addr != 0 && g_exit_insert != nullptr &&
                CreateHook("LinkListContains", g_link_contains_addr, reinterpret_cast<void*>(&HookLinkContains),
                           reinterpret_cast<void**>(&g_orig_link_contains))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_link_contains_addr));
            } else {
                g_exit_insert = nullptr;
                FTL_LOG("links by rules: edge check hook missing - long links are NOT generated");
            }
        }
        {
            // Dijkstra::Expand: the CALL in the cache A search: MOV R9, [RBP + 0xd8]; MOV RDX, R13; MOV RBX, [RBP + 0xc0]; MOV RCX, RBX; CALL
            const sig::Match ex2 = sig::Find("4C 8B 8D D8 00 00 00 49 8B D5 48 8B 9D C0 00 00 00 48 8B CB E8");
            const std::uintptr_t expand = ex2.count == 1 ? CallTarget(ex2.address + 0x14) : 0;
            FTL_LOG("country path heuristic: Dijkstra::Expand %s", expand ? "found" : "not found");
            if (expand != 0 && CreateHook("Dijkstra::Expand", expand, reinterpret_cast<void*>(&HookDijkstraExpand),
                                          reinterpret_cast<void**>(&g_orig_dijkstra_expand))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(expand));
            }
        }
        {
            // fleet modifier getter: in the hyperdrive windup 0x140f4f920: MOV R8D, 0x58; MOV RDX, R14; LEA RCX, [RBP + 0x640]; CALL
            const sig::Match fm = sig::Find("41 B8 58 00 00 00 49 8B D6 48 8D 8D 40 06 00 00 E8");
            if (fm.count == 1) g_fleet_modifier = reinterpret_cast<FleetModifierFn>(CallTarget(fm.address + 0x10));
            // HYPERLANE_WINDDOWN is registered right after HYPERLANE_WINDUP, 0x10 below it (4.6.2: 0x143396930 / 0x143396940)
            if (g_edge_cost_base_var != 0) g_hyper_winddown_var = g_edge_cost_base_var - 0x10;
            FTL_LOG("edge costs by fleet: modifier getter %s, hyperlane windup %lld / winddown %lld", g_fleet_modifier ? "found" : "not found",
                    g_edge_cost_base_var ? static_cast<long long>(SafeReadPtr(g_edge_cost_base_var)) : -1LL,
                    g_hyper_winddown_var ? static_cast<long long>(SafeReadPtr(g_hyper_winddown_var)) : -1LL);
        }
        {
            // PathEdgeCost: CALL at + 0x601 of the main dispatcher search copy (4.6.2 0x140f831c0)
            const std::uintptr_t main_search = g_main_search_addr;
            const std::uintptr_t pec = main_search ? CallTarget(main_search + 0x601) : 0;
            const std::uintptr_t pec2 = main_search ? CallTarget(main_search + 0x72f) : 0;
            FTL_LOG("path heuristic: PathEdgeCost %s", pec != 0 && pec == pec2 ? "found" : "not found");
            if (pec != 0 && pec == pec2 && CreateHook("PathEdgeCost", pec, reinterpret_cast<void*>(&HookPathEdgeCost),
                                                      reinterpret_cast<void**>(&g_orig_path_edge_cost))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(pec));
            }
        }
        {
                // Movement::Update: XOR R8D, R8D; LEA EDX, [R8 + 1]; MOV RCX, [RBX + 8]; CALL Fleet::GoMIA; TEST [RBX + 0x180]
                const sig::Match mia = sig::Find("45 33 C0 41 8D 50 01 48 8B 4B 08 E8 ?? ?? ?? ?? F7 83 80 01 00 00 FA FF FF FF");
                const std::uintptr_t go = mia.count == 1 ? CallTarget(mia.address + 0xb) : 0;
                FTL_LOG("interstellar MIA diagnostics: matches %d", mia.count);
                if (go != 0 && CreateHook("Fleet::GoMIA", go, reinterpret_cast<void*>(&HookFleetGoMia),
                                          reinterpret_cast<void**>(&g_orig_go_mia))) {
                    g_mia_interstellar_ret = mia.address + 0xb + 5;
                    MH_QueueEnableHook(reinterpret_cast<LPVOID>(go));
                }
            }
            const sig::Match ex = sig::Find("48 83 EC 28 8B 81 68 12 00 00 C1 E8 15 A8 01 75 ?? 8B 81 2C 03 00 00");
            const sig::Match site = sig::Find("FF 50 20 84 C0 0F 84 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ?? 84 C0 0F 85 ?? ?? ?? ?? 8B 83 68 12 00 00");
            const bool site_ok = site.count == 1 && ex.count == 1 && CallTarget(site.address + 0xe) == ex.address;
            FTL_LOG("stations: expel exemption %d, call site %d (%s)", ex.count, site.count, site_ok ? "ok" : "not found");
            if (site_ok && CreateHook("Fleet::IgnoresBorders", ex.address, reinterpret_cast<void*>(&HookFleetExempt),
                                      reinterpret_cast<void**>(&g_orig_fleet_exempt))) {
                g_expel_exempt_ret = site.address + 0xe + 5;
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(ex.address));
            }
        }
        // Bypasses move with their ship (optional: both entry points or none).
        bool mb = true;
        for (Target& t : g_mb_targets) {
            const sig::Match m = sig::Find(t.sig);
            FTL_LOG("sig %-26s matches=%d rva=0x%llx", t.name, m.count,
                    static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0));
            mb = mb && m.count == 1;
            t.address = m.count == 1 ? m.address : 0;
        }
        mb = mb && ok && CreateHook("System::OnFleetLeave", g_mb_targets[0].address, reinterpret_cast<void*>(&HookFleetLeave),
                                    reinterpret_cast<void**>(&g_orig_fleet_leave));
        mb = mb && CreateHook("System::OnFleetEnter", g_mb_targets[1].address, reinterpret_cast<void*>(&HookFleetEnter),
                              reinterpret_cast<void**>(&g_orig_fleet_enter));
        if (mb) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_mb_targets[0].address));
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_mb_targets[1].address));
        } else {
            FTL_LOG("mobile bypass: not available on this build (ship-owned bypasses stay where they were created)");
        }
    } else {
        FTL_LOG("ship bypass: not available on this build (ship-owned bypasses are not deleted)");
    }
    // Wormhole station circles (optional group).
    if (ResolveStationCircles(Addr("RangeCircles"))) {
        if (CreateHook("RangeCircles::Update", Addr("RangeCircles"), reinterpret_cast<void*>(&HookRcUpdate),
                       reinterpret_cast<void**>(&g_orig_rc_update))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(Addr("RangeCircles")));
        }
        if (CreateHook("RangeCircles::Render", g_rc_targets[0].address, reinterpret_cast<void*>(&HookRcRender),
                       reinterpret_cast<void**>(&g_orig_rc_render))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_rc_targets[0].address));
        }
    } else {
        FTL_LOG("circles: wormhole station circles not available on this build");
    }
    // Hyperlanes hidden without tech_hyper_drive_1 (optional group).
    if (ResolveHyperlaneHiding()) {
        if (g_orig_hyperlane_draw != nullptr && g_hyperlane_draw_addr == g_hl_targets[0].address) {
            // the waystation hook already took this function: hide the hyperlanes from there
            g_hl_in_draw = true;
            FTL_LOG("hyperlanes: hiding runs in the waystation hyperlane draw hook (same function)");
        } else if (CreateHook("HyperlaneGraphics::Render", g_hl_targets[0].address, reinterpret_cast<void*>(&HookHyperlaneRender),
                              reinterpret_cast<void**>(&g_orig_hl_render))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_hl_targets[0].address));
        }
        if (CreateHook("Toolbar::Update", g_hl_targets[1].address, reinterpret_cast<void*>(&HookToolbarUpdate),
                       reinterpret_cast<void**>(&g_orig_toolbar_update))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_hl_targets[1].address));
        }
        // system view arrows (needs the player / technology lookup resolved above)
        const sig::Match nm = sig::Find(g_nav_targets[0].sig);
        FTL_LOG("sig %-26s matches=%d rva=0x%llx", g_nav_targets[0].name, nm.count,
                static_cast<unsigned long long>(nm.address ? nm.address - sig::ModuleBase() : 0));
        if (nm.count == 1) {
            g_nav_targets[0].address = nm.address;
            if (CreateHook("NavigationArrows::Build", nm.address, reinterpret_cast<void*>(&HookNavArrowsBuild),
                           reinterpret_cast<void**>(&g_orig_nav_build))) {
                MH_QueueEnableHook(reinterpret_cast<LPVOID>(nm.address));
            }
        } else {
            FTL_LOG("system view: hyperlane arrow hiding not available on this build");
        }
    } else {
        FTL_LOG("hyperlanes: hiding not available on this build");
    }
    // Map filter button of the wormhole station circles (needs the Toolbar::Update hook above).
    if (g_orig_toolbar_update != nullptr && g_orig_rc_update != nullptr && ResolveWormholeCirclesButton()) {
        bool ok = CreateHook("Toolbar::Bind", g_whc_targets[0].address, reinterpret_cast<void*>(&HookToolbarBind),
                             reinterpret_cast<void**>(&g_orig_toolbar_bind));
        ok = ok && CreateHook("Toolbar::OnFilterClick", g_whc_targets[1].address,
                              reinterpret_cast<void*>(&HookFilterClick), reinterpret_cast<void**>(&g_orig_filter_click));
        if (ok) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_whc_targets[0].address));
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_whc_targets[1].address));
            g_whc_on = true;
        }
    } else {
        FTL_LOG("wormhole circles button: not available on this build");
    }
    // Wormhole station data (optional group).
    {
        bool ok = true;
        for (Target& t : g_wh_targets) {
            const sig::Match m = sig::Find(t.sig);
            FTL_LOG("sig %-26s matches=%d rva=0x%llx expected(4.6.0)=0x%llx", t.name, m.count,
                    static_cast<unsigned long long>(m.address ? m.address - sig::ModuleBase() : 0),
                    static_cast<unsigned long long>(t.expected_rva));
            ok = ok && m.count == 1;
            t.address = m.count == 1 ? m.address : 0;
        }
        if (g_wh_targets[3].address != 0 &&
            CreateHook("StepApproachCoord", g_wh_targets[3].address, reinterpret_cast<void*>(&HookStepApproach),
                       reinterpret_cast<void**>(&g_orig_step_approach))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_wh_targets[3].address));
        }
        if (g_wh_targets[4].address != 0 &&
            CreateHook("StepTargetCoord", g_wh_targets[4].address, reinterpret_cast<void*>(&HookStepCoord),
                       reinterpret_cast<void**>(&g_orig_step_coord))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_wh_targets[4].address));
        }
        if (g_wh_targets[2].address != 0 &&
            CreateHook("ResolveBypassPair", g_wh_targets[2].address, reinterpret_cast<void*>(&HookResolvePair),
                       reinterpret_cast<void**>(&g_orig_resolve_pair))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_wh_targets[2].address));
        }
        if (g_wh_targets[0].address != 0 && g_wh_targets[1].address != 0) {
            game::SetWormholeData(sig::RipTarget(g_wh_targets[0].address + 3, g_wh_targets[0].address + 7),
                                  g_wh_targets[1].address);
        } else {
            FTL_LOG("wormhole: owner / modifier data not found: every station counts as everybody's");
        }
    }
    // Warp effects (optional group).
    g_fx_on = ResolveEffects() &&
              CreateHook("Ship::AttachEffectEntity", g_fx_targets[0].address, reinterpret_cast<void*>(&HookAttachEntity),
                         reinterpret_cast<void**>(&g_orig_attach_entity));
    if (g_fx_on) {
        MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_fx_targets[0].address));
        if (CreateHook("Ship::PlayJumpEffect", g_fx_targets[1].address, reinterpret_cast<void*>(&HookJumpEffect),
                       reinterpret_cast<void**>(&g_orig_jump_effect))) {
            MH_QueueEnableHook(reinterpret_cast<LPVOID>(g_fx_targets[1].address));
        }
    } else {
        FTL_LOG("warp effects: not available on this build");
    }
    created &= CreateHook("SetupView::BuildCategory", Addr("SetupView::BuildCategory"),
                          reinterpret_cast<void*>(&HookBuildCategory), reinterpret_cast<void**>(&g_orig_build_category));
    created &= CreateHook("SetupCategory::ctor", Addr("SetupCategory::ctor"), reinterpret_cast<void*>(&HookCategoryCtor),
                          reinterpret_cast<void**>(&g_orig_category_ctor));
    created &= CreateHook("SetupCategory::Finalize", Addr("SetupCategory::Finalize"),
                          reinterpret_cast<void*>(&HookCategoryFinalize),
                          reinterpret_cast<void**>(&g_orig_category_finalize));
    created &= CreateHook("BuildFleetRoute", g_fleet_route_addr, reinterpret_cast<void*>(&HookFleetRoute),
                          reinterpret_cast<void**>(&g_orig_fleet_route));
    created &= CreateHook("JumpDriveAllowed", g_jump_allowed_addr, reinterpret_cast<void*>(&HookJumpAllowed),
                          reinterpret_cast<void**>(&g_orig_jump_allowed));
    created &= CreateHook("JumpDriveRange", g_jump_range_addr, reinterpret_cast<void*>(&HookJumpRange),
                          reinterpret_cast<void**>(&g_orig_jump_range));
    created &= CreateHook("GetJumpWindup", Addr("GetJumpWindup"), reinterpret_cast<void*>(&HookWindup),
                          reinterpret_cast<void**>(&g_orig_windup));
    created &= CreateHook("GetJumpWinddown", Addr("GetJumpWinddown"), reinterpret_cast<void*>(&HookWinddown),
                          reinterpret_cast<void**>(&g_orig_winddown));
    created &= CreateHook("GetSegmentTravelTime", Addr("GetSegmentTravelTime"),
                          reinterpret_cast<void*>(&HookSegmentTime),
                          reinterpret_cast<void**>(&g_orig_segment_time));
    created &= CreateHook("EstimatePathStepTime", Addr("EstimatePathStepTime"),
                          reinterpret_cast<void*>(&HookStepTime),
                          reinterpret_cast<void**>(&g_orig_step_time));
    for (int i = 0; i < kSearchCount; ++i) {
        g_search_name[i] = search_names[i];
        created &= CreateHook(search_names[i], searches[i],
                              reinterpret_cast<void*>(kSearchDetours[i]),
                              reinterpret_cast<void**>(&g_orig_search[i]));
    }
    if (!created) {
        // Created hooks stay disabled (MinHook creates them disabled).
        FTL_LOG("hook creation failed: no hooks enabled");
        return false;
    }
    // Enable all 39 at once (one thread suspension), so a search never sees half
    // of the rules.
    const std::uintptr_t targets[] = {Addr("PathParams::Init"), Addr("PathQueryParams::Init"),
                                      Addr("BuildBypassExits"), Addr("CanTransferShip"),
                                      Addr("MergeFleetsCommand::IsValid"), Addr("TickTransit"),
                                      Addr("GetSegmentTravelTime"), Addr("EstimatePathStepTime"),
                                      Addr("BypassType::ParseKey"), Addr("GetConnections"),
                                      Addr("CanConnect"), Addr("RegisterBypassInSystem"),
                                      Addr("GalaxyMap::BuildBypassIcons"), Addr("CountryKnowsBypass"),
                                      Addr("GetJumpWindup"), Addr("GetJumpWinddown"),
                                      g_fleet_route_addr, g_jump_allowed_addr, g_jump_range_addr,
                                      Addr("GalaxySetup::ctor"), Addr("GalaxySetup::copy"),
                                      Addr("GameState::ApplyGalaxySetup"), Addr("GalaxySetup::Write"),
                                      Addr("GalaxySetup::ReadKey"), Addr("GalaxySetupValueType"),
                                      Addr("GalaxySetupGetInt"), Addr("SetupView::BuildCategory"),
                                      Addr("SetupCategory::ctor"), Addr("SetupCategory::Finalize"),
                                      Addr("PathCache::Get"), Addr("PathCache::Find"), Addr("ComputePath"),
                                      Addr("BeginJump"), Addr("ExitTransit")};
    MH_STATUS st = MH_OK;
    for (std::uintptr_t t : targets) {
        if (st == MH_OK) st = MH_QueueEnableHook(reinterpret_cast<LPVOID>(t));
    }
    for (std::uintptr_t t : searches) {
        if (st == MH_OK) st = MH_QueueEnableHook(reinterpret_cast<LPVOID>(t));
    }
    if (st == MH_OK) st = MH_ApplyQueued();
    if (st == MH_OK) PatchCreateBypassScopes();
    FTL_LOG("FTL hooks (42 + %d ftl method + %d reverse engineering + %d effects) enabled: %s",
            g_ftl_method_on ? 17 : 0, g_re_on ? 4 : 0, g_fx_on ? 1 : 0, MH_StatusToString(st));
    return st == MH_OK;
}

void SetMainThreadId(unsigned long id) {
    g_main_thread = id;
}

void LogStats() {
    FTL_LOG("stats: ui cache hits %lld, misses %lld", g_ui_cache_hits.load(), g_ui_cache_misses.load());
    FTL_LOG("stats: no-route tooltips with a jump condition reason: %lld", g_tip_reasons.load());
    FTL_LOG("stats: AI deals offering Wormhole Station Access: %lld", g_ai_access_offered.load());
    FTL_LOG("stats: AI deals asking for Wormhole Station Access: %lld, not paid %lld, valued by the receiver %lld, skipped by the 5-year pause %lld", g_ai_access_asked.load(), g_ai_access_unpaid.load(), g_ai_access_valued.load(), g_ai_access_cooldown.load());
    FTL_LOG("stats: bypass type jump triggers: %d blocks, %lld exits refused", g_bt_count.load(), g_bt_refused.load());
    FTL_LOG("stats: warp / wormhole exits refused by the exploration limits: %lld", g_explore_refused.load());
    FTL_LOG("stats: ideology reach: %lld extra edges of warp / wormhole countries (one-jump systems)", g_reach_extra.load());
    FTL_LOG("stats: distance_to_empire (PathDistanceTo) %lld calls, %lld by the own paths of a warp / wormhole country", g_pathdist_calls.load(),
            g_pathdist_own_paths.load());
    FTL_LOG("stats: automated order target picks run %lld, paused %lld", g_auto_pick_runs.load(), g_auto_pick_skips.load());
    FTL_LOG("stats: warp search day cache hits %lld, misses %lld", g_day_cache_hits.load(), g_day_cache_misses.load());
    FTL_LOG("stats: ai fleet target searches %lld, targets reached %lld; exits removed in searches without a fleet %lld; enemy station targets %lld; conquest paths by FTL %lld; interior checks by distance %lld; transport paths by FTL %lld; threat sorts by distance %lld; target border rescaled %lld; inhibitor catches %lld, orders cancelled by inhibitors / magnets %lld, magnet pulls %lld",
            g_bfs_calls.load(), g_bfs_found.load(), g_exits_removed_nofleet.load(), g_station_targets.load(), g_conquest_paths.load(),
            g_interior_calls.load(), g_transport_paths.load(), g_threat_sorts.load(), g_border_rescaled.load(), g_inh_catches.load(), g_inh_cancels.load(), g_magnet_pulls.load());
    FTL_LOG("stats: no-fleet exit filter cache hits %lld, misses %lld (batched)", g_nofleet_cache_hits.load(),
            g_nofleet_cache_misses.load());
    FTL_LOG("stats: waystation neighbour searches by distance %lld, networks checked by distance %lld, distance lines %lld, wayline draws without hyperlanes %lld",
            g_ws_neighbour_calls.load(), g_ws_connected_calls.load(), g_ws_lines.load(), g_wayline_draws.load());
    FTL_LOG("stats: script fields ftl_overhaul_* read %lld; inhibitor list rebuilds %lld; localisation values served %lld; path cache entries recomputed (stamp) %lld; exits closed by inhibitors (trapped fleets) %lld; route bypass pairs fixed %lld",
            g_script_fields.load(), g_inh_rebuilds.load(), g_loc_hits.load(), g_cache_stale.load(), g_trap_exits_removed.load(),
            g_pairs_fixed.load());
    FTL_LOG("stats: jump trigger blocks %d, evaluations %lld, exits refused %lld; AI Jump orders allowed around inhibitors %lld",
            g_jt_count.load(), g_jt_evals.load(), g_jt_refused.load(), g_ai_jump_forced.load());
    FTL_LOG("stats: move orders refused the vanilla Jump fallback: %lld", g_move_jump_fallback_refused.load());
    FTL_LOG("stats: wormhole stations kept in foreign territory (not expelled): %lld", g_station_expel_skipped.load());
    FTL_LOG("stats: outpost costs as one jump (own wormhole station in the system): %lld", g_outpost_station_jumps.load());
    FTL_LOG("stats: fleet home searches with fleet rules: %lld", g_home_searches.load());
    FTL_LOG("stats: A* fleet searches %lld, reweighted edges %lld, negative (inconsistent) %lld", g_heur_searches.load(), g_heur_edges.load(), g_heur_negative.load());
    FTL_LOG("stats: A* country path cache A searches %lld, negative (inconsistent) %lld", g_cheur_searches.load(), g_cheur_negative.load());
    FTL_LOG("stats: links by rules: generated exits %lld in %lld exit lists (counted in batches of 4096 per thread)", g_gen_exits.load(), g_gen_exit_calls.load());
    FTL_LOG("stats: links by rules: generated links accepted by the edge checks %lld (batches of 4096)", g_gen_contains.load());
    FTL_LOG("stats: scripted fleet target searches with fleet rules %lld, expansion planner searches with country rules %lld, swarm plans by warp %lld (+%lld systems)", g_script_searches.load(), g_planner_searches.load(), g_swarm_plans.load(), g_swarm_added.load());
    {
        const char* names[4] = {"hyper", "warp", "jump", "wormhole"};
        std::string s;
        for (int k = 0; k < 4; ++k) {
            const long long n = g_kind_searches[k].load(), e = g_kind_edges[k].load();
            char buf[96];
            std::snprintf(buf, sizeof(buf), "%s %lld searches, %lld edges/search; ", names[k], n, n > 0 ? e / n : 0LL);
            s += buf;
        }
        FTL_LOG("stats: target searches (heuristic %s): %s", types::ModDefineFixed(types::ModDefine::kPathHeuristic) > 0 ? "on" : "off",
                s.c_str());
    }
    FTL_LOG("stats: sector paths of warp / wormhole countries without an own-sector route: %lld", g_sector_cut.load());
    FTL_LOG("stats: mixed FTL fleets split %lld, not split while upgrading %lld", g_fleets_split.load(), g_split_skipped_upgrade.load());
    FTL_LOG("stats: neighbours by distance %lld, neighbor_to_system by FTL rules %lld, neighbour updates forced after load %lld",
            g_neighbor_by_distance.load(), g_nts_calls.load(), g_un_forced.load());
    FTL_LOG("stats: searches with FTL rules %lld, vanilla %lld, bypass exits removed %lld, warp flight ticks %lld",
            g_searches_with_ftl.load(), g_searches_without.load(), g_exits_removed.load(),
            g_flight_ticks.load());
    FTL_LOG("stats: warp connections kept %lld, refused as too far %lld; anchors placed %lld; "
            "anchor icons hidden %lld; anchor knowledge checks %lld; neighbour rebuilds %lld",
            g_warp_links.load(), g_warp_links_far.load(), g_anchors_placed.load(), g_icons_hidden.load(),
            g_anchor_known.load(), g_neighbor_rebuilds.load());
    FTL_LOG("stats: warp arrow nodes recoloured %lld", g_arrow_recoloured.load());
    FTL_LOG("stats: distance path cache hits %lld, misses %lld", g_dist_cache_hits.load(), g_dist_cache_misses.load());
    FTL_LOG("stats: warp edges beyond range forbidden %lld, wormhole path cache entries refreshed %lld", g_edges_over.load(),
            g_cache_stale.load());
}

}  // namespace ftl::hooks
