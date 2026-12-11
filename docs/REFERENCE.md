# Stellaris FTL Overhaul — modding reference

Game version: **Stellaris 4.6.2**. The mod is a DLL (`version.dll` in the game folder) and the
script mod `stellaris_ftl_overhaul`. Everything marked "DLL" below needs the DLL: the game does not
know these keys and either ignores them or reports an error in `error.log`.

Russian version: [`REFERENCE_ru.md`](REFERENCE_ru.md).

Contents:
1. FTL types and how the DLL recognises them
2. Component fields `ftl_overhaul_*`
3. Bypasses: `connection_type` and fields `ftl_overhaul_*`
4. Bypass types of the mod: warp anchor and wormhole station
5. Defines `NFTLOverhaul`
6. Modifiers
7. Flags, game setup settings, events, effects
8. Scripted triggers of the mod
9. Objects of the mod: components, buildings, technologies, ships
10. Localisation: numbers `FTLO_VAL_*` and other keys
11. Changed vanilla files and objects
12. What the DLL changes in the game rules (without scripts)

---

## 1. FTL types

- **Hyperspace** — vanilla hyperlanes.
- **Warp** — a straight jump to a system within the drive's range: windup, flight through space,
  winddown (as in 1.9).
- **Wormholes** — the fleet jumps through a wormhole station of its own country: one end of every
  jump is the station's system, the other a system within its generator's range.

FTL type of a **ship** — its FTL component with the field `ftl_overhaul_type` (section 2); without
it: hyperspace. FTL type of a **fleet** — its first ship; ships of different types cannot be mixed
in a fleet (the DLL refuses ship transfers and fleet merges; tooltip line
`SHIP_TRANSFER_DIFFERENT_FTL`). Range and speed of a warp fleet — of its weakest ship.

FTL type of a **country** — a country flag (`ftl_type_hyperspace` / `ftl_type_warp` /
`ftl_type_wormhole`, section 7) set by the DLL from the "FTL Method" tab of the empire designer.

## 2. Component fields `ftl_overhaul_*` (DLL)

Written directly into a `utility_component_template`. A bad value: "Malformed token" in
`error.log` with file and line. Numbers may have a fraction (decimal point).

| field | values | meaning |
|---|---|---|
| `ftl_overhaul_type` | `warp` / `jump` / `wormhole` / `wormhole_generator` | `warp` — a warp drive; `wormhole` — the drive of wormhole ships ("Wormhole Stabiliser"); `wormhole_generator` — the generator of a wormhole station; `jump` — a jump drive: normal moves jump between systems within the ship's `ship_jump_range_add` like warp, windup / winddown per jump (`JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN`), instant transit (unless `ship_jump_flight_speed`); with `jumpdrive = yes` also the vanilla Jump order (vanilla range / cooldown and malus; not caught by inhibitors / magnets). Jump ships do not mix with warp ships |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | trigger block | drive of any FTL type: from which / into which system its normal moves may jump (bypass jumps of the mod's classes: warp anchors, own-range warp types, wormhole stations; not hyperlanes or vanilla bypasses yet, not the vanilla Jump order). THIS = the system, FROM = the fleet's owner, FROMFROM = the fleet. Result cached per day |
| `ftl_overhaul_inhibitor_radius` | number > 0 | FTL inhibitor component: catch radius of warp and wormhole jumps (default `INHIBITOR_RADIUS`) |

Example (warp drive II of the mod):
```
utility_component_template = {
	key = "WARP_DRIVE_2"
	...
	ftl = yes
	ftl_overhaul_type = warp
	ship_modifier = {			# shown in the component tooltip by the game
		ship_warp_range_add = 70
		ship_warp_speed_mult = 0.5
		ship_warp_windup_mult = -0.25
		ship_warp_winddown_mult = -0.25
	}
}
```

Warp range of a ship = `ship_warp_range_add` (the drive's + other sources) x (1 + `ship_warp_range_mult`), at
most `WARP_MAX_JUMP_RANGE`; jump drive: `ship_jump_range_add` x (1 + `ship_jump_range_mult`). Speed = `WARP_SPEED_PERCENT` %
of the hyperdrive speed x (1 + `ship_warp_speed_mult`); windup / winddown = `WARP_WINDUP_PER_UNIT` / `_WINDDOWN_PER_UNIT` per
map unit (jump drive: `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` per jump) x (1 + the `_mult`). Station range = the generator's
`ship_wormhole_range_add` (right after a load, until the game applies it, and without a generator: `WORMHOLE_BASE_RANGE`) x (1 + `country_wormhole_range_mult`), at most `WORMHOLE_MAX_RANGE`.

A new component with these fields works at once: the DLL reads the fields while the scripts load. The numbers of drives
and generators are ship modifiers (section 6), shown in the tooltip by the game itself.

## 3. Bypasses: `connection_type` and fields `ftl_overhaul_*` (DLL)

### `connection_type`
Vanilla values work as usual. The DLL adds two:

| value | meaning |
|---|---|
| `connection_type = warp` | warp bypass: linked to bypasses of the **same type**; only warp fleets use it. Without `ftl_overhaul_range`: links up to `WARP_MAX_JUMP_RANGE`, a jump limited by the fleet's drive range (as warp anchors) |
| `connection_type = wormhole` | wormhole station bypass: linked to the warp anchors of the systems within the station's generator range; only wormhole fleets of the station's owner use it |

Without the DLL the game turns the unknown word into "no connections": the bypass does nothing.

### Fields of a warp bypass type
Written into the bypass type (`common/bypass`) with `connection_type = warp`:

| field | values | default | meaning |
|---|---|---|---|
| `ftl_overhaul_range` | number > 0 | none | own range: links to bypasses of the same type within it, jumps to any of them whatever the fleet's drive |
| `ftl_overhaul_flight` | `yes` / `no` | `yes` | `yes` — the fleet flies through space; `no` — instant, as vanilla bypasses |
| `ftl_overhaul_speed` | number > 0 | 1.0 | x the fleet's warp speed while flying |
| `ftl_overhaul_windup` | `script` / `distance` | `distance` | `script` — windup / winddown from `windup_time` / `winddown_time` of the type; `distance` — by distance, as anchors |

Example (warp cannon of the planned extension):
```
ftl_warp_cannon = {
	connection_type = warp
	ftl_overhaul_range = 150
	ftl_overhaul_flight = yes
	ftl_overhaul_speed = 1.0
	ftl_overhaul_windup = script
	windup_time = 10
	winddown_time = 10
	...
}
```

### Fields of any bypass type (users, inhibitors, magnets)

| field | values | default | meaning |
|---|---|---|---|
| `ftl_overhaul_inhibitable` | `no` / `line` / `reach` | `no` | whether jumps through this bypass are caught by FTL inhibitors. `line`: caught if the straight line between the two systems passes within the catch radius of a hostile inhibitor; the fleet ends up at the edge of the inhibitor's system (orders cancelled, message) — unless that system is its target. `reach` (also `yes`): the same, but only inhibitors within the jump's reach count — warp: the fleet's jump range from the departure system (own-range types: their range); wormholes: the station's range from the station; a type without a reach works as `line`. A jump back to the system the fleet came from is never caught. A fleet standing in the system of a hostile inhibitor may leave through such bypasses only back to the system it came from (as vanilla hyperlanes) |
| `ftl_overhaul_magnetic` | `yes` / `no` | `no` | a fleet arriving through this bypass in a system with a hostile FTL magnet comes out next to the magnet and loses its orders |
| `ftl_overhaul_users` | `hyper` / `warp` / `wormhole` / `jump`, several in quotes: `"warp wormhole jump"` | none (every fleet) | which fleets may use the bypass, by the FTL type of their drives (`jump` — jump drive fleets; `warp` does not include them). The type's own rules still apply: warp anchors need the fleet's warp range (hyperdrive fleets have none) or, for wormhole fleets, an own station in range; a wormhole station is used only by its owner's wormhole fleets. Mod files: anchors `"warp wormhole jump"` (a wormhole jump ends at the target system's anchor), stations `wormhole`, vanilla `relay_bypass` (overridden in `zz_ftl_overhaul_relay_bypass.txt`) `hyper` |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | trigger block | none | conditions of the bypass itself: from which system (the entry bypass's) / into which system (the exit bypass's) a move through bypasses of this type may go - for every fleet, any FTL type; vanilla types too when overridden (e.g. gateways). THIS = the system, FROM = the fleet's owner, FROMFROM = the fleet (searches without a fleet: no fleet, the country if known). Cached per day |

The bypass decides, not the fleet's FTL type. Both mod bypass types (`ftl_warp_anchor`,
`ftl_wormhole_station`) have both keys; vanilla gateways, natural wormholes, L-gates etc. have none
(not caught, not pulled — as in vanilla). Hyperlanes keep the vanilla inhibitor (no leaving by
hyperlane except the way the fleet came) and the vanilla magnet.

### Where bypasses can be created
Vanilla `create_bypass` works only in megastructure scope. The DLL also allows it:
- in **ambient object** scope — warp anchors; the DLL moves the anchor to the system's outer edge;
- in **ship** scope — the bypass of a wormhole station; it is deleted with the ship. A ship's bypass
  **moves with the ship**: when the fleet leaves a system the bypass is switched off and removed from it;
  when the fleet enters a system it is registered there and switched on. This allows mobile stations (for
  example a titan module); the station's range circle follows the ship.

## 4. Bypass types of the mod

### `ftl_warp_anchor` — warp anchor
- One per system, invisible (the DLL hides its map icons).
- Created by the effect `ftl_create_warp_anchor` (system scope): the invisible ambient object
  `ftl_warp_anchor_object` with the flag `ftl_warp_anchor` and the bypass.
- Placed by the event `ftl_anchor.1` at game start and `ftl_anchor.2` yearly (systems created
  later, old saves). Console: `event ftl_anchor.2`.
- **No anchor in a system:** star flag `ftl_no_warp_anchor` (e.g. in a solar system initializer). A
  system with an anchor gets the star flag `ftl_has_warp_anchor`.
- Links only inside one hyperlane "island": pockets behind special bypasses (L-cluster, Shroud
  tunnels etc.) cannot be reached by warp.

### `ftl_wormhole_station` — wormhole station
- Built as the megastructure `ftl_wormhole_station` (construction site); the event
  `ftl_wormhole.1` (`on_megastructure_built`) replaces it with the station ship.
- The effect `ftl_create_wormhole_station = { LOCATION = <planet/star/fleet> DISTANCE = <number> }`
  (scope: the owner country) creates the ship with the fleet and ship flag `ftl_wormhole_station`
  and its bypass.
- The ship is immobile (ship size `ftl_wormhole_station`); the generator is a required component of
  the set `ftl_wormhole_generator` (the auto design takes the best researched one and upgrades it).
- Opening time of a wormhole (capacity, as in 1.9) and the station queue: `WORMHOLE_*` defines.

## 5. Defines `NFTLOverhaul` (DLL)

File `common/defines/ftl_overhaul_defines.txt`; another mod can override the values with its own
defines file. All distances in map units (as the trigger `distance`).

| key | default | meaning |
|---|---|---|
| `WARP_MAX_JUMP_RANGE` | 150 | longest warp jump / jump drive move at all; link radius of warp anchors |
| `NEIGHBOR_DISTANCE` | 30 | **one jump of a warp / wormhole country**: its paths (outpost and claim cost, sectors, AI expansion / threats / claims, `border_range`, trigger `distance`, `closest_system`) walk hidden anchors no farther apart than this, without hyperlanes (no anchor chain: straight line, ⌈d / this⌉); read at game start. Neighbours (vanilla rule: own system, hyperlane or a known bypass link into the other country): a link of the FTL Overhaul bypasses (warp anchors, wormhole stations) counts only between systems this close; the hidden warp anchors are known only to warp / wormhole countries, countries to which a component with `ftl_overhaul_type` warp / wormhole / wormhole_generator and a technology requirement is available (the game's own availability rule, checked daily; works for other mods' components by itself), countries with the flag `ftl_knows_warp_anchors`, and (until the components are checked) countries with `tech_warp_drive_1..3`, `tech_wormhole_generation_1..3` or `tech_subspace_drive`; the anchor type has no `prerequisites` |
| `WORMHOLE_MAX_RANGE` | 130 | largest wormhole station range |
| `WORMHOLE_BASE_RANGE` | 65 | range of a station without a generator |
| `WORMHOLE_BASE_CAPACITY` | 200 | capacity to open a wormhole: 200 + fleet size |
| `WORMHOLE_FOREIGN_CAPACITY_MULT` | 1.3 | x into a system not owned by the fleet's owner |
| `WORMHOLE_OPEN_RATE` | 1.3 | capacity a station gathers per micro update |
| `WORMHOLE_STATION_QUEUE` | 1 | wormholes a station opens at once (+ its `ship_wormhole_queue_add`), 0 — no queue at all |
| `WARP_SPEED_PERCENT` | 35 | warp flight speed, % of the hyperdrive speed |
| `WARP_WINDUP_PER_UNIT` | 1 | windup, micro updates per map unit of the jump |
| `WARP_WINDDOWN_PER_UNIT` | 8 | winddown, micro updates per map unit of the jump |
| `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` | 150 / 50 | jump drive normal moves: windup / winddown, micro updates (10 per day) |
| `INHIBITOR_RADIUS` | 35 | catch radius of inhibitors without `ftl_overhaul_inhibitor_radius` |

FTL magnet pull distance: the vanilla `NGameplay.FTL_MAGNET_DISTANCE`. A micro update is 1/10 day.

## 6. Modifiers (DLL)

The game does nothing with them by itself; the DLL reads them.

| modifier | scope | meaning |
|---|---|---|
| `ship_warp_range_add` | ship | + warp jump range |
| `ship_warp_range_mult` | ship | x (1 + value) warp jump range |
| `ship_warp_speed_mult` | ship | x warp flight speed |
| `ship_warp_windup_mult` | ship | x windup |
| `ship_warp_winddown_mult` | ship | x winddown |
| `ship_jump_range_add` | ship | + range of a jump drive's normal moves |
| `ship_jump_range_mult` | ship | x (1 + value) that range |
| `ship_jump_windup_mult` | ship | x windup per jump (`JUMP_DRIVE_MOVE_WINDUP`) |
| `ship_jump_winddown_mult` | ship | x winddown per jump (`JUMP_DRIVE_MOVE_WINDDOWN`) |
| `ship_wormhole_queue_add` | ship (station) | + wormholes the station opens at once (base `WORMHOLE_STATION_QUEUE`; whole number) |
| `ship_jump_flight_speed` | ship | > 0: normal moves of a jump drive ship fly at the warp speed x this instead of the instant transit |
| `ship_wormhole_range_add` | ship (station) | range of a wormhole generator (its `ship_modifier`); right after a load, until the game applies it, `WORMHOLE_BASE_RANGE` |
| `country_wormhole_range_mult` | country | x wormhole station range |
| `country_wormhole_open_speed_mult` | country | x wormhole opening speed |

Hyperdrive and jump drive technologies do not affect warp.

## 7. Flags, game setup settings, events, effects

**Country flags** (set by the DLL when a country is created): `ftl_type_hyperspace`,
`ftl_type_warp`, `ftl_type_wormhole`. Easier to check with the triggers `ftl_uses_hyperspace` /
`ftl_uses_warp` / `ftl_uses_wormhole`.

**New game settings** (the DLL adds them to the galaxy setup screen):
- `check_galaxy_setup_value = { setting = ftl_mode value = N }` — 0 all methods, 1 hyperspace
  (default), 2 warp, 3 wormholes, 4 warp and hyperspace;
- `check_galaxy_setup_value = { setting = ftl_reverse_eng value = 1 }` — "FTL reverse engineering": analysing debris can give
  the FTL technologies of the other branches (lowest missing tier first); FTL components need only their technology, so an
  empire can then build ships of another FTL type (wormhole ones also need own wormhole stations)
  (only with the modes 0 and 4).

The event `ftl_mode.1` (`on_game_start`) copies the mode into global flags: `ftl_mode_all`,
`ftl_mode_hyper`, `ftl_mode_warp`, `ftl_mode_wormhole`, `ftl_mode_warp_hyper`,
`ftl_reverse_engineering`. Default mode of a new game: `stellaris_ftl.ini` in the mod folder.

**Star flags:** `ftl_no_warp_anchor` (no anchor), `ftl_has_warp_anchor` (has one).
**Fleet and ship flag:** `ftl_wormhole_station`. **Ambient object flag:** `ftl_warp_anchor`.

**Events:** `ftl_mode.1`, `ftl_anchor.1`, `ftl_anchor.2`, `ftl_wormhole.1` (all hidden).
**Effects:** `ftl_create_warp_anchor`, `ftl_create_wormhole_station`.
**Script value:** `ftl_ai_wormhole_station_limit` — how many wormhole stations the AI wants in peace.

**Ship size key (DLL):** `ftl_class_icon = no` — a fleet whose first ship has this size shows no
class icon next to the system name on the galaxy map (the wormhole station).

**Message types:** `FTL_INHIBITOR_PULL` (a jump caught by an inhibitor), `FTL_MAGNET_PULL` (a fleet
pulled by an FTL magnet).

## 8. Scripted triggers of the mod

| trigger | scope | parameters | true when |
|---|---|---|---|
| `ftl_uses_hyperspace` / `_warp` / `_wormhole` | country | — | the country uses this FTL type |
| `ftl_waystations_by_distance` | country | — | the country uses warp or wormholes |
| `ftl_own_wormhole_reaches` | system | `COUNTRY` | one of the country's wormhole stations reaches the system |
| `ftl_ai_war_target_system` | system | `COUNTRY` | a war target of the country: an enemy capital or a system the country claims |
| `ftl_waystation_within_reach` | system | `COUNTRY`, `MIN` | nomad waystations: `MIN` own waystations within the warp range / the range of one wormhole station |
| `ftl_starbase_is_armed` | starbase | — | the starbase has a weapon module |
| `ftl_fortress_threat_by_distance` | starbase | — | a not friendly regular empire within 100 units, and the owner or it uses warp / wormholes |
| `ftl_borders_by_distance` | country | `COUNTRY` | the countries border each other by distance (one of them warp / wormholes; `is_neighbor_of`) |
| `ftl_frontier_by_distance` | system | `COUNTRY` | the country uses warp / wormholes, and a not friendly regular empire is within 100 units |

## 9. Objects of the mod

**Components:**
- `WARP_DRIVE_1/2/3`, `BIO_WARP_DRIVE_1/2/3`, `FAUNA_WARP_DRIVE_1/2/3` — warp drives (50/70/90 units,
  speed x1/1.5/2, windup and winddown x1/0.75/0.5);
- `JUMP_DRIVE_1`, `PSI_JUMP_DRIVE_1`, `BIO_JUMP_DRIVE_1`, `BIO_PSI_JUMP_DRIVE_1`, `BIO_DRIVE_4`, `BIO_DRIVE_5` (vanilla, overridden) — jump drives (`jump`, moves 100 / 150 units; the Jump order as vanilla). Hyperdrive 3 / bio drive 3 no longer upgrade into them (another FTL type);
- `WORMHOLE_DRIVE`, `BIO_WORMHOLE_DRIVE`, `FAUNA_WORMHOLE_DRIVE` (space fauna hulls) — "Wormhole Stabiliser";
- `FTL_WORMHOLE_GENERATOR_0..3` — station generators (65/65/97/130 units), set
  `ftl_wormhole_generator`;
- `FTL_INHIBITOR_STATION` — inhibitor of the starbase building; `FTL_INHIBITOR_FALLEN` — inhibitor of
  fallen empires; `STARBASE_AURA_FTL_MAGNET` — FTL magnet.

**Starbase buildings:** `ftl_inhibitor_building` (the empty slot reads "Inhibitor Slot"; starports and up,
deep space citadels, orbital rings), `ftl_magnet_building` (starports and up, deep space citadels, orbital rings).

**Planet building:** `building_ftl_inhibitor` (tech_ftl_inhibitor, one per planet, catch radius `INHIBITOR_RADIUS`).
Planets inhibit FTL only with it: the vanilla `building_fortress`, `building_grand_battlements_of_steel`,
`building_planetary_carapace_2` and `building_citadel_uplink` lost `planetary_ftl_inhibitor`
(`zz_ftl_overhaul_buildings.txt`); fallen empire strongholds keep it.

**Technologies:** `tech_warp_drive_1/2/3`, `tech_wormhole_generation_1/2/3`, `tech_ftl_magnet`
(after `tech_ftl_inhibitor`). Start technology of a warp empire: `tech_warp_drive_1`; of a wormhole
empire: `tech_wormhole_generation_1`.

**Other:** ship size and section `ftl_wormhole_station`, megastructure `ftl_wormhole_station`,
ambient object `ftl_warp_anchor_object`, the "FTL Method" tab (`interface/ftl_ship_ftl_editor.gui`).

## 10. Localisation

### Numbers from the settings: `FTLO_VAL_*` (DLL)
Any text can reference `$FTLO_VAL_...$`; the DLL puts in the real value from the component fields
and defines (updated when they change):

| key | value |
|---|---|
| `FTLO_VAL_<COMPONENT_KEY>_INHIBITOR_RADIUS` | inhibitor radius |
| `FTLO_VAL_DEFINE_<NAME>` | any value of section 5 (and `FTL_MAGNET_DISTANCE`) |

Example: `Jump range: §Y$FTLO_VAL_WARP_DRIVE_2_RANGE$§! units`
Give every used key a fallback in your yml (`FTLO_VAL_...: "?"`) — shown when the DLL is missing.

### Refusal texts (DLL)
- `FTL_NO_PATH_WARP`, `FTL_NO_PATH_WORMHOLE` — instead of the vanilla `FLEET_NO_PATH` ("no route")
  for warp and wormhole fleets (system tooltip on the map, move order check);
- `SHIP_TRANSFER_DIFFERENT_FTL` (vanilla key) — in the tooltip of a ship transfer / fleet merge with
  different FTL types.

## 11. Changed vanilla files and objects

**Files replaced as a whole** (same name as the vanilla file):

| file | change |
|---|---|
| `interface/customize_species.gui` | the "FTL Method" tab of the empire designer |
| `interface/new_game_setup.gui` | empire preview (selection): the FTL method where the origin was (filled by the DLL), the origin below the government / species panels |
| `interface/main_bottom.gui` * | map filter button "wormhole station ranges" |
| `gfx/FX/sensor_range.shader` * | third range circle colour (red: inhibitor radii) |

\* — copies of the vanilla files with the mod's changes (GUI and shader files can only be replaced as a whole).

**Objects overridden by key:**
- FTL drives (`component_templates/00_aaa_ftl_overhaul_vanilla_drives.txt`, the first definition wins): `SUBSPACE_DRIVE`
  (eager explorers' start drive) is a very slow warp drive for every FTL type (range 80, speed ×0.2, windup ×2, winddown
  ×0.5); `HYPER_DRIVE_1..3`, `BIO_DRIVE_1..3` not available to warp / wormhole countries; the mod's own drives (warp
  drives, the Wormhole Stabiliser, the Subspace Drive copies `FTL_SUBSPACE_WARP_DRIVE` / `FTL_SUBSPACE_WORMHOLE_DRIVE`
  that upgrade to `WARP_DRIVE_1` / `WORMHOLE_DRIVE`) are in `component_templates/ftl_overhaul_drives.txt`;
- ship sizes `constructor`, `colonizer`, `sponsored_colonizer`, `lithoid_colonizer`, `guided_sapience_colonizer`, `science`,
  `nomads_constructor` (`ship_sizes/zz_ftl_overhaul_ship_sizes.txt`): hulls that need an FTL technology also accept the
  warp / wormhole start technologies;
- AI starbase templates (`starbase_types/zz_ftl_overhaul_starbase_types.txt`, 8 types): inhibitor and magnet in
  fortresses (weights 2.0 / 1.5), inhibitor on armed starbases (0.5); the fortress type also on a threat by distance;
- 15 fallen empire citadel designs (`global_ship_designs/000_000_ftl_overhaul_fallen_empire_designs.txt`, the first one loaded wins): the working
  inhibitor `FTL_INHIBITOR_FALLEN`;
- `waystation_megastructure` (nomad waystations: by distance for warp / wormholes) and `deep_space_citadel_0` (AI
  weight of the Deep Space Citadel: also frontier systems by distance) — `megastructures/zz_ftl_overhaul_megastructures.txt`;
- `opinion_encroaching_borders` (also borders by distance), `decision_starfire_cannon` (AI weight of the Starfire
  Cannon: also frontier systems by distance);
- events by id (`events/000_000_ftl_overhaul_fallen_empire_events.txt`): `fallen_empires.3` (demand to leave the
  border), `fallen_empires.10` (contact) — also neighbours by distance;
- drive rewards of warp / wormhole countries (`events/000_000_ftl_overhaul_drive_rewards.txt`, events by id —
  the first one loaded wins, hence the name): `game_start.1` ("Eager Explorers": the option of
  the own drive technology 1 for every eager explorer; `tech_warp_drive_1` / `tech_wormhole_generation_1` are not start
  technologies of eager explorers), `origin.220` (Scion gift), `over.60` (Yuht Jabbardeeni cache), `astral_planes.2200`
  (hyperspace specialty), `story.1`–`story.7` (first contact report, egalitarian option), `grand_archive.8005` (Grand
  Archive); by key (`zz_` files, the last one wins): `stormbound_final_reward`, `exploration_rewards_4`
  / `_7`. A warp / wormhole country gets its own drive technology of the same tier (`tech_warp_drive_N` /
  `tech_wormhole_generation_N`) instead of `tech_hyper_drive_N`; the anomaly "Infestation" (`anomaly.6810` / `6820`)
  still gives a hyperdrive;
- `tech_hyper_drive_1` — not a start technology of warp / wormhole countries and not offered to
  them (only reverse engineering gives it);
- `tech_ftl_inhibitor` — no prerequisite `tech_hyper_drive_1`; unlocks the inhibitor building;
- `BIO_HYPER_DRIVE_1/2/3` — the AI of warp / wormhole countries does not use them;
- `STARBASE_AURA_FTL_INHIBITOR` — left empty (the inhibitor is a building now);
- `has_neighboring_waystation`, `nomad_new_low_value_wayline_site` — neighbouring nomad
  waystations by distance for warp / wormholes;
- localisation `replace/`: the empty inhibitor slot.

## 12. What the DLL changes in the game rules

For **warp and wormhole** countries and fleets (hyperspace stays vanilla):
- path finding, jumps, travel time, windup and winddown; warp flight through space;
- path cache (FTL type, warp range, wormhole stations in the key);
- sensors spread by distance, not along hyperlanes;
- country paths (the game's path caches: sectors, outpost and claim cost, AI expansion and threats,
  `border_range`, triggers `distance` and `closest_system`) — the vanilla search without hyperlanes, over
  hidden anchors within `NEIGHBOR_DISTANCE` and vanilla bypasses; an anchor edge costs like a hyperlane
  of the same length;
- country neighbours (`is_neighbor_of`, `any_neighbor_country`, `neighbor_to_system`) — the vanilla rule for
  everyone, but links of the mod's bypasses count only between systems within `NEIGHBOR_DISTANCE`;
- AI: claims, vulnerable planets, hostile fleets nearby, fleet target search, conquest path,
  interior and border systems, enemy wormhole stations as targets; a "neighbouring system" for the AI is a
  system within `NEIGHBOR_DISTANCE` on the same island plus the hyperlane neighbours (threat ring, vulnerable
  planets, interior systems, border of a military target); fleet target search and the conquest path follow the
  fleet's FTL (drive range, own stations);
- nomad waystations link by distance; their lines are drawn without the hyperlane view too;
- hyperlanes are hidden on the map, and the hyperlane arrows at the edge of the system view too, while the player has no
  `tech_hyper_drive_1`.

For **everybody**:
- FTL inhibitors catch jumps through bypasses with `ftl_overhaul_inhibitable = line` / `reach` (warp anchors,
  wormhole stations) at the start of the jump: the fleet ends up at the edge of the inhibitor's system,
  orders are cancelled, a message is sent — unless the target is the inhibitor's system; vanilla
  bypasses are not caught; inhibitors do not change path finding (fleet routes, outpost cost, sectors and
  other country paths ignore them);
- an FTL magnet pulls fleets arriving through bypasses with `ftl_overhaul_magnetic = yes` (and, as in
  vanilla, by hyperlane);
- no fleets with mixed FTL types (the FTL type of a jump drive ship differs from a warp one): ship transfer and fleet
  merging are refused; a fleet that became mixed anyway (events, old saves) is split every day — the ships of another
  type than the first ship go to a new fleet; `create_ship` may add a ship of another type (split the next day); the
  Fleet Manager lists only designs of the template's FTL type (its first design) and refuses others;
- jump drive fleets: normal moves as warp within the ship's `ship_jump_range_add` (anchors; windup / winddown per jump,
  instant unless `ship_jump_flight_speed`), caught by inhibitors; the vanilla Jump order (range `JUMP_DRIVE_RANGE` ×
  (1 + `ship_ftl_jumpdrive_range_mult`), cooldown and malus) is not caught; the map circle shows the Jump order range;
- AI: when the normal route of an AI fleet with jump drives would be caught by a hostile inhibitor (or the fleet is
  trapped in an inhibitor's system), the AI may use the Jump order even for a target closer than `MIN_DISTANCE_TO_JUMP`
  (bravery and range stay vanilla);
- a jump through a warp anchor leaves the system and comes out of the target system on the outer edge, on the side of
  the other system (wormhole stations: at the station); a jump caught by an inhibitor starts where the fleet is and comes out on
  the side it started from; an FTL magnet pulls the arrival next to itself;
- wormhole effects stay where they opened (they do not follow the ship): at an end without a station a
  swirl, the wormhole body and the natural wormhole's stretched ring (2 s), at a station the 1.9 rings, the
  body and the stretched ring;
- tooltips with numbers (`FTLO_VAL_*`) and refusal reasons.

The DLL only works with the game build it was made for (SHA-256 of `stellaris.exe`); on an
unknown build it changes nothing. Log: `stellaris_ftl.log` in the game folder.
