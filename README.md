# Stellaris FTL Overhaul

*Русский текст — ниже.*

> **Unofficial fan mod.** Not affiliated with, endorsed or sponsored by Paradox Interactive.
> Stellaris and Paradox Interactive are trademarks of Paradox Interactive AB. The mod is free and
> made for non-commercial use, under Paradox's rules for user-generated content.

A mod for **Stellaris 4.6.2** (Windows, 64-bit) that brings back the three FTL methods of the old
game — **hyperspace, warp and wormholes** — with their own rules, as in Stellaris 1.9:

- **Warp:** ships jump straight to any system within their drive's range (no hyperlanes needed),
  with windup, flight through space and winddown.
- **Wormholes:** immobile wormhole stations open wormholes to systems within their generator's
  range; fleets travel between them.
- **Hyperspace:** the usual hyperlanes.
- Each empire picks its FTL method in the empire designer; the game setup screen chooses which
  methods are allowed. FTL inhibitors and FTL magnets (the 1.9 subspace snare) catch warp and
  wormhole jumps. For warp and wormhole empires the
  hyperlane-based rules (outpost cost, sectors, AI expansion, claims and threats, borders) count jumps
  over hidden warp anchors up to `NEIGHBOR_DISTANCE` apart; sensors spread by distance.
- Warp and wormhole jumps leave and enter a system at its outer edge, on the side of the other system; wormhole
  fleets leave from and arrive at their own wormhole station when the system has one.
- **Wormhole stations by access** (as 1.9): in own and unclaimed systems, in enemy systems at war, and in another
  empire's systems with the trade deal item "Wormhole Station Access", in a federation, as overlord (a subject only by
  an agreement term) — never through closed borders. Nomads build anywhere, but a station without a wayline pact gives
  the system owner the Demarcation casus belli, whose victory also removes such stations. A station that loses its
  access gets a warning and is dismantled a month later (after a war: when the truce ends). The AI asks for and sells
  this access in trade deals. A destroyed station leaves debris; an outpost in a system with an own station costs as
  one jump away (define `OUTPOST_STATION_ONE_JUMP`).
- Fleets that cannot explore (construction ships, science ships without a scientist, fleets without an admiral) do not
  warp or wormhole into unexplored systems, as in vanilla.
- The empire selection screen shows the FTL method of each empire (picture, name and description) where the
  origin was; the origin is shown below the government and species panels.
- Without the hyperdrive technology the hyperlanes are hidden on the galaxy map and their arrows in the system view.
- **Jump drives** (vanilla jump drives, psionic and bio ones) are their own FTL type for every empire: normal moves jump
  from system to system within the drive's range (15 days windup, 5 days winddown, instant transit) and inhibitors catch
  them; the vanilla Jump order stays (not caught by inhibitors, cooldown afterwards). The AI uses the Jump order to get
  past FTL inhibitors.
- Ships with different FTL types never share a fleet: mixed fleets (events, old saves) are split, the Fleet Manager
  offers only designs of the template's FTL type. FTL components need only their technology (an empire can build ships
  of another FTL type after FTL reverse engineering).
- FTL inhibitors are buildings: on starbases from starport up, deep space citadels and orbital rings (the FTL magnet
  too), and the **Planetary FTL Inhibitor** on planets; planets do not inhibit by themselves any more (fallen empire
  strongholds still do). The AI builds planetary inhibitors on its frontier worlds.
- Warp and wormhole empires rarely build hyper relays (unless a hyperspace ally or subject can use them).
- FTL drive stats are ship modifiers shown in the component tooltips (warp range / speed / windup / winddown, jump drive
  move range, wormhole generator range, simultaneous wormholes of a station).
- The galaxy map tooltip names the reason when a fleet has no route because of a jump condition.
- Faster: idle automated ships (construction ships, explorers) with nothing to do retry only every 10 days; repeated
  warp path searches are cached.
- **One path search for every FTL method:** fleet routes use an A* estimate for hyperspace, warp, jump drives and
  wormholes alike (much faster: about 2.5x for warp fleets), and every jump costs what it costs the fleet itself
  (hyperdrive windup / winddown / speed with modifiers, wormhole opening time). Long warp / wormhole links are built when
  a fleet needs them, so ranges can grow without slowing the game down.
- The **Prethoryn Scourge** travels by warp (as in 1.9) and plans its invasions by warp jumps.
- Dormant marauders are neutral to dormant fallen empires (fallen empire warships carry jump drives and would otherwise
  wipe the marauders out early); the hostility returns when a fallen empire awakens.

**Choosing the FTL method in the empire designer**

![Choosing the FTL method](docs/images/ftl_choice.gif)

**Warp jump**

![Warp jump](docs/images/warp_drive.gif)

**Wormhole jump**

![Wormhole jump](docs/images/wormhole.gif)

**An FTL inhibitor catches a warp jump**

![FTL inhibitor](docs/images/inhibitor.gif)

The mod has two parts, and both are required:

1. **`version.dll`** — the code part (this repository's `src/`). It is loaded by the game from its
   own folder and changes path finding, jumps and other game rules.
2. **The script mod** `mod/stellaris_ftl_overhaul` — components, technologies, buildings, texts.

## Installation

The mod has two parts and **both** are needed:
1. **The script mod** `stellaris_ftl_overhaul` — technologies, components, buildings, texts.
2. **`version.dll`** — the code that changes the game's rules (path finding, jumps, inhibitors). Without it the mod
   does not work.

The DLL works only with its own game version: v0.7 — with **Stellaris 4.6.2** (Windows, 64-bit). On any other version
the DLL changes nothing and the game runs as without it — wait for a new version of the mod.

### Option 1. The mod from the Steam Workshop
1. Subscribe to the mod on the [Steam Workshop](https://steamcommunity.com/sharedfiles/filedetails/?id=3850378017).
2. Open the [releases page](https://github.com/Sigmarit1/StellarisFTL-Overhaul/releases) and download the archive of the
   latest version, `StellarisFTL-Overhaul-vX.Y-4.6.2.zip` (its game version must match yours).
3. Unpack it into a temporary folder — only `version.dll` is needed from it.
4. In Steam: right click on Stellaris → Manage → Browse local files. The folder with `stellaris.exe` opens.
5. Copy `version.dll` there.
6. Start the launcher, enable the mod in your playset and start a **new** game.

### Option 2. Without the Steam Workshop
1. Download the release archive from the [releases page](https://github.com/Sigmarit1/StellarisFTL-Overhaul/releases)
   and unpack it. Inside: `version.dll`, the folder `stellaris_ftl_overhaul`, the file `stellaris_ftl_overhaul.mod`,
   `INSTALL.txt`.
2. Copy the folder `stellaris_ftl_overhaul` and the file `stellaris_ftl_overhaul.mod` into
   `Documents\Paradox Interactive\Stellaris\mod\` (if your Documents folder was moved, e.g. to OneDrive, look for
   `Paradox Interactive` there).
3. Open `stellaris_ftl_overhaul.mod` in a text editor and in the line `path=` replace `<YOU>` so that it is the full path
   to the mod folder, with forward slashes:
   ```
   path="C:/Users/Ivan/Documents/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul"
   ```
4. Copy `version.dll` next to `stellaris.exe` (Steam → Manage → Browse local files).
5. Enable the mod in the launcher and start a new game.

### Option 3. Build the DLL yourself
You need: Windows 10/11 64-bit; Visual Studio 2022 with "Desktop development with C++" (MSVC v143, Windows SDK);
CMake 3.20 or newer (included in Visual Studio); Git.

1. Get the sources with MinHook:
   ```
   git clone --recursive https://github.com/Sigmarit1/StellarisFTL-Overhaul.git
   cd StellarisFTL-Overhaul
   ```
   (cloned without `--recursive`: `git submodule update --init`)
2. Build:
   ```
   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
   cmake --build build --config Release
   ```
   Result: `build\Release\version.dll`. The C++ runtime is linked statically (no VC++ Redistributable needed).
3. Copy `version.dll` into the game folder as in option 1.
4. The script mod: from the Steam Workshop (option 1) or the repository folder `mod/stellaris_ftl_overhaul` — copy it to
   `Documents\Paradox Interactive\Stellaris\mod\` and create `stellaris_ftl_overhaul.mod` next to it with the content of
   `descriptor.mod` plus the `path="…"` line, as in option 2.

### Check that it works
After the game starts, `stellaris_ftl.log` appears in the game folder. Near its beginning:
```
exe SHA-256 ok: Stellaris 4.6.2
FTL hooks (...) enabled: MH_OK
```
If it says `exe SHA-256 ... is not a known build: hooks NOT installed`, the game version is not the one the DLL was made
for — get the version of the mod for your game version.

### Removal
Delete `version.dll` from the game folder and disable the mod in the launcher.

### Good to know
- Multiplayer: every player needs the same DLL and mod.
- Ironman / achievements: the mod changes the checksum.
- Start a new game; saves made without the mod may not work correctly with it.
- Antivirus programs sometimes react to `version.dll` (it is loaded into the game). Compare the archive's SHA-256 with
  the one in the release description, or build the DLL yourself (option 3).
- Optional: `stellaris_ftl.ini` in the mod folder sets the default FTL mode of a new game.

## Script reference (for modders)

The StellarisFTL DLL adds script keys of its own. Without the DLL the game does not know them.
Full reference (flags, events, effects, triggers, localisation keys, changed vanilla files, DLL rule
changes): [`docs/REFERENCE.md`](docs/REFERENCE.md) (English), [`docs/REFERENCE_ru.md`](docs/REFERENCE_ru.md) (Russian).

### Component fields (`utility_component_template`)

| field | values | meaning |
|---|---|---|
| `ftl_overhaul_type` | `warp` / `jump` / `wormhole` / `wormhole_generator` | a warp drive / the drive of wormhole ships / the generator of a wormhole station. Without it a FTL component is a hyperdrive |
| `ftl_overhaul_inhibitor_radius` | number > 0 | FTL inhibitor component: catch radius (default `INHIBITOR_RADIUS`) |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | trigger block | any FTL drive: from / into which systems its normal moves may jump (THIS = system, FROM = owner, FROMFROM = fleet; cached per day; not the vanilla Jump order, not hyperlanes) |

```
utility_component_template = {
	key = "WARP_DRIVE_2"
	ftl = yes
	ftl_overhaul_type = warp
	ftl_overhaul_range = 70
	ftl_overhaul_speed = 1.5
	ftl_overhaul_windup = 0.75
	ftl_overhaul_winddown = 0.75
	...
}
```

A bad value gives "Malformed token" in `error.log` (file and line).

### Bypass types (`common/bypass`)

New `connection_type` values:

| value | meaning |
|---|---|
| `warp` | warp bypass: linked to bypasses of the same type; only warp fleets use it. Without `ftl_overhaul_range` links reach `WARP_MAX_JUMP_RANGE` and a jump is limited by the fleet's drive range |
| `wormhole` | wormhole station bypass: linked to the warp anchors within the station's generator range; only wormhole fleets of the station's owner use it |

Fields of a `connection_type = warp` bypass type:

| field | values | default | meaning |
|---|---|---|---|
| `ftl_overhaul_range` | number > 0 | none | own range: links to the same type within it, jumps that far whatever the drive |
| `ftl_overhaul_flight` | `yes` / `no` | `yes` | fly through space / instant transit |
| `ftl_overhaul_speed` | number > 0 | 1.0 | x the fleet's warp speed while flying |
| `ftl_overhaul_windup` | `script` / `distance` | `distance` | windup / winddown from `windup_time` / `winddown_time` of the type, or by distance (as anchors) |

Fields of any bypass type (default `no`; the bypass decides, not the fleet's FTL type):

| field | values | meaning |
|---|---|---|
| `ftl_overhaul_inhibitable` | `no` / `line` / `reach` | caught by hostile FTL inhibitors: `line` — the jump line passes an inhibitor's catch radius; `reach` — the same, only inhibitors within the jump's reach (warp range / station range). Never a jump back to where the fleet came from; from the inhibitor's own system a fleet may only go back |
| `ftl_overhaul_magnetic` | `yes` / `no` | fleets arriving through it come out next to a hostile FTL magnet |
| `ftl_overhaul_users` | `hyper` / `warp` / `wormhole` / `jump`, several in quotes | which fleets may use the bypass (default: every fleet); the type's own rules (range, own station) still apply |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | trigger block | none | conditions of the bypass itself: from which system (the entry bypass's) / into which system (the exit bypass's) a move through bypasses of this type may go - for every fleet, any FTL type; vanilla types too when overridden (e.g. gateways). THIS = the system, FROM = the fleet's owner, FROMFROM = the fleet (searches without a fleet: no fleet, the country if known). Cached per day |

The mod's warp anchors and wormhole stations have both inhibitor/magnet keys; vanilla gateways and wormholes have none. Users: anchors `"warp wormhole jump"`, stations `wormhole`, vanilla hyper relays `hyper` (overridden).

`create_bypass` also works in ambient object scope (warp anchors) and ship scope (wormhole
stations; the bypass is deleted with the ship).

Bypass types of the mod:
- `ftl_warp_anchor` — a hidden warp anchor in every system (`connection_type = warp`). Star flag
  `ftl_no_warp_anchor` forbids it in a system; created by the effect `ftl_create_warp_anchor`
  (events `ftl_anchor.1` at game start, `ftl_anchor.2` yearly).
- `ftl_wormhole_station` — the bypass of a wormhole station ship (`connection_type = wormhole`),
  effect `ftl_create_wormhole_station = { LOCATION = <scope> DISTANCE = <number> }`.

### Defines (`NFTLOverhaul`, `common/defines/ftl_overhaul_defines.txt`)

Distances in map units (as the trigger `distance`).

| key | default | meaning |
|---|---|---|
| `WARP_MAX_JUMP_RANGE` | 150 | longest warp jump / jump drive move at all; longest link of warp anchors |
| `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` | 150 / 50 | jump drive normal moves: windup / winddown, micro updates (10 per day) |
| `NEIGHBOR_DISTANCE` | 30 | one jump of a warp / wormhole empire (anchors no farther apart than this; no anchor chain: straight distance / this); a warp anchor / wormhole station link makes countries neighbours only within this distance |
| `WORMHOLE_MAX_RANGE` | 130 | largest wormhole station range |
| `WORMHOLE_BASE_RANGE` | 65 | range of a station without a generator |
| `WORMHOLE_BASE_CAPACITY` | 200 | capacity to open a wormhole: this + fleet size |
| `WORMHOLE_FOREIGN_CAPACITY_MULT` | 1.3 | x into a system not owned by the fleet's owner |
| `WORMHOLE_OPEN_RATE` | 1.3 | capacity a station gathers per micro update (10 per day) |
| `WORMHOLE_STATION_QUEUE` | 1 | wormholes a station opens at once (+ its `ship_wormhole_queue_add`); 0: no queue |
| `OUTPOST_STATION_ONE_JUMP` | 1 | 1: an outpost in a system with an own wormhole station costs as one jump away; 0: off |
| `PATH_HEURISTIC` | 1 | 1: A* estimate in fleet path searches; 0: the vanilla search (for comparison; to be removed in 1.0) |
| `WARP_SPEED_PERCENT` | 35 | warp flight speed, % of the hyperdrive speed |
| `WARP_WINDUP_PER_UNIT` | 1 | windup, micro updates per map unit |
| `WARP_WINDDOWN_PER_UNIT` | 8 | winddown, micro updates per map unit |
| `INHIBITOR_RADIUS` | 35 | catch radius of inhibitors without `ftl_overhaul_inhibitor_radius` |

The FTL magnet pull distance is the vanilla `NGameplay.FTL_MAGNET_DISTANCE`.

### Modifiers

Ship: `ship_warp_range_add`, `ship_warp_range_mult`, `ship_warp_speed_mult`, `ship_warp_windup_mult`,
`ship_warp_winddown_mult`; jump drives: `ship_jump_range_add`, `ship_jump_range_mult`, `ship_jump_windup_mult`,
`ship_jump_winddown_mult`, `ship_jump_flight_speed`; wormhole stations: `ship_wormhole_range_add`, `ship_wormhole_queue_add`. The mod's drives and generators give their own values with these
(`ship_modifier`). Country: `country_wormhole_range_mult`, `country_wormhole_open_speed_mult`.

### Numbers in texts

`$FTLO_VAL_<COMPONENT_KEY>_INHIBITOR_RADIUS$` and
`$FTLO_VAL_DEFINE_<NAME>$` are filled in by the DLL with the real values; give each used key a
fallback in your yml (`FTLO_VAL_...: "?"`).

## Files based on vanilla files

The mod changes vanilla objects by overriding only those objects (events by id, other objects by key), so the rest
of the vanilla files stays as in the game. A few files are whole copies of vanilla files with the mod's changes
(the empire designer, empire selection and galaxy map bottom bar GUI, the sensor range shader). Everything is
ready to use; nothing has to be run to install the mod.

## License

The code and the mod's own scripts: **GNU GPL v3** (see `LICENSE`). Game content inside the mod
(vanilla files, icons and models of Stellaris, including those of version 1.9) belongs to Paradox
Interactive and is used under its rules for user-made content; it is not covered by the GPL.
[MinHook](https://github.com/TsudaKageyu/minhook) (submodule `third_party/minhook`) — BSD 2-Clause.

---

# Stellaris FTL Overhaul (по-русски)

> **Неофициальный фанатский мод.** Не связан с Paradox Interactive, не одобрен и не спонсирован ею.
> Stellaris и Paradox Interactive — товарные знаки Paradox Interactive AB. Мод бесплатный и сделан
> для некоммерческого использования по правилам Paradox для пользовательского контента.

Мод для **Stellaris 4.6.2** (Windows, 64 бит): возвращает три способа сверхсветового перемещения
старой игры — **гипер, варп и червоточины** — со своими правилами, как в Stellaris 1.9:

- **Варп:** корабли прыгают напрямую в любую систему в пределах дальности двигателя, без
  гиперлиний: разгон, полёт через космос, торможение.
- **Червоточины:** неподвижные станции червоточин открывают червоточины в системы в радиусе своего
  генератора; флоты перемещаются между ними.
- **Гипер:** обычные гиперлинии.
- Способ FTL выбирается в конструкторе империи; на экране новой игры — какие способы разрешены.
  Подавители FTL и FTL-магниты ловят варп- и червоточинные прыжки.
  У варп- и червоточинных империй правила «по гиперлиниям» (цена аванпоста, секторы, расширение,
  претензии и угрозы ИИ, границы) считают прыжки по скрытым варп-якорям не дальше `NEIGHBOR_DISTANCE`;
  сенсоры — по расстоянию.
- Варп- и червоточинные прыжки уходят из системы и входят в неё на внешнем краю, со стороны другой системы;
  червоточинные флоты уходят и прибывают у своей станции червоточин, если она есть в системе.
- **Станции червоточин по доступу** (как в 1.9): в своих и ничьих системах, во вражеских во время войны, в системах
  другой империи — по пункту торговой сделки «Доступ к станциям червоточин», в федерации, у подданного (подданный у
  сюзерена — по пункту соглашения); через закрытые границы — никогда. Кочевники строят везде, но станция без
  маршрутного пакта даёт владельцу системы повод к войне «Демаркация», победа по нему сносит и такие станции. Станция
  без доступа получает предупреждение и через месяц сносится (после войны — по окончании перемирия). ИИ просит и
  продаёт этот доступ в торговых сделках. Уничтоженная станция оставляет обломки; аванпост в системе со своей станцией
  стоит как за один прыжок (define `OUTPOST_STATION_ONE_JUMP`).
- Флоты, которые не могут исследовать (строители, научные без учёного, флоты без адмирала), не уходят варпом и
  червоточинами в неисследованные системы, как в ванили.
- В окне выбора империи на месте происхождения показан способ FTL империи (картинка, название, описание);
  происхождение — под панелями правительства и вида.
- Без технологии гипердвигателя гиперлинии скрыты на карте галактики, а их стрелки — в виде системы.
- **Прыжковые двигатели** (ванильные, псионические, био) — свой тип FTL для всех империй: обычный ход — прыжки между
  системами в пределах дальности двигателя (разгон 15 дней, торможение 5, перелёт мгновенный), подавители его ловят;
  ванильный приказ «Прыжок» остаётся (подавители его не ловят, после него перезарядка). ИИ прыгает приказом «Прыжок»
  в обход подавителей.
- Корабли с разными типами FTL не бывают в одном флоте: смешанные флоты (события, старые сохранения) разделяются,
  менеджер флотов предлагает только проекты типа FTL шаблона. FTL-компонентам нужна только их технология (после обратной
  разработки FTL империя может строить корабли другого типа).
- Подавители FTL — здания: на звёздных базах от порта, цитаделях глубокого космоса и орбитальных кольцах (FTL-магнит
  тоже), и **Планетарный подавитель FTL** на планетах; сами планеты больше не подавляют (твердыни угасших — по-прежнему).
  ИИ строит планетарные подавители на пограничных мирах.
- Варп- и червоточинные империи редко строят гиперретрансляторы (если ими не может пользоваться гипер-союзник или подданный).
- Характеристики FTL-двигателей — модификаторы корабля, видны в подсказке компонента (дальность / скорость / разгон /
  торможение варпа, дальность хода прыжкового двигателя, дальность генератора червоточин, одновременные червоточины станции).
- Подсказка системы на карте называет причину, если пути нет из-за условия прыжка.
- Быстрее: простаивающие автоматические корабли (строители, исследователи) повторяют поиск цели раз в 10 дней; повторные
  поиски пути варп-флотов кэшируются.
- **Один поиск пути для всех способов FTL:** маршруты флотов строятся с оценкой A* для гипера, варпа, прыжковых
  двигателей и червоточин одинаково (намного быстрее: у варп-флотов примерно в 2,5 раза), а каждый прыжок стоит столько,
  сколько он стоит самому флоту (разгон / торможение / скорость гипердвигателя с модификаторами, время открытия
  червоточины). Длинные связи варпа и червоточин строятся, когда они нужны флоту, — дальности можно поднимать без
  замедления игры.
- **Преторианская напасть** летает на варпе (как в 1.9) и планирует вторжения по варп-прыжкам.
- Спящие мародёры нейтральны к спящим угасшим империям (боевые корабли угасших несут прыжковые двигатели и иначе
  громили бы мародёров в начале партии); вражда возвращается, когда угасшая пробуждается.

**Выбор способа FTL в конструкторе империи**

![Выбор способа FTL](docs/images/ftl_choice.gif)

**Варп-прыжок**

![Варп-прыжок](docs/images/warp_drive.gif)

**Прыжок через червоточину**

![Прыжок через червоточину](docs/images/wormhole.gif)

**Подавитель FTL перехватывает варп-прыжок**

![Подавитель FTL](docs/images/inhibitor.gif)

У мода две части, нужны обе:

1. **`version.dll`** — код (папка `src/`). Игра сама загружает её из своей папки; DLL меняет поиск
   пути, прыжки и другие правила.
2. **Скриптовый мод** `mod/stellaris_ftl_overhaul` — компоненты, технологии, здания, тексты.

## Установка

Мод состоит из двух частей, нужны **обе**:
1. **Скриптовый мод** `stellaris_ftl_overhaul` — технологии, компоненты, здания, тексты.
2. **`version.dll`** — код, который меняет правила игры (поиск пути, прыжки, подавители). Без него мод не работает.

DLL работает только со своей версией игры: v0.7 — со **Stellaris 4.6.2** (Windows, 64 бит). На другой версии DLL
ничего не меняет, игра идёт как без неё — нужно дождаться новой версии мода.

### Вариант 1. Мод из мастерской Steam
1. Подпишитесь на мод в [мастерской Steam](https://steamcommunity.com/sharedfiles/filedetails/?id=3850378017).
2. Откройте [страницу релизов](https://github.com/Sigmarit1/StellarisFTL-Overhaul/releases) и скачайте архив последней
   версии `StellarisFTL-Overhaul-vX.Y-4.6.2.zip` (версия игры в названии должна совпадать с вашей).
3. Распакуйте его во временную папку — из архива нужен только `version.dll`.
4. В Steam: правый клик по Stellaris → «Управление» → «Просмотреть локальные файлы». Откроется папка с `stellaris.exe`.
5. Скопируйте туда `version.dll`.
6. Запустите лаунчер, включите мод в наборе модов и начните **новую** партию.

### Вариант 2. Без мастерской Steam
1. Скачайте архив со [страницы релизов](https://github.com/Sigmarit1/StellarisFTL-Overhaul/releases) и распакуйте. Внутри:
   `version.dll`, папка `stellaris_ftl_overhaul`, файл `stellaris_ftl_overhaul.mod`, `INSTALL.txt`.
2. Скопируйте папку `stellaris_ftl_overhaul` и файл `stellaris_ftl_overhaul.mod` в
   `Документы\Paradox Interactive\Stellaris\mod\` (если документы перенесены, например в OneDrive, ищите
   `Paradox Interactive` там).
3. Откройте `stellaris_ftl_overhaul.mod` блокнотом и в строке `path=` замените `<YOU>` так, чтобы получился полный путь
   к папке мода, с прямыми слэшами:
   ```
   path="C:/Users/Ivan/Documents/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul"
   ```
4. Скопируйте `version.dll` в папку игры рядом с `stellaris.exe` (Steam → «Управление» → «Просмотреть локальные файлы»).
5. Включите мод в лаунчере и начните новую партию.

### Вариант 3. Собрать DLL самостоятельно
Нужно: Windows 10/11 64 бит; Visual Studio 2022 с набором «Разработка классических приложений на C++» (MSVC v143,
Windows SDK); CMake 3.20 или новее (входит в Visual Studio); Git.

1. Скачайте исходники вместе с MinHook:
   ```
   git clone --recursive https://github.com/Sigmarit1/StellarisFTL-Overhaul.git
   cd StellarisFTL-Overhaul
   ```
   (если клонировали без `--recursive`: `git submodule update --init`)
2. Соберите:
   ```
   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
   cmake --build build --config Release
   ```
   Результат — `build\Release\version.dll`. Среда выполнения C++ вшита в DLL, ставить VC++ Redistributable не нужно.
3. Скопируйте `version.dll` в папку игры, как в варианте 1.
4. Скриптовый мод — из мастерской (вариант 1) или из папки репозитория `mod/stellaris_ftl_overhaul`: скопируйте её в
   `Документы\Paradox Interactive\Stellaris\mod\` и создайте рядом `stellaris_ftl_overhaul.mod` с содержимым
   `descriptor.mod` и строкой `path="…"`, как в варианте 2.

### Как проверить, что всё работает
После запуска игры в её папке появится `stellaris_ftl.log`. В начале должны быть строки:
```
exe SHA-256 ok: Stellaris 4.6.2
FTL hooks (...) enabled: MH_OK
```
Если там `exe SHA-256 ... is not a known build: hooks NOT installed` — версия игры не та, для которой собрана DLL:
нужна версия мода под вашу версию игры.

### Удаление
Удалите `version.dll` из папки игры и выключите мод в лаунчере.

### Важно
- Сетевая игра: у всех игроков должны быть одинаковые DLL и мод.
- Ironman и достижения: мод меняет контрольную сумму.
- Начинайте новую партию: сохранения без мода могут работать с ним неправильно.
- Антивирус иногда реагирует на `version.dll` (она подгружается в игру). Сверьте SHA-256 архива с указанным в описании
  релиза или соберите DLL сами (вариант 3).
- Необязательно: `stellaris_ftl.ini` в папке мода задаёт режим FTL новой игры по умолчанию.

## Справочник для модостроителей

DLL добавляет свои скриптовые ключи; без DLL игра их не знает. Полный справочник (флаги, события,
эффекты, триггеры, ключи локализации, изменённые ванильные файлы, что меняет DLL) —
[`docs/REFERENCE_ru.md`](docs/REFERENCE_ru.md).

### Поля компонентов (`utility_component_template`)

| поле | значения | смысл |
|---|---|---|
| `ftl_overhaul_type` | `warp` / `jump` / `wormhole` / `wormhole_generator` | варп-двигатель / двигатель червоточинного корабля / генератор станции червоточин. Без поля FTL-компонент — гипердвигатель |
| `ftl_overhaul_inhibitor_radius` | число > 0 | компонент-подавитель: радиус перехвата (по умолчанию `INHIBITOR_RADIUS`) |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | блок условий | любой FTL-двигатель: из каких / в какие системы можно прыгать обычным ходом (THIS — система, FROM — владелец, FROMFROM — флот; кэш на день; не ванильный приказ «Прыжок», не гиперлинии) |

Неверное значение — «Malformed token» в `error.log` (с файлом и строкой).

### Типы байпасов (`common/bypass`)

Новые значения `connection_type`:

| значение | смысл |
|---|---|
| `warp` | варп-байпас: связан с байпасами того же типа, пользуются только варп-флоты. Без `ftl_overhaul_range` связи до `WARP_MAX_JUMP_RANGE`, прыжок ограничен дальностью двигателя флота |
| `wormhole` | байпас станции червоточин: связан с варп-якорями в радиусе генератора станции, пользуются только червоточинные флоты владельца |

Поля типа байпаса с `connection_type = warp`:

| поле | значения | по умолчанию | смысл |
|---|---|---|---|
| `ftl_overhaul_range` | число > 0 | нет | своя дальность: связи с тем же типом в этом радиусе, прыжок независимо от двигателя |
| `ftl_overhaul_flight` | `yes` / `no` | `yes` | полёт через космос / мгновенный переход |
| `ftl_overhaul_speed` | число > 0 | 1.0 | множитель к варп-скорости флота в полёте |
| `ftl_overhaul_windup` | `script` / `distance` | `distance` | разгон и торможение из `windup_time` / `winddown_time` типа или по расстоянию (как у якорей) |

Поля любого типа байпаса (по умолчанию `no`; решает байпас, а не тип FTL флота):

| поле | значения | смысл |
|---|---|---|
| `ftl_overhaul_inhibitable` | `no` / `line` / `reach` | ловят враждебные подавители FTL: `line` — линия прыжка проходит в радиусе перехвата; `reach` — то же, но только подавители в пределах досягаемости прыжка (дальность варпа / радиус станции). Прыжок назад, откуда флот прибыл, — никогда; из системы подавителя можно уйти только назад |
| `ftl_overhaul_magnetic` | `yes` / `no` | прибывшие через него выходят рядом с враждебным FTL-магнитом |
| `ftl_overhaul_users` | `hyper` / `warp` / `wormhole` / `jump`, несколько — в кавычках | какие флоты могут пользоваться байпасом (по умолчанию — все); правила типа (дальность, своя станция) остаются |
| `ftl_overhaul_jump_from` / `ftl_overhaul_jump_to` | блок условий | нет | условия самого байпаса: из какой системы (байпаса входа) / в какую (байпаса выхода) можно пройти через байпасы этого типа — для всех флотов любого типа FTL; ванильных типов тоже, если их переопределить (например, врата). THIS — система, FROM — страна флота, FROMFROM — флот (в поисках без флота: флота нет, страна — если известна). Кэш на день |

У варп-якорей и станций червоточин мода — оба ключа подавителя и магнита; у ванильных врат и червоточин — нет. Пользователи: якоря `"warp wormhole jump"`, станции `wormhole`, ванильные гиперретрансляторы `hyper` (переопределены).

`create_bypass` работает также у невидимых объектов (варп-якоря) и у кораблей (станции червоточин;
байпас удаляется вместе с кораблём).

Байпасы мода:
- `ftl_warp_anchor` — невидимый варп-якорь в каждой системе (`connection_type = warp`). Звёздный
  флаг `ftl_no_warp_anchor` запрещает его в системе; создаёт эффект `ftl_create_warp_anchor`
  (события `ftl_anchor.1` в начале игры, `ftl_anchor.2` раз в год).
- `ftl_wormhole_station` — байпас корабля-станции червоточин (`connection_type = wormhole`),
  эффект `ftl_create_wormhole_station = { LOCATION = <область> DISTANCE = <число> }`.

### Defines (`NFTLOverhaul`, `common/defines/ftl_overhaul_defines.txt`)

Расстояния — в единицах карты (как у триггера `distance`).

| ключ | по умолчанию | смысл |
|---|---|---|
| `WARP_MAX_JUMP_RANGE` | 150 | наибольший варп-прыжок / ход прыжкового двигателя; самая длинная связь якорей |
| `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` | 150 / 50 | обычный ход прыжкового двигателя: разгон / торможение, микрообновлений (10 в день) |
| `NEIGHBOR_DISTANCE` | 30 | один прыжок варп / червоточинной империи (якоря не дальше этого; нет цепочки — по прямой / это); связь варп-якоря / станции червоточин делает страны соседями только в пределах этого |
| `WORMHOLE_MAX_RANGE` | 130 | наибольший радиус станции червоточин |
| `WORMHOLE_BASE_RANGE` | 65 | радиус станции без генератора |
| `WORMHOLE_BASE_CAPACITY` | 200 | ёмкость открытия червоточины: это + размер флота |
| `WORMHOLE_FOREIGN_CAPACITY_MULT` | 1.3 | × в систему не своей страны |
| `WORMHOLE_OPEN_RATE` | 1.3 | ёмкость, которую станция набирает за микрообновление (10 в день) |
| `WORMHOLE_STATION_QUEUE` | 1 | сколько червоточин станция открывает одновременно (+ её `ship_wormhole_queue_add`); 0 — без очереди |
| `OUTPOST_STATION_ONE_JUMP` | 1 | 1 — аванпост в системе со своей станцией червоточин стоит как за один прыжок; 0 — выключено |
| `PATH_HEURISTIC` | 1 | 1 — оценка A* в поиске пути флотов; 0 — ванильный поиск (для сравнения; уберётся в 1.0) |
| `WARP_SPEED_PERCENT` | 35 | скорость варп-полёта, % от скорости гипера |
| `WARP_WINDUP_PER_UNIT` | 1 | разгон, микрообновлений на единицу расстояния |
| `WARP_WINDDOWN_PER_UNIT` | 8 | торможение, микрообновлений на единицу расстояния |
| `INHIBITOR_RADIUS` | 35 | радиус подавителя без `ftl_overhaul_inhibitor_radius` |

Расстояние притяжения FTL-магнита — ванильное `NGameplay.FTL_MAGNET_DISTANCE`.

### Модификаторы

Корабль: `ship_warp_range_add`, `ship_warp_range_mult`, `ship_warp_speed_mult`, `ship_warp_windup_mult`,
`ship_warp_winddown_mult`; прыжковые: `ship_jump_range_add`, `ship_jump_range_mult`, `ship_jump_windup_mult`,
`ship_jump_winddown_mult`, `ship_jump_flight_speed`; станции червоточин: `ship_wormhole_range_add`, `ship_wormhole_queue_add`. Двигатели и генераторы мода задают свои значения ими
(`ship_modifier`). Страна: `country_wormhole_range_mult`, `country_wormhole_open_speed_mult`.

### Числа в текстах

`$FTLO_VAL_<КЛЮЧ_КОМПОНЕНТА>_INHIBITOR_RADIUS$` и
`$FTLO_VAL_DEFINE_<ИМЯ>$` DLL заменяет настоящими значениями; положите в свой yml запасное значение
для каждого используемого ключа (`FTLO_VAL_...: "?"`).

## Файлы на основе ванильных

Мод меняет ванильные объекты, переопределяя только их (события — по id, остальное — по ключу), остальное в
ванильных файлах остаётся как в игре. Несколько файлов — целые копии ванильных с правками мода (GUI
конструктора империи, окна выбора империи и нижней панели карты, шейдер кругов). Всё готово к работе; для установки мода
ничего запускать не нужно.

## Лицензия

Код и собственные скрипты мода — **GNU GPL v3** (`LICENSE`). Содержимое игры в моде (ванильные
файлы, значки и модели Stellaris, в том числе версии 1.9) принадлежит Paradox Interactive и
используется по её правилам для пользовательского контента; GPL на него не распространяется.
MinHook (`third_party/minhook`) — BSD 2-Clause.
