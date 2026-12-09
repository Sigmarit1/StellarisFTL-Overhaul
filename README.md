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
- Warp and wormhole jumps leave and enter a system at its outer edge, on the side of the other system
  (wormhole stations: at the station).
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

1. Copy `version.dll` next to `stellaris.exe` (Steam: right click on Stellaris → Manage → Browse
   local files).
2. Copy the folder `stellaris_ftl_overhaul` into `Documents\Paradox Interactive\Stellaris\mod\`.
3. Next to that folder create the file `stellaris_ftl_overhaul.mod` with the content of
   `descriptor.mod` and one more line with the full path to the folder (forward slashes):
   ```
   path="C:/Users/<you>/Documents/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul"
   ```
4. Enable the mod in the launcher's playset.

**Removal:** delete `version.dll` from the game folder and disable the mod.

The DLL only works with the game build it was made for: it checks the SHA-256 of `stellaris.exe`
and installs nothing on an unknown build (the game then runs as without the DLL). Its log is
`stellaris_ftl.log` in the game folder. In multiplayer every player needs the same DLL and mod.

Optional: `stellaris_ftl.ini` in the mod folder sets the default FTL mode of a new game.

## Building the DLL

Visual Studio 2022 (MSVC x64) and CMake ≥ 3.20:

```
git submodule update --init
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

Result: `build/Release/version.dll`. The C++ runtime is linked statically (no VC++ redistributable
needed).

## Script reference (for modders)

The StellarisFTL DLL adds script keys of its own. Without the DLL the game does not know them.
Full reference (flags, events, effects, triggers, localisation keys, changed vanilla files, DLL rule
changes): [`docs/REFERENCE.md`](docs/REFERENCE.md) (English), [`docs/REFERENCE_ru.md`](docs/REFERENCE_ru.md) (Russian).

### Component fields (`utility_component_template`)

| field | values | meaning |
|---|---|---|
| `ftl_overhaul_type` | `warp` / `jump` / `wormhole` / `wormhole_generator` | a warp drive / the drive of wormhole ships / the generator of a wormhole station. Without it a FTL component is a hyperdrive |
| `ftl_overhaul_range` | number > 0 | warp drive: jump range in map units (default 50); jump drive: range of its normal moves; generator: station range (no generator: `WORMHOLE_BASE_RANGE`) |
| `ftl_overhaul_speed` | number > 0 | warp: flight speed multiplier; jump drive: without it instant transit, with it flight at this × warp speed |
| `ftl_overhaul_windup` | number | warp: windup multiplier; jump drive: × `JUMP_DRIVE_MOVE_WINDUP` per jump |
| `ftl_overhaul_winddown` | number | warp: winddown multiplier; jump drive: × `JUMP_DRIVE_MOVE_WINDDOWN` per jump |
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
| `WARP_MAX_JUMP_RANGE` | 150 | longest warp jump / jump drive move at all; link radius of warp anchors |
| `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` | 150 / 50 | jump drive normal moves: windup / winddown, micro updates (10 per day) |
| `NEIGHBOR_DISTANCE` | 30 | one jump of a warp / wormhole empire (anchors no farther apart than this; no anchor chain: straight distance / this); a warp anchor / wormhole station link makes countries neighbours only within this distance |
| `WORMHOLE_MAX_RANGE` | 130 | largest wormhole station range |
| `WORMHOLE_BASE_RANGE` | 65 | range of a station without a generator |
| `WORMHOLE_BASE_CAPACITY` | 200 | capacity to open a wormhole: this + fleet size |
| `WORMHOLE_FOREIGN_CAPACITY_MULT` | 1.3 | x into a system not owned by the fleet's owner |
| `WORMHOLE_OPEN_RATE` | 1.3 | capacity a station gathers per micro update (10 per day) |
| `WORMHOLE_STATION_QUEUE` | 1 | 1: one wormhole per station at a time; 0: no queue |
| `WARP_SPEED_PERCENT` | 35 | warp flight speed, % of the hyperdrive speed |
| `WARP_WINDUP_PER_UNIT` | 1 | windup, micro updates per map unit |
| `WARP_WINDDOWN_PER_UNIT` | 8 | winddown, micro updates per map unit |
| `INHIBITOR_RADIUS` | 35 | catch radius of inhibitors without `ftl_overhaul_inhibitor_radius` |

The FTL magnet pull distance is the vanilla `NGameplay.FTL_MAGNET_DISTANCE`.

### Modifiers

Ship: `ship_warp_range_add`, `ship_warp_range_mult`, `ship_warp_speed_mult`, `ship_warp_windup_mult`,
`ship_warp_winddown_mult`. Country: `country_wormhole_range_mult`, `country_wormhole_open_speed_mult`.

### Numbers in texts

`$FTLO_VAL_<COMPONENT_KEY>_RANGE$` (`_SPEED`, `_WINDUP`, `_WINDDOWN`, `_INHIBITOR_RADIUS`) and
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
- Варп- и червоточинные прыжки уходят из системы и входят в неё на внешнем краю, со стороны другой системы
  (у станции червоточин — у станции).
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

1. Положить `version.dll` рядом с `stellaris.exe` (Steam: Stellaris → Управление → Просмотреть
   локальные файлы).
2. Скопировать папку `stellaris_ftl_overhaul` в `Документы\Paradox Interactive\Stellaris\mod\`.
3. Рядом с ней создать файл `stellaris_ftl_overhaul.mod` с содержимым `descriptor.mod` и ещё одной
   строкой — полным путём к папке (прямые слэши):
   ```
   path="C:/Users/<имя>/Documents/Paradox Interactive/Stellaris/mod/stellaris_ftl_overhaul"
   ```
4. Включить мод в наборе модов лаунчера.

**Удаление:** удалить `version.dll` из папки игры и выключить мод.

DLL работает только с той сборкой игры, для которой сделана: она проверяет SHA-256 `stellaris.exe`
и на незнакомой сборке ничего не меняет (игра идёт как без DLL). Лог — `stellaris_ftl.log` в папке
игры. В сетевой игре у всех игроков должны быть одинаковые DLL и мод.

Необязательно: `stellaris_ftl.ini` в папке мода задаёт режим FTL новой игры по умолчанию.

## Сборка DLL

Visual Studio 2022 (MSVC x64) и CMake ≥ 3.20 — команды выше, в разделе «Building the DLL».

## Справочник для модостроителей

DLL добавляет свои скриптовые ключи; без DLL игра их не знает. Полный справочник (флаги, события,
эффекты, триггеры, ключи локализации, изменённые ванильные файлы, что меняет DLL) —
[`docs/REFERENCE_ru.md`](docs/REFERENCE_ru.md).

### Поля компонентов (`utility_component_template`)

| поле | значения | смысл |
|---|---|---|
| `ftl_overhaul_type` | `warp` / `jump` / `wormhole` / `wormhole_generator` | варп-двигатель / двигатель червоточинного корабля / генератор станции червоточин. Без поля FTL-компонент — гипердвигатель |
| `ftl_overhaul_range` | число > 0 | варп: дальность прыжка, ед. карты (по умолчанию 50); прыжковый: дальность хода; генератор: радиус станции (без генератора — `WORMHOLE_BASE_RANGE`) |
| `ftl_overhaul_speed` | число > 0 | варп: множитель скорости полёта; прыжковый: без поля — мгновенно, с полем — полёт со скоростью варпа × это |
| `ftl_overhaul_windup` | число | варп: множитель разгона; прыжковый: × `JUMP_DRIVE_MOVE_WINDUP` на прыжок |
| `ftl_overhaul_winddown` | число | варп: множитель торможения; прыжковый: × `JUMP_DRIVE_MOVE_WINDDOWN` на прыжок |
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
| `WARP_MAX_JUMP_RANGE` | 150 | наибольший варп-прыжок / ход прыжкового двигателя; радиус связей якорей |
| `JUMP_DRIVE_MOVE_WINDUP` / `_WINDDOWN` | 150 / 50 | обычный ход прыжкового двигателя: разгон / торможение, микрообновлений (10 в день) |
| `NEIGHBOR_DISTANCE` | 30 | один прыжок варп / червоточинной империи (якоря не дальше этого; нет цепочки — по прямой / это); связь варп-якоря / станции червоточин делает страны соседями только в пределах этого |
| `WORMHOLE_MAX_RANGE` | 130 | наибольший радиус станции червоточин |
| `WORMHOLE_BASE_RANGE` | 65 | радиус станции без генератора |
| `WORMHOLE_BASE_CAPACITY` | 200 | ёмкость открытия червоточины: это + размер флота |
| `WORMHOLE_FOREIGN_CAPACITY_MULT` | 1.3 | × в систему не своей страны |
| `WORMHOLE_OPEN_RATE` | 1.3 | ёмкость, которую станция набирает за микрообновление (10 в день) |
| `WORMHOLE_STATION_QUEUE` | 1 | 1 — одна червоточина на станцию за раз; 0 — без очереди |
| `WARP_SPEED_PERCENT` | 35 | скорость варп-полёта, % от скорости гипера |
| `WARP_WINDUP_PER_UNIT` | 1 | разгон, микрообновлений на единицу расстояния |
| `WARP_WINDDOWN_PER_UNIT` | 8 | торможение, микрообновлений на единицу расстояния |
| `INHIBITOR_RADIUS` | 35 | радиус подавителя без `ftl_overhaul_inhibitor_radius` |

Расстояние притяжения FTL-магнита — ванильное `NGameplay.FTL_MAGNET_DISTANCE`.

### Модификаторы

Корабль: `ship_warp_range_add`, `ship_warp_range_mult`, `ship_warp_speed_mult`, `ship_warp_windup_mult`,
`ship_warp_winddown_mult`. Страна: `country_wormhole_range_mult`, `country_wormhole_open_speed_mult`.

### Числа в текстах

`$FTLO_VAL_<КЛЮЧ_КОМПОНЕНТА>_RANGE$` (`_SPEED`, `_WINDUP`, `_WINDDOWN`, `_INHIBITOR_RADIUS`) и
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
