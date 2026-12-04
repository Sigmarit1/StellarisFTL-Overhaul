# Stellaris FTL Overhaul — script mod

The script part of Stellaris FTL Overhaul for Stellaris 4.6.1. It needs the StellarisFTL
`version.dll` in the game folder: without it the warp / wormhole rules do not work.

- `common/component_templates` — warp drives (fields `ftl_overhaul_type`, `ftl_overhaul_range`,
  `ftl_overhaul_speed`, `ftl_overhaul_windup`, `ftl_overhaul_winddown`), wormhole generators, FTL
  inhibitor and FTL magnet components (`ftl_overhaul_inhibitor_radius`);
- `common/defines/ftl_overhaul_defines.txt` — the numbers the DLL reads (namespace `NFTLOverhaul`);
- `common/bypass`, `common/megastructures`, `common/ship_sizes` — warp anchors, wormhole stations;
- `common/starbase_buildings` — FTL inhibitor and FTL magnet buildings;
- `common/technology` — warp, wormhole, inhibitor and magnet technologies;
- `common/scripted_triggers/ftl_overhaul_triggers.txt` — FTL method of a country and by-distance
  checks for warp / wormhole empires;
- `interface/ftl_ship_ftl_editor.gui` — the "FTL Method" tab of the empire designer;
- `localisation/` — English and Russian texts (`$FTLO_VAL_...$` keys are filled in by the DLL with
  the real numbers of the components and defines);
- `stellaris_ftl.ini` — default FTL mode of a new game (0 all, 1 hyperspace, 2 warp, 3 wormholes,
  4 warp and hyperspace).

Installation: see the README of the repository.

---

Скриптовая часть Stellaris FTL Overhaul для Stellaris 4.6.1. Нужна `version.dll` StellarisFTL в
папке игры: без неё правила варпа и червоточин не работают. Числа для DLL — в
`common/defines/ftl_overhaul_defines.txt`, поля `ftl_overhaul_*` — в компонентах. Установка — в
README репозитория.
