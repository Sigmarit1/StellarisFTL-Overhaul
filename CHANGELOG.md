# Changelog

*Русский текст — ниже.*

## v0.7 (Stellaris 4.6.2)

**New**
- One path search for every FTL method: fleet routes use an A* estimate for hyperspace, warp, jump drives and
  wormholes alike; a jump costs what it costs the fleet itself (hyperdrive windup / winddown / speed with modifiers,
  wormhole opening time). Path searches are much faster (warp fleets about 2.5x, others about 3.5x).
- Long warp / wormhole links are no longer stored: only links within `NEIGHBOR_DISTANCE` are kept, longer ones are
  built when a fleet needs them. The daily link rebuild is several times cheaper and ranges can grow without slowing
  the game down.
- The Prethoryn Scourge travels by warp (as in 1.9) and plans its invasions by warp jumps.
- Dormant marauders are neutral to dormant fallen empires; the hostility returns when a fallen empire awakens
  (fallen empire warships carry jump drives and wiped the marauders out early in the game).
- Searches that run without a fleet now use the right rules: the target of scripted fleet actions and "return home"
  searches use the fleet's rules, the expansion planner (nearest shipyard for a colony ship) uses the country's rules.
- New define `PATH_HEURISTIC` (1: A* estimate, 0: vanilla search; for comparison, to be removed in 1.0).

**Fixed**
- Sectors of warp / wormhole empires: a sector keeps a system only if it is reachable through the empire's own systems
  of that sector (as vanilla does over hyperlanes); systems added in the sector editor no longer fall out; in late
  games the capital sector no longer loses every system but the capital.

## v0.6 (Stellaris 4.6.2)

Wormhole stations by access (trade deal, war, federation, overlord / subject), Demarcation against nomad stations,
removal without access, AI asks for and sells access, fleets that cannot explore stay out of unexplored systems, jumps
at own stations, station debris, cheaper outposts near own stations, wormhole stabilization and gateway technologies
without the hyperdrive branch.

## v0.5 (Stellaris 4.6.2)

FTL stats as ship modifiers, bypass type jump conditions, inhibitors on citadels / rings / planets, AI performance.

---

# Список изменений

## v0.7 (Stellaris 4.6.2)

**Новое**
- Один поиск пути для всех способов FTL: маршруты флотов строятся с оценкой A* для гипера, варпа, прыжковых двигателей и
  червоточин одинаково; прыжок стоит столько, сколько он стоит самому флоту (разгон / торможение / скорость
  гипердвигателя с модификаторами, время открытия червоточины). Поиск пути намного быстрее (варп-флоты примерно в 2,5
  раза, остальные — примерно в 3,5 раза).
- Длинные связи варпа и червоточин больше не хранятся: хранятся только связи в пределах `NEIGHBOR_DISTANCE`, длинные
  строятся, когда они нужны флоту. Ежедневная пересборка связей в несколько раз дешевле, дальности можно поднимать без
  замедления игры.
- Преторианская напасть летает на варпе (как в 1.9) и планирует вторжения по варп-прыжкам.
- Спящие мародёры нейтральны к спящим угасшим империям; вражда возвращается, когда угасшая пробуждается (боевые корабли
  угасших несут прыжковые двигатели и громили мародёров в начале партии).
- Поиски без флота теперь идут по правильным правилам: цель скриптовых действий флота и поиски «куда вернуть флот» — по
  правилам флота, планировщик экспансии (ближайшая верфь для колонизатора) — по правилам страны.
- Новый define `PATH_HEURISTIC` (1 — оценка A*, 0 — ванильный поиск; для сравнения, уберётся в 1.0).

**Исправлено**
- Секторы варп- и червоточинных империй: система остаётся в секторе, только если до неё можно дойти через свои системы
  этого сектора (как в ванили по гиперлиниям); системы, добавленные в редакторе сектора, больше не выпадают; в поздней
  игре столичный сектор больше не теряет все системы, кроме столицы.

## v0.6 (Stellaris 4.6.2)

Станции червоточин по доступу (торговая сделка, война, федерация, сюзерен / подданный), «Демаркация» против станций
кочевников, снос станций без доступа, ИИ просит и продаёт доступ, флоты без права исследования не уходят в
неисследованные системы, прыжки у своих станций, обломки станций, аванпосты у своих станций дешевле, технологии
стабилизации червоточин и активации врат без ветки гипердвигателя.

## v0.5 (Stellaris 4.6.2)

Характеристики FTL — модификаторы корабля, условия прыжка у типов байпасов, подавители на цитаделях / кольцах / планетах,
быстродействие ИИ.
