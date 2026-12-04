"""Writes the mod copy of interface/main_bottom.gui: the vanilla file (not in the
repository) plus the wormhole range circles button in the free slot of
map_filters_window (x 217, y -14: the free cell of the map modes grid, right of "neighbours", above "intel"). Usage: make_main_bottom_gui.py <Stellaris folder>."""
import sys
from pathlib import Path

game = Path(sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Steam\steamapps\common\Stellaris")
src = (game / "interface" / "main_bottom.gui").read_text(encoding="utf-8-sig")
anchor = 'name = "map_filters_window"'
i = src.index(anchor)
j = src.index("clipping = no", i) + len("clipping = no")
add = '''

				# Stellaris FTL Overhaul: wormhole range circles (DLL: off / near / all)
				buttonType = {
					name = "ftl_wormhole_circles_button"
					quadTextureSprite = "GFX_button_29_animated_dark"
					position = { x = 217 y = -14 }
					pdx_tooltip = "FTL_WORMHOLE_CIRCLES_TOOLTIP"
					pdx_tooltip_anchor_offset = { x = 0 y = @tt_offset_y }
					pdx_tooltip_anchor_orientation = lower_left
					orientation = lower_left
				}

				iconType = {
					name = "ftl_wormhole_circles_icon"
					spriteType = "GFX_ftl_wormhole_circles"
					position = { x = 229 y = -2 }
					orientation = "LOWER_LEFT"
					alwaystransparent = yes
				}'''
out = Path(__file__).resolve().parent.parent / "mod" / "stellaris_ftl_overhaul" / "interface" / "main_bottom.gui"
# no BOM: the game fails to parse a .gui file that starts with one
out.write_bytes((src[:j] + add + src[j:]).encode("utf-8"))
print("written", out)
