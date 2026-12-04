"""Stellaris FTL Overhaul: writes the mod copy of gfx/FX/sensor_range.shader (the range circles
on the galaxy map) with a third colour: kind 1 = LowColor (vanilla orange), kind 2 = MediumColor
(our blue define), kind 3 = red (FTL inhibitor radii, StellarisFTL DLL). The vanilla file is
Paradox content: the output lies in the gitignored mod gfx folder. Run after a checkout and after
game updates. Usage: make_sensor_range_shader.py [Stellaris folder]"""
import sys
from pathlib import Path

game = Path(sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Steam\steamapps\common\Stellaris")
src = (game / "gfx" / "FX" / "sensor_range.shader").read_text(encoding="utf-8-sig")
old = "return lerp( LowColor, MediumColor, saturate( ( v.vMedium - 1.9 ) * 1000.0 ) );"
if old not in src:
    sys.exit("sensor_range.shader: the colour line changed in this game version")
new = ("float4 vColor = lerp( LowColor, MediumColor, saturate( ( v.vMedium - 1.9 ) * 1000.0 ) );\n"
       "\t\t\t// Stellaris FTL Overhaul: kind 3 = FTL inhibitor radius (red)\n"
       "\t\t\treturn lerp( vColor, float4( 1.0, 0.15, 0.1, 0.6 ), saturate( ( v.vMedium - 2.9 ) * 1000.0 ) );")
out = Path(__file__).resolve().parent.parent / "mod" / "stellaris_ftl_overhaul" / "gfx" / "FX" / "sensor_range.shader"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(src.replace(old, new), encoding="utf-8")
print("written", out)
