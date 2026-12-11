"""Builds launcher icons from icon.png.

The source art is a rounded blue square on a black canvas. Android masks
adaptive icons itself, so the launcher only needs:
  * a background colour taken from the art,
  * a foreground with padding inside the 108dp canvas (66-72dp safe zone),
  * legacy mipmaps for API < 26 (full square) and a round variant.
Run from the repository root: .venv/Scripts/python.exe tools/make_icons.py
"""

from collections import deque
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "icon.png"
RES = ROOT / "app/mobile/src/main/res"

DENSITIES = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}
LAUNCHER_DP = 48
FOREGROUND_DP = 108
FOREGROUND_CONTENT = 0.80


def card_with_transparent_corners(image: Image.Image) -> Image.Image:
    """Floods pure-black corner regions to alpha 0, keeping dark blue shadows."""
    rgba = image.convert("RGBA")
    width, height = rgba.size
    pixels = rgba.load()
    seen = set()
    queue = deque()

    for x in range(width):
        queue.extend([(x, 0), (x, height - 1)])
    for y in range(height):
        queue.extend([(0, y), (width - 1, y)])

    while queue:
        x, y = queue.popleft()
        if (x, y) in seen or not (0 <= x < width and 0 <= y < height):
            continue
        seen.add((x, y))
        r, g, b, _ = pixels[x, y]
        if max(r, g, b) > 20:
            continue
        pixels[x, y] = (0, 0, 0, 0)
        queue.extend([(x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)])

    return rgba


def round_icon(card: Image.Image, background: tuple[int, int, int], size: int) -> Image.Image:
    canvas = Image.new("RGBA", (size, size), background + (255,))
    mask = Image.new("L", (size * 4, size * 4), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, size * 4 - 1, size * 4 - 1), fill=255)
    mask = mask.resize((size, size), Image.LANCZOS)
    art = card.resize((size, size), Image.LANCZOS)
    canvas.paste(art, (0, 0), mask)
    return canvas


def main() -> None:
    source = Image.open(SOURCE).convert("RGB")
    # The art is a rounded square on black, so sample just inside the top edge.
    background = source.getpixel((source.width // 2, int(source.height * 0.06)))
    card = card_with_transparent_corners(source)

    colours = RES / "values/colors.xml"
    colours.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        f'    <color name="ic_launcher_background">#{background[0]:02X}{background[1]:02X}{background[2]:02X}</color>\n'
        "</resources>\n",
        encoding="utf-8",
    )

    for folder, scale in DENSITIES.items():
        directory = RES / f"mipmap-{folder}"
        directory.mkdir(parents=True, exist_ok=True)

        launcher = int(LAUNCHER_DP * scale)
        card.resize((launcher, launcher), Image.LANCZOS).save(directory / "ic_launcher.png")
        round_icon(card, background, launcher).save(directory / "ic_launcher_round.png")

        canvas = int(FOREGROUND_DP * scale)
        content = int(canvas * FOREGROUND_CONTENT)
        foreground = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
        art = card.resize((content, content), Image.LANCZOS)
        offset = (canvas - content) // 2
        foreground.paste(art, (offset, offset), art)
        foreground.save(directory / "ic_launcher_foreground.png")

    anydpi = RES / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    adaptive = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@color/ic_launcher_background" />\n'
        '    <foreground android:drawable="@mipmap/ic_launcher_foreground" />\n'
        '    <monochrome android:drawable="@drawable/ic_tile_vpn" />\n'
        "</adaptive-icon>\n"
    )
    (anydpi / "ic_launcher.xml").write_text(adaptive, encoding="utf-8")
    (anydpi / "ic_launcher_round.xml").write_text(adaptive, encoding="utf-8")

    print(f"icons written, background #{background[0]:02X}{background[1]:02X}{background[2]:02X}")


if __name__ == "__main__":
    main()
