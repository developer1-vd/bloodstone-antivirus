#!/usr/bin/env python3
"""Draws BloodStone's desktop app icon: the faceted gem from docs/favicon.svg on the dark rounded
square of the Android launcher icon. Writes crates/bloodstone-gui/assets/{icon.png,icon.ico}.

    python3 scripts/make-icons.py      (needs Pillow)
"""
import os
from PIL import Image, ImageDraw

BG = (27, 27, 31, 255)  # Android launcher_bg #1B1B1F
FACETS = [  # (colour, points on the favicon's 48x48 grid)
    ((194, 65, 79), [(10.5, 6), (37.5, 6), (48, 18.5), (24, 48), (0, 18.5)]),
    ((224, 112, 123), [(10.5, 6), (37.5, 6), (31.5, 18.5), (16.5, 18.5)]),
    ((142, 37, 51), [(16.5, 18.5), (31.5, 18.5), (24, 48)]),
    ((168, 48, 63), [(0, 18.5), (16.5, 18.5), (24, 48)]),
]


def draw(size: int) -> Image.Image:
    s = size * 8  # supersample, then downscale for smooth edges
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    pad = round(s * 0.04)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=round(s * 0.22), fill=BG)
    gem = s * 0.60  # the gem's 48-unit box, centred (its top is at y=6, so nudge up a little)
    ox, oy = (s - gem) / 2, (s - gem) / 2 - gem * 6 / 48 / 2
    for colour, pts in FACETS:
        d.polygon([(ox + x * gem / 48, oy + y * gem / 48) for x, y in pts], fill=colour + (255,))
    return im.resize((size, size), Image.LANCZOS)


def main():
    out = os.path.join(os.path.dirname(__file__), "..", "crates", "bloodstone-gui", "assets")
    os.makedirs(out, exist_ok=True)
    big = draw(256)
    big.save(os.path.join(out, "icon.png"))
    big.save(os.path.join(out, "icon.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("wrote", os.path.normpath(out))
    # Store listing icon (F-Droid reads fastlane/metadata/android/en-US/images/icon.png).
    store = os.path.join(os.path.dirname(__file__), "..", "fastlane", "metadata", "android", "en-US", "images")
    os.makedirs(store, exist_ok=True)
    draw(512).save(os.path.join(store, "icon.png"))
    print("wrote", os.path.normpath(store))


if __name__ == "__main__":
    main()
