"""Generate assets/warrped.ico and assets/warrped.png from the same drawing
code the GUI uses for its window/tray icon.

Run:  .build-venv\\Scripts\\python.exe tools\\make_icon.py
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / 'assets'
FONT_PATH = Path(r'C:\Windows\Fonts\segoeuib.ttf')


def draw_icon(size=256):
    scale = 4
    big = size * scale
    # Vertical gradient clipped to a rounded square.
    grad = Image.new('RGBA', (big, big))
    px = grad.load()
    top, bottom = (124, 140, 255), (90, 102, 240)
    for y in range(big):
        t = y / (big - 1)
        r = round(top[0] + (bottom[0] - top[0]) * t)
        g = round(top[1] + (bottom[1] - top[1]) * t)
        b = round(top[2] + (bottom[2] - top[2]) * t)
        for x in range(big):
            px[x, y] = (r, g, b, 255)
    mask = Image.new('L', (big, big), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, big - 1, big - 1), radius=int(big * 0.28), fill=255)
    img = Image.new('RGBA', (big, big), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)
    font = ImageFont.truetype(str(FONT_PATH), int(big * 0.60))
    cx, cy = big / 2, big / 2 - big * 0.02
    d.text((cx, cy + big * 0.014), 'W', font=font, fill=(36, 44, 150, 80), anchor='mm')
    d.text((cx, cy), 'W', font=font, fill=(255, 255, 255, 255), anchor='mm')
    return img.resize((size, size), Image.Resampling.LANCZOS)


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    base = draw_icon(256)
    base.save(ASSETS / 'warrped.png')
    base.save(ASSETS / 'warrped.ico', format='ICO',
              sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64), (128, 128), (256, 256)])
    print('wrote', ASSETS / 'warrped.ico', 'and', ASSETS / 'warrped.png')


if __name__ == '__main__':
    main()
