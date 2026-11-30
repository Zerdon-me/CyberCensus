# -*- coding: utf-8 -*-
"""用 PIL 精确绘制 CyberCensus 简约 logo（浅底/深底两版 + ico）。

几何与 docs/logo.svg 完全一致：钢青 C 环（约 270° 圆弧 + 圆头）+ 三枚资产点。
自动生成，勿手改；运行：py -3.11 packaging/_gen_logo.py
"""
from PIL import Image, ImageDraw
import math
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = 4                      # 4x 超采样抗锯齿
BASE = 256 * S             # 画布
CENTER = 128 * S
R = 72 * S
STROKE = 22 * S

PALETTES = {
    "logo.png": {          # 昼白：浅灰白圆角方 + 钢青
        "bg": (246, 247, 248), "ring": (13, 110, 140),
        "dot1": (13, 110, 140), "dot2": (47, 138, 91), "dot3": (185, 127, 31),
    },
    "logo-dark.png": {     # 夜黑：深底圆角方 + 信号青
        "bg": (17, 20, 23), "ring": (57, 184, 216),
        "dot1": (57, 184, 216), "dot2": (99, 201, 140), "dot3": (224, 176, 85),
    },
}

# C 环：起始角 35°、跨约 270°（与 SVG dasharray 339/113 一致）
START_DEG = 35
SWEEP_DEG = 270


def draw_logo(palette):
    img = Image.new("RGBA", (BASE, BASE), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, BASE - 1, BASE - 1], radius=56 * S, fill=palette["bg"])

    # C 环（PIL 角度：0°=3 点钟方向，顺时针）
    box = [CENTER - R, CENTER - R, CENTER + R, CENTER + R]
    d.arc(box, start=START_DEG, end=START_DEG + SWEEP_DEG,
          fill=palette["ring"], width=STROKE)
    # 圆头端点
    for ang in (START_DEG, START_DEG + SWEEP_DEG):
        rad = math.radians(ang)
        cx = CENTER + R * math.cos(rad)
        cy = CENTER + R * math.sin(rad)
        d.ellipse([cx - STROKE / 2, cy - STROKE / 2,
                   cx + STROKE / 2, cy + STROKE / 2], fill=palette["ring"])

    # 三枚资产点（与 SVG 坐标一致）
    for (cx, cy, r, key) in ((188, 96, 16, "dot1"),
                             (188, 160, 10, "dot2"),
                             (128, 196, 8, "dot3")):
        cxs, cys, rs = cx * S, cy * S, r * S
        d.ellipse([cxs - rs, cys - rs, cxs + rs, cys + rs], fill=palette[key])
    return img


def main():
    for name, pal in PALETTES.items():
        img = draw_logo(pal)
        out = img.resize((1024, 1024), Image.LANCZOS)
        path = os.path.join(ROOT, "docs", name)
        out.save(path)
        print("saved", path)
        # ico（浅底版）
        if name == "logo.png":
            ico = img.resize((256, 256), Image.LANCZOS)
            ico.save(os.path.join(ROOT, "docs", "logo.ico"),
                     sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                            (64, 64), (128, 128), (256, 256)])
            print("saved logo.ico")
        # 校验四角与边缘无白底
        rgb = out.convert("RGB")
        corners = [rgb.getpixel(p) for p in
                   ((5, 5), (1018, 5), (5, 1018), (1018, 1018))]
        print("  corners:", corners)


if __name__ == "__main__":
    main()
