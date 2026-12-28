"""Nature-inspired procedural background artwork and glassmorphism helpers for Ghodrat VPN."""
from __future__ import annotations

from functools import lru_cache
import io
import math
import random

from PIL import Image, ImageDraw, ImageFilter


def _lerp_color(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def _vertical_gradient(
    width: int, height: int, stops: list[tuple[float, tuple[int, int, int]]]
) -> Image.Image:
    img = Image.new("RGBA", (width, height))
    draw = ImageDraw.Draw(img)
    for y in range(height):
        t = y / max(height - 1, 1)
        for i in range(len(stops) - 1):
            p0, c0 = stops[i]
            p1, c1 = stops[i + 1]
            if p0 <= t <= p1:
                local_t = (t - p0) / max(p1 - p0, 1e-6)
                r, g, b = _lerp_color(c0, c1, local_t)
                draw.line([(0, y), (width, y)], fill=(r, g, b, 255))
                break
    return img


def _ridge_points(
    width: int,
    height: int,
    base_y: float,
    amplitude: float,
    freqs: list[tuple[float, float, float]],
    step: int = 4,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for x in range(0, width + step, step):
        nx = x / width
        y = base_y
        for freq, amp_scale, phase in freqs:
            y += math.sin(nx * math.pi * freq + phase) * amplitude * amp_scale
        pts.append((float(x), y))
    return pts


def _draw_pine_silhouette(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    tree_h: float,
    tree_w: float,
    color: tuple[int, int, int, int],
) -> None:
    tiers = 3
    for i in range(tiers):
        top_y = cy - tree_h * (1.0 - i * 0.24)
        bot_y = cy - tree_h * (0.48 - i * 0.24)
        half_w = tree_w * (0.32 + i * 0.16)
        draw.polygon([(cx, top_y), (cx - half_w, bot_y), (cx + half_w, bot_y)], fill=color)
    trunk_w = max(1.2, tree_w * 0.08)
    draw.rectangle([cx - trunk_w, cy - tree_h * 0.1, cx + trunk_w, cy + 4], fill=color)


def _draw_mountain_layer(
    base: Image.Image,
    ridge: list[tuple[float, float]],
    color: tuple[int, int, int, int],
    trees: bool = False,
    tree_seed: int = 1,
    tree_scale: float = 1.0,
) -> None:
    w, h = base.size
    layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    poly = [(0.0, float(h)), *ridge, (float(w), float(h))]
    draw.polygon(poly, fill=color)
    if trees:
        rng = random.Random(tree_seed)
        for i in range(1, len(ridge) - 1, 2):
            if rng.random() < 0.72:
                x, y = ridge[i]
                th = rng.uniform(18, 34) * tree_scale
                tw = th * rng.uniform(0.46, 0.58)
                _draw_pine_silhouette(draw, x, y + 3, th, tw, color)
    base.alpha_composite(layer)


def _draw_soft_glow(
    base: Image.Image,
    cx: float,
    cy: float,
    rx: float,
    ry: float,
    color: tuple[int, int, int, int],
    blur_radius: int,
) -> None:
    glow = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(glow)
    draw.ellipse([cx - rx, cy - ry, cx + rx, cy + ry], fill=color)
    glow = glow.filter(ImageFilter.GaussianBlur(blur_radius))
    base.alpha_composite(glow)


@lru_cache(maxsize=4)
def render_nature_background(dark: bool = True, width: int = 440, height: int = 840) -> bytes:
    """Render a layered nature landscape (Midnight Aurora or Misty Dawn Valley) as PNG bytes."""
    scale = 2
    rw, rh = width * scale, height * scale
    if dark:
        canvas = _vertical_gradient(
            rw,
            rh,
            [
                (0.0, (4, 15, 20)),
                (0.32, (8, 34, 38)),
                (0.65, (14, 58, 56)),
                (1.0, (7, 26, 26)),
            ],
        )

        # Twinkling stars in upper sky
        stars = Image.new("RGBA", (rw, rh), (0, 0, 0, 0))
        s_draw = ImageDraw.Draw(stars)
        rng = random.Random(42)
        for _ in range(60):
            sx = rng.uniform(20, rw - 20)
            sy = rng.uniform(20, rh * 0.42)
            sr = rng.uniform(1.2, 3.2)
            alpha = rng.randint(75, 205)
            s_draw.ellipse([sx - sr, sy - sr, sx + sr, sy + sr], fill=(220, 255, 244, alpha))
        canvas.alpha_composite(stars)

        # Subtle crescent moon in upper-right sky
        moon = Image.new("RGBA", (rw, rh), (0, 0, 0, 0))
        m_draw = ImageDraw.Draw(moon)
        mx, my, mr = rw * 0.82, rh * 0.10, 22
        m_draw.ellipse([mx - mr, my - mr, mx + mr, my + mr], fill=(236, 253, 245, 215))
        m_draw.ellipse([mx - mr + 9, my - mr - 5, mx + mr + 9, my + mr - 5], fill=(8, 30, 34, 255))
        canvas.alpha_composite(moon)

        # Aurora Borealis ribbons
        aurora = Image.new("RGBA", (rw, rh), (0, 0, 0, 0))
        a_draw = ImageDraw.Draw(aurora)
        a_draw.polygon(
            [
                (-60, 350),
                (180, 190),
                (460, 290),
                (740, 130),
                (960, 230),
                (960, 390),
                (680, 300),
                (410, 450),
                (150, 350),
                (-60, 490),
            ],
            fill=(16, 185, 129, 76),
        )
        a_draw.polygon(
            [
                (-40, 470),
                (240, 310),
                (520, 380),
                (920, 240),
                (920, 350),
                (510, 480),
                (220, 420),
                (-40, 550),
            ],
            fill=(45, 212, 191, 58),
        )
        aurora = aurora.filter(ImageFilter.GaussianBlur(52))
        canvas.alpha_composite(aurora)

        # Moonlight halo behind power core
        _draw_soft_glow(canvas, rw * 0.5, 264, 250, 250, (52, 211, 153, 48), 68)

        # Layered mountains + pine forests
        r1 = _ridge_points(rw, rh, rh * 0.50, 84, [(1.4, 0.7, 0.3), (3.1, 0.3, 1.4)], step=6)
        _draw_mountain_layer(canvas, r1, (19, 64, 62, 230))
        _draw_soft_glow(canvas, rw * 0.5, rh * 0.58, rw * 0.75, 90, (110, 231, 183, 28), 52)

        r2 = _ridge_points(rw, rh, rh * 0.60, 76, [(1.7, 0.65, 2.0), (3.8, 0.35, 0.5)], step=6)
        _draw_mountain_layer(canvas, r2, (13, 47, 46, 242), trees=True, tree_seed=7, tree_scale=1.30)

        r3 = _ridge_points(rw, rh, rh * 0.71, 64, [(1.3, 0.7, 4.1), (4.2, 0.3, 1.9)], step=6)
        _draw_mountain_layer(canvas, r3, (8, 33, 33, 250), trees=True, tree_seed=19, tree_scale=1.76)

        r4 = _ridge_points(rw, rh, rh * 0.83, 48, [(1.8, 0.6, 0.9), (4.5, 0.25, 2.8)], step=6)
        _draw_mountain_layer(canvas, r4, (4, 19, 20, 255), trees=True, tree_seed=31, tree_scale=2.30)

        # Fireflies in lower forest
        flies = Image.new("RGBA", (rw, rh), (0, 0, 0, 0))
        f_draw = ImageDraw.Draw(flies)
        for _ in range(18):
            fx = rng.uniform(44, rw - 44)
            fy = rng.uniform(rh * 0.64, rh - 60)
            fr = rng.uniform(3.0, 6.2)
            f_draw.ellipse([fx - fr, fy - fr, fx + fr, fy + fr], fill=(167, 243, 208, 175))
        flies = flies.filter(ImageFilter.GaussianBlur(4))
        canvas.alpha_composite(flies)
    else:
        canvas = _vertical_gradient(
            rw,
            rh,
            [
                (0.0, (232, 248, 242)),
                (0.35, (196, 235, 222)),
                (0.68, (152, 214, 195)),
                (1.0, (118, 191, 169)),
            ],
        )

        # Soft sunrise glow behind power core
        _draw_soft_glow(canvas, rw * 0.5, 264, 270, 270, (254, 243, 199, 135), 76)
        _draw_soft_glow(canvas, rw * 0.5, 264, 160, 160, (167, 243, 208, 95), 48)

        # Misty emerald mountain layers
        r1 = _ridge_points(rw, rh, rh * 0.50, 84, [(1.4, 0.7, 0.3), (3.1, 0.3, 1.4)], step=6)
        _draw_mountain_layer(canvas, r1, (107, 184, 162, 225))
        _draw_soft_glow(canvas, rw * 0.5, rh * 0.57, rw * 0.75, 84, (240, 253, 248, 115), 48)

        r2 = _ridge_points(rw, rh, rh * 0.60, 76, [(1.7, 0.65, 2.0), (3.8, 0.35, 0.5)], step=6)
        _draw_mountain_layer(canvas, r2, (71, 153, 130, 238), trees=True, tree_seed=7, tree_scale=1.30)
        _draw_soft_glow(canvas, rw * 0.5, rh * 0.68, rw * 0.75, 72, (236, 253, 245, 95), 40)

        r3 = _ridge_points(rw, rh, rh * 0.71, 64, [(1.3, 0.7, 4.1), (4.2, 0.3, 1.9)], step=6)
        _draw_mountain_layer(canvas, r3, (41, 112, 92, 248), trees=True, tree_seed=19, tree_scale=1.76)

        r4 = _ridge_points(rw, rh, rh * 0.83, 48, [(1.8, 0.6, 0.9), (4.5, 0.25, 2.8)], step=6)
        _draw_mountain_layer(canvas, r4, (23, 75, 61, 255), trees=True, tree_seed=31, tree_scale=2.30)

    final_img = canvas.convert("RGB").resize((width, height), Image.Resampling.LANCZOS)
    out = io.BytesIO()
    final_img.save(out, format="PNG", optimize=True)
    return out.getvalue()
