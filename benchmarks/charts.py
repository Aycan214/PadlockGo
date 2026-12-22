"""Draws the scorecard and the bar charts from results.json.

usage: python benchmarks/charts.py        (from anywhere; writes to docs/assets)
Every picture has a light and a dark version; the README shows the one that
matches the reader's theme.
"""
import json
import os
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "docs", "assets")
THEMES = {
    "light": {"surface": "#ffffff", "tile": "#f6f8fa", "border": "#e3e6ea", "grid": "#e6e6e6", "text": "#191919", "muted": "#5c5c5c",
              "mark": "#257de0", "second": "#f47230", "rest": "#8b949e", "good": "#006c10", "good_bg": "#e3f4e5", "same": "#4d4d4d", "same_bg": "#ececec"},
    "dark": {"surface": "#191919", "tile": "#222222", "border": "#333333", "grid": "#333333", "text": "#efefef", "muted": "#a3a3a3",
             "mark": "#338ced", "second": "#e76624", "rest": "#7d858e", "good": "#6fdc7f", "good_bg": "#163a1d", "same": "#c4c4c4", "same_bg": "#333333"},
}
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
WIDTH, MARGIN = 760, 24


def text(x, y, size, color, content, weight=400, anchor="start"):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" fill="{color}" '
            f'text-anchor="{anchor}">{content}</text>')


def frame(height, title, subtitle, desc, c, body):
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" '
        f'role="img" aria-labelledby="t d" font-family="{FONT}">',
        f'<title id="t">{escape(title)}</title>',
        f'<desc id="d">{escape(desc)}</desc>',
        f'<rect width="{WIDTH}" height="{height}" rx="10" fill="{c["surface"]}"/>',
        text(MARGIN, 40, 21, c["text"], escape(title), 700),
        text(MARGIN, 64, 13.5, c["muted"], escape(subtitle)),
        *body, "</svg>"]) + "\n"


def scorecard(card, tool, c):
    gap, tile_h, top = 14, 128, 92
    tile_w = (WIDTH - 2 * MARGIN - gap) / 2
    rows = (len(card["tiles"]) + 1) // 2
    height = top + rows * tile_h + (rows - 1) * gap + 44
    out = []
    for i, t in enumerate(card["tiles"]):
        x, y = MARGIN + (i % 2) * (tile_w + gap), top + (i // 2) * (tile_h + gap)
        out += [
            f'<rect x="{x:.1f}" y="{y}" width="{tile_w:.1f}" height="{tile_h}" rx="10" fill="{c["tile"]}" stroke="{c["border"]}"/>',
            text(x + 16, y + 27, 14, c["text"], escape(t["label"]), 600),
            text(x + 16, y + 45, 11.5, c["muted"], escape(t["sub"])),
            # the big number is ours: a blue mark and the name say so
            f'<rect x="{x + 16:.1f}" y="{y + 64}" width="4" height="30" rx="2" fill="{c["mark"]}"/>',
            text(x + 28, y + 92, 34, c["text"], f'{escape(t["value"])}<tspan font-size="13" font-weight="600" fill="{c["muted"]}" dx="8">{escape(tool)}</tspan>', 650),
            text(x + 16, y + 115, 12.5, c["muted"], escape(t["others"])),
        ]
        if t.get("badge"):
            fg, bg = (c["good"], c["good_bg"]) if t.get("better") else (c["same"], c["same_bg"])
            label = ("✓ " if t.get("better") else "") + t["badge"]
            w = 22 + len(label) * 7.1
            bx = x + tile_w - 16 - w
            out += [f'<rect x="{bx:.1f}" y="{y + 68}" width="{w:.1f}" height="24" rx="12" fill="{bg}"/>',
                    text(bx + w / 2, y + 84.5, 12.5, fg, escape(label), 700, "middle")]
    out.append(text(MARGIN, height - 18, 12, c["muted"], "Every number, the method and where the other tools are better: benchmarks/README.md"))
    desc = "; ".join(f'{t["label"]}: {tool} {t["value"]}, {t["others"]}' for t in card["tiles"])
    return frame(height, card["title"], card["subtitle"], desc, c, out)


def bar(x, y, w, h, color):
    """Grows right from x: square at the baseline, rounded at the end."""
    if w <= 0:
        return ""
    r = min(4, w / 2, h / 2)
    return (f'<path d="M{x:.1f},{y:.1f} h{w - r:.1f} a{r:.1f},{r:.1f} 0 0 1 {r:.1f},{r:.1f} v{h - 2 * r:.1f} '
            f'a{r:.1f},{r:.1f} 0 0 1 -{r:.1f},{r:.1f} h-{w - r:.1f} z" fill="{color}"/>')


def chart(spec, tool, c):
    """One group of bars per row: a single value, or one for each series."""
    series = spec.get("series")
    bars = len(series) if series else 1
    left, right, bar_h = 236, 76, 16
    plot, top = WIDTH - left - right, 118 if series else 92
    row_h = bars * bar_h + (bars - 1) * 2 + 12
    height = top + len(spec["rows"]) * row_h + 26
    out = []
    if series:
        lx = MARGIN
        for name, color in zip(series, (c["mark"], c["second"])):
            out += [f'<rect x="{lx}" y="82" width="12" height="12" rx="2" fill="{color}"/>', text(lx + 18, 92.5, 12.5, c["text"], escape(name))]
            lx += 18 + len(name) * 7 + 22
    out.append(f'<line x1="{left}" y1="{top - 6}" x2="{left}" y2="{height - 26}" stroke="{c["grid"]}"/>')
    for i, (name, *values) in enumerate(spec["rows"]):
        y = top + i * row_h
        ours = name == tool
        out.append(text(left - 12, y + (row_h - 12) / 2 + 4.5, 13, c["text"], escape(name), 700 if ours or series else 400, "end"))
        for j, v in enumerate(values):
            by, w = y + j * (bar_h + 2), plot * v / spec["max"]
            color = (c["mark"], c["second"])[j] if series else c["mark"] if ours else c["rest"]
            out += [bar(left, by, w, bar_h, color), text(left + w + 7, by + 12.5, 12.5, c["text"], spec["format"].format(v), 700 if ours and not series else 400)]
    desc = "; ".join(f'{name}: ' + ", ".join((f"{s} " if series else "") + spec["format"].format(v) for s, v in zip(series or [""], values))
                     for name, *values in spec["rows"])
    return frame(height, spec["title"], spec["subtitle"], desc, c, out)


def main():
    data = json.load(open(os.path.join(HERE, "results.json"), encoding="utf-8"))
    os.makedirs(OUT, exist_ok=True)
    pictures = {"scorecard": lambda c: scorecard(data["scorecard"], data["tool"], c)}
    for name, spec in data["charts"].items():
        pictures[name] = lambda c, spec=spec: chart(spec, data["tool"], c)
    for name, draw in pictures.items():
        for theme, colors in THEMES.items():
            with open(os.path.join(OUT, f"{name}-{theme}.svg"), "w", encoding="utf-8", newline="\n") as f:
                f.write(draw(colors))


if __name__ == "__main__":
    main()
