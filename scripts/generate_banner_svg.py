"""Génère ``docs/assets/banner.svg``, la bannière du README.

Les pixels viennent de ``heimdall.cli.banner_scene`` : le README montre la même
image que ``heimdall banner``. Un test refuse un fichier périmé.

    python scripts/generate_banner_svg.py          # réécrit l'image
    python scripts/generate_banner_svg.py --check  # code 1 si elle est périmée
"""

from __future__ import annotations

import sys
from html import escape
from itertools import groupby
from pathlib import Path

from heimdall.cli.banner_scene import Cell, Pixels, Text, full_stage, still

IMAGE = Path(__file__).resolve().parents[1] / "docs/assets/banner.svg"
_COLUMNS = 109
_PIXEL = 8  # une cellule de terminal : 8 de large, deux pixels de haut
_MARGIN = 24
_BACKGROUND = "#0d1117"
_VERSION_ROW = 5


def _color(rgb: tuple[int, int, int] | None) -> str:
    return "#{:02x}{:02x}{:02x}".format(*(rgb or (201, 209, 217)))


def _rects(pixels: Pixels) -> list[str]:
    """Un rectangle par suite horizontale de pixels de même couleur."""
    lines = []
    ordered = sorted(pixels.items(), key=lambda item: (item[0][1], item[0][0]))
    runs = groupby(
        enumerate(ordered), key=lambda item: (item[1][0][1], item[1][0][0] - item[0], item[1][1])
    )
    for (y, _offset, rgb), run in runs:
        cells = [point[0] for _index, (point, _rgb) in run]
        lines.append(
            f'<rect x="{cells[0] * _PIXEL}" y="{y * _PIXEL}" '
            f'width="{len(cells) * _PIXEL}" height="{_PIXEL}" fill="{_color(rgb)}"/>'
        )
    return lines


def _words(text: Text) -> list[str]:
    """Un élément par mot, étiré à la grille : la police du lecteur est inconnue."""
    lines = []
    ordered = [(point, cell) for point, cell in sorted(text.items()) if cell.char.strip()]
    runs = groupby(
        enumerate(ordered),
        key=lambda item: (item[1][0][0], item[1][0][1] - item[0], item[1][1].fg, item[1][1].bold),
    )
    for (row, _offset, rgb, bold), run in runs:
        cells: list[tuple[int, Cell]] = [(point[1], cell) for _index, (point, cell) in run]
        word = escape("".join(cell.char for _col, cell in cells), quote=False)
        weight = ' font-weight="bold"' if bold else ""
        lines.append(
            f'<text x="{cells[0][0] * _PIXEL}" y="{row * 2 * _PIXEL + 12}" '
            f'textLength="{len(cells) * _PIXEL}" fill="{_color(rgb)}"{weight}>{word}</text>'
        )
    return lines


def render_svg() -> str:
    pixels, text = still(full_stage(_COLUMNS))
    # Le numéro de version changerait l'image à chaque publication.
    text = {
        point: cell
        for point, cell in text.items()
        if point[0] != _VERSION_ROW or not cell.char.isascii()
    }
    right = max([x for x, _ in pixels] + [col for _, col in text]) + 1
    left = min(x for x, _ in pixels)
    top = min(y for _, y in pixels)
    bottom = max(y for _, y in pixels) + 1
    box = (
        left * _PIXEL - _MARGIN,
        top * _PIXEL - _MARGIN,
        (right - left) * _PIXEL + 2 * _MARGIN,
        (bottom - top) * _PIXEL + 2 * _MARGIN,
    )
    x, y, width, height = box
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{x} {y} {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="Heimdall">',
            "<title>Heimdall</title>",
            f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="12" '
            f'fill="{_BACKGROUND}"/>',
            '<g shape-rendering="crispEdges">',
            *_rects(pixels),
            "</g>",
            '<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, '
            "'DejaVu Sans Mono', monospace\" font-size=\"13\">",
            *_words(text),
            "</g>",
            "</svg>",
            "",
        ]
    )


def main(argv: list[str]) -> int:
    image = render_svg()
    if argv == ["--check"]:
        if not IMAGE.exists() or IMAGE.read_text(encoding="utf-8") != image:
            print("image périmée : lancer python scripts/generate_banner_svg.py")
            return 1
        return 0
    if argv:
        print("usage : generate_banner_svg.py [--check]")
        return 2
    IMAGE.parent.mkdir(parents=True, exist_ok=True)
    IMAGE.write_text(image, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
