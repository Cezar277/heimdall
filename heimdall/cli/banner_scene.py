"""Mise en scène de la bannière : chaque image est une fonction pure du temps.

Déroulé : la foudre frappe l'embouchure, le cor se forge, un souffle le remonte,
puis l'appel jaillit du pavillon en arc-en-ciel. Son passage grave les runes
(qui deviennent ``HEIMDALL``) et un ruban de lumière s'écoule du cor.

Le fond du terminal est inconnu (clair, image, transparence) : une lumière ne
s'éteint jamais en s'assombrissant, ce qui dessinerait des pavés noirs. Elle
s'effrite, pixel par pixel.

Le hasard est un bruit déterministe : même instant, même image.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from functools import cached_property
from typing import Final, NamedTuple

import heimdall
from heimdall.cli.banner_art import (
    FULL_PIXELS,
    GLYPH_HEIGHT,
    LETTERS,
    MINI_PIXELS,
    RGB_PALETTE,
    RUNES,
    TITLE_WIDTH,
    Rgb,
)

Point = tuple[int, int]
Pixels = dict[Point, Rgb]

MARGIN: Final[int] = 2
RUNE_TEXT: Final[str] = "ᚺ ᛖ ᛁ ᛗ ᛞ ᚨ ᛚ ᛚ"
NAME_TEXT: Final[str] = "H E I M D A L L"
COMMANDS: Final[tuple[tuple[str, str], ...]] = (
    ("heimdall init", "protéger ce dépôt"),
    ("heimdall scan", "chercher les secrets"),
    ("heimdall fix", "déplacer vers .env"),
)
COMPACT_HINT: Final[str] = "heimdall init · scan · fix · doctor"

GOLD: Final[Rgb] = (246, 202, 78)
TEAL: Final[Rgb] = (62, 208, 198)
GREY: Final[Rgb] = (128, 132, 150)
_WHITE: Final[Rgb] = (255, 250, 235)
_EMBER: Final[Rgb] = (255, 112, 32)
_BOLT: Final[Rgb] = (150, 190, 255)
_TITLE_TOP: Final[Rgb] = (255, 238, 156)
_TITLE_BOTTOM: Final[Rgb] = (206, 138, 40)
_BIFROST: Final[tuple[Rgb, ...]] = (
    (255, 92, 92),
    (255, 166, 62),
    (255, 224, 96),
    (82, 224, 160),
    (86, 186, 255),
    (168, 132, 255),
)
_STAR: Final[Rgb] = (205, 216, 255)

_BAND: Final[float] = 1.7  # épaisseur d'une couleur de l'arc-en-ciel, en pixels
_GRAVITY: Final[float] = 46.0
_FEATHER: Final[int] = 5  # effritement près des bords, pour ne pas voir de cadre
_RUNE_HOLD: Final[float] = 0.45  # durée de vie des runes avant métamorphose
_MORPH: Final[float] = 0.35
LOOP_PERIOD: Final[float] = 9.0  # en boucle, un appel du cor toutes les 9 s
_LOOP_BREATH: Final[float] = 1.4


class Cell(NamedTuple):
    char: str
    fg: Rgb | None = None
    bg: Rgb | None = None
    bold: bool = False


Text = dict[Point, Cell]


def _noise(*seed: int) -> float:
    """Bruit déterministe dans [0, 1[."""
    value = 2166136261
    for part in seed:
        value = ((value ^ (part & 0xFFFFFFFF)) * 16777619) & 0xFFFFFFFF
        value ^= value >> 13
    value = (value * 0x5BD1E995) & 0xFFFFFFFF
    return ((value ^ (value >> 15)) & 0xFFFF) / 65536


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def mix(start: Rgb, end: Rgb, ratio: float) -> Rgb:
    k = _clamp(ratio)
    return (
        round(start[0] + (end[0] - start[0]) * k),
        round(start[1] + (end[1] - start[1]) * k),
        round(start[2] + (end[2] - start[2]) * k),
    )


def _light(pixels: Pixels, point: Point, color: Rgb, strength: float) -> None:
    """Éclaire un pixel : fondu sur le dessin, présence ou absence sur le fond."""
    base = pixels.get(point)
    if base is not None:
        pixels[point] = mix(base, color, strength)
    elif strength > _noise(*point, 71):
        pixels[point] = color


def _put(text: Text, origin: Point, value: str, fg: Rgb, *, bold: bool = False) -> None:
    row, col = origin
    for offset, char in enumerate(value):
        if char != " ":
            text[(row, col + offset)] = Cell(char, fg, None, bold)


@dataclass(frozen=True)
class Stage:
    """Géométrie et tempo d'un format de la bannière (pixels, sauf ``*_row``)."""

    grid: tuple[str, ...]
    width: int
    text_col: int
    title_y: int | None  # None : trop étroit, le nom est écrit en texte
    bell: Point
    texts: tuple[tuple[Point, str, Rgb, bool], ...]
    strike: float
    forge: float
    breath: float
    blast: float
    end: float
    wave_speed: float
    sparks: int
    strands: int  # couleurs du ruban
    sway: float  # amplitude du ruban

    @property
    def rows(self) -> int:
        return len(self.grid) // 2

    @cached_property
    def horn(self) -> Pixels:
        return {
            (x + MARGIN, y): RGB_PALETTE[key]
            for y, line in enumerate(self.grid)
            for x, key in enumerate(line)
            if key != " "
        }

    @cached_property
    def curve(self) -> dict[Point, float]:
        """Position le long du cor : 0 à l'embouchure, 1 au pavillon."""
        start = self.mouth
        distance = {start: 0}
        queue = deque([start])
        while queue:
            x, y = queue.popleft()
            for dx in (-1, 0, 1):
                for dy in (-1, 0, 1):
                    near = (x + dx, y + dy)
                    if near in self.horn and near not in distance:
                        distance[near] = distance[(x, y)] + 1
                        queue.append(near)
        longest = max(distance.values())
        return {point: distance.get(point, longest) / longest for point in self.horn}

    @cached_property
    def spine(self) -> list[Point]:
        """Pixels du cor, ordonnés de l'embouchure au pavillon."""
        return sorted(self.horn, key=lambda point: (self.curve[point], point))

    @property
    def mouth(self) -> Point:
        return min(self.horn)

    def feather(self, x: int, y: int) -> float:
        """1 au cœur de la scène, 0 à ses bords."""
        edge = min(y + 1, len(self.grid) - y, self.width - x)
        return _clamp(edge / _FEATHER)

    def from_bell(self, x: float, y: float) -> float:
        return math.hypot(x - self.bell[0], y - self.bell[1])

    @cached_property
    def wave_field(self) -> list[tuple[Point, float, float]]:
        """Pixels atteints par l'appel : distance au pavillon et retrait des bords."""
        bx, by = self.bell
        return [
            ((x, y), self.from_bell(x, y), self.feather(x, y))
            for x in range(bx, self.width)
            for y in range(len(self.grid))
            if (x, y) not in self.horn and y - by <= (x - bx) * 2.2 + 3
        ]

    @cached_property
    def text(self) -> Text:
        out: Text = {}
        for origin, value, color, bold in self.texts:
            _put(out, origin, value, color, bold=bold)
        return out


def full_stage(width: int) -> Stage:
    col = 42
    version = f"v{heimdall.__version__}"
    texts: list[tuple[Point, str, Rgb, bool]] = [
        ((5, col), RUNE_TEXT, GREY, False),
        ((5, col + TITLE_WIDTH - len(version)), version, GREY, False),
    ]
    for index, (command, summary) in enumerate(COMMANDS):
        texts.append(((13 + index, col), command, TEAL, False))
        texts.append(((13 + index, col + 16), summary, GREY, False))
    return Stage(
        grid=FULL_PIXELS,
        width=width,
        text_col=col,
        title_y=14,
        bell=(36, 4),
        texts=tuple(texts),
        strike=0.45,
        forge=0.55,
        breath=1.65,
        blast=2.45,
        end=5.2,
        wave_speed=62.0,
        sparks=70,
        strands=6,
        sway=1.6,
    )


def compact_stage(cols: int) -> Stage | None:
    """Format miniature ; retire ce qui ne tient pas, None si rien ne tient."""
    col = 23
    room = cols - 1 - col
    if room < len(NAME_TEXT):
        return None
    big = room >= TITLE_WIDTH
    texts: list[tuple[Point, str, Rgb, bool]] = []
    if not big:
        texts += [((3, col), RUNE_TEXT, GREY, False), ((4, col), NAME_TEXT, GOLD, True)]
    if room >= len(COMPACT_HINT):
        texts.append(((8, col), COMPACT_HINT, TEAL, False))
    return Stage(
        grid=MINI_PIXELS,
        width=min(cols - 1, 80),
        text_col=col,
        title_y=6 if big else None,
        bell=(20, 2),
        texts=tuple(texts),
        strike=0.15,
        forge=0.2,
        breath=0.75,
        blast=1.15,
        end=3.0,
        wave_speed=52.0,
        sparks=26,
        strands=3,
        sway=0.6,
    )


# --- Couches du décor ------------------------------------------------------


def _add_stars(stage: Stage, pixels: Pixels, text: Text, t: float, strength: float) -> None:
    """Étoiles en caractères : elles se fondent dans n'importe quel fond."""
    for index in range(stage.width * stage.rows // 60):
        cell = (int(_noise(index, 2) * stage.rows), int(_noise(index, 1) * stage.width))
        row, col = cell
        if cell in text or (col, row * 2) in pixels or (col, row * 2 + 1) in pixels:
            continue
        speed = 0.7 + 1.2 * _noise(index, 3)
        shine = strength * (0.5 + 0.5 * math.sin(t * speed + math.tau * _noise(index, 4)))
        if shine > 0.93:  # noqa: PLR2004 - brève pointe d'éclat
            text[cell] = Cell("✦", _WHITE)
        elif shine > 0.45:  # noqa: PLR2004 - étoile visible
            text[cell] = Cell("·", _STAR)


def _draw_ribbon(
    stage: Stage, pixels: Pixels, t: float, span: tuple[float, float], pulse: float
) -> None:
    """Ruban Bifröst : la note du cor, qui ondule et s'effrite en s'éloignant.

    ``span`` borne le ruban (queue, tête) ; ``pulse`` est la position de l'éclat
    lancé par chaque appel.
    """
    tail, head = span
    bx, by = stage.bell
    length = stage.width - bx
    for step in range(length):
        if not tail <= step <= head:
            continue
        far = step / length
        swing = stage.sway * min(1.0, step / 12)
        center = by + swing * math.sin(step * 0.16 - t * 3.2)
        center += 0.5 * swing * math.sin(step * 0.07 - t * 1.9)
        # Les bouts du ruban et le lointain se dispersent en grains.
        solid = min(1.25 - far * 1.35, (head - step) / 9, (step - tail) / 9 + 0.15)
        for strand in range(stage.strands):
            y = round(center + strand - (stage.strands - 1) / 2)
            point = (bx + step, y)
            grain = _noise(math.floor(step - t * 26), strand, 61)
            if point in stage.horn or not 0 <= y < len(stage.grid) or grain > solid:
                continue
            color = _BIFROST[strand * len(_BIFROST) // stage.strands]
            gleam = 0.8 * max(0.0, 1 - abs(step - pulse) / 9)
            pixels[point] = mix(color, _WHITE, gleam)


def _draw_bolt(stage: Stage, pixels: Pixels, age: float) -> None:
    """Éclair ramifié qui tombe sur l'embouchure, ravivé une fois."""
    if not 0 <= age < 0.3:  # noqa: PLR2004 - durée de l'éclair, en secondes
        return
    bright = age < 0.07 or 0.12 < age < 0.18  # noqa: PLR2004 - deux éclats
    power = 1.0 if bright else 0.8 * (1 - age / 0.3)
    mx, my = stage.mouth
    x = mx + my * 0.4
    for y in range(my + 1):
        left = my - y
        target = mx + left * 0.4 + (_noise(y // 3, 11) - 0.5) * min(9, left)
        step = 1 if target > x else -1
        while abs(target - x) >= 1:
            x += step
            _light(pixels, (round(x), y), _WHITE, power)
        _light(pixels, (round(x), y), _WHITE, power)
        if bright:
            _light(pixels, (round(x) + 1, y), _BOLT, 1.0)
        if y % 9 == 5:  # noqa: PLR2004 - une branche tous les 9 pixels
            for branch in range(1, 6):
                _light(pixels, (round(x) + branch, y + branch // 2), _BOLT, power)


def _draw_horn(stage: Stage, pixels: Pixels, t: float) -> None:
    """Le métal naît chauffé à blanc et refroidit derrière le front de forge."""
    ratio = _clamp((t - stage.forge) / (stage.breath - stage.forge))
    front = 1.45 * (1 - (1 - ratio) ** 1.6) if t >= stage.forge else -1.0
    for point, color in stage.horn.items():
        age = front - stage.curve[point]
        if age >= 0:
            pixels[point] = mix(_WHITE, mix(_EMBER, color, (age - 0.12) / 0.3), age / 0.12)


def _draw_forge_sparks(stage: Stage, pixels: Pixels, t: float) -> None:
    duration = stage.breath - stage.forge
    for index in range(stage.sparks):
        birth = index / stage.sparks
        age = t - stage.forge - birth * duration * 0.62
        life = 0.25 + 0.4 * _noise(index, 21)
        if not 0 <= age < life:
            continue
        front = 1.45 * (1 - (1 - birth * 0.62) ** 1.6)
        x, y = stage.spine[int(_clamp(front) * (len(stage.spine) - 1))]
        vx = (_noise(index, 22) - 0.5) * 44
        vy = -8 - 20 * _noise(index, 23)
        point = (round(x + vx * age), round(y + vy * age + _GRAVITY * age * age))
        if 0 <= point[0] < stage.width and 0 <= point[1] < len(stage.grid):
            _light(pixels, point, mix(_WHITE, _EMBER, age / life * 1.6), 1.5 * (1 - age / life))


def _glow(stage: Stage, pixels: Pixels, center: float, color: Rgb, size: float = 0.16) -> None:
    for point, position in stage.curve.items():
        strength = 1 - abs(position - center) / size
        if strength > 0 and point in pixels:
            pixels[point] = mix(pixels[point], color, strength)


def _draw_breath(stage: Stage, pixels: Pixels, ratio: float) -> None:
    """L'air est aspiré vers l'embouchure, puis la lumière remonte le cor."""
    if not 0 <= ratio <= 1:
        return
    mx, my = stage.mouth
    for index in range(stage.sparks // 2):
        local = ratio * 1.8 - _noise(index, 31) * 0.8
        if 0 <= local < 1:
            angle = math.tau * _noise(index, 32)
            far = (6 + 12 * _noise(index, 33)) * (1 - local) ** 1.5
            point = (round(mx + math.cos(angle) * far), round(my + math.sin(angle) * far))
            if 0 <= point[0] and 0 <= point[1] < len(stage.grid) and point not in stage.horn:
                _light(pixels, point, TEAL, 0.35 + 0.65 * local)
    _glow(stage, pixels, 1.1 * ratio**1.7, TEAL, 0.2)


def _draw_call(stage: Stage, pixels: Pixels, age: float, rings: tuple[float, ...]) -> None:
    """L'appel : une gerbe d'étincelles et des arcs-en-ciel, d'intensité ``rings``."""
    if age < 0:
        return
    flash = 0.55 * (1 - age * 2.2)
    if flash > 0:
        _glow(stage, pixels, 1.0, _WHITE, flash)
    horizon = stage.width - stage.bell[0] + 10
    for ring, power in enumerate(rings):
        radius = age * stage.wave_speed - ring * _BAND * 9
        fade = power * (1 - radius / (horizon * 1.05))
        if radius <= 0 or fade <= 0:
            continue
        for (x, y), distance, feather in stage.wave_field:
            band = int((radius - distance) // _BAND)
            # L'arc s'effrite en étincelles en s'éloignant.
            if 0 <= band < len(_BIFROST) and _noise(x, y, ring) < fade * 1.5 * feather:
                pixels[(x, y)] = _BIFROST[band]
    for index in range(stage.sparks):
        life = 0.5 + 0.9 * _noise(index, 41)
        if age >= life:
            continue
        angle = -1.25 + 2.0 * _noise(index, 42)
        speed = stage.wave_speed * (0.35 + 0.75 * _noise(index, 43))
        x = round(stage.bell[0] + math.cos(angle) * speed * age)
        y = round(stage.bell[1] + math.sin(angle) * speed * age + _GRAVITY * age * age / 2)
        if 0 <= x < stage.width and 0 <= y < len(stage.grid) and (x, y) not in stage.horn:
            color = mix(_WHITE, _BIFROST[index % len(_BIFROST)], age / life * 2)
            _light(pixels, (x, y), color, 1.5 * (1 - age / life) * stage.feather(x, y))


def _draw_title(stage: Stage, pixels: Pixels, t: float | None) -> None:
    """Nom en grands pixels ; ``t`` vaut None pour l'image fixe."""
    if stage.title_y is None:
        return
    left = stage.text_col
    for index, (letter, rune) in enumerate(zip(LETTERS, RUNES, strict=True)):
        center = left + len(letter[0]) / 2
        age = math.inf
        if t is not None:
            arrival = stage.from_bell(center, stage.title_y + 3) / stage.wave_speed
            age = t - stage.blast - arrival
        morph = (age - _RUNE_HOLD - index * 0.05) / _MORPH
        for dy in range(GLYPH_HEIGHT):
            gold = mix(_TITLE_TOP, _TITLE_BOTTOM, dy / (GLYPH_HEIGHT - 1))
            for dx in range(len(letter[0])):
                if age < 0:
                    continue
                switch = _noise(index, dx, dy, 51)
                done = morph > switch
                if (letter if done else rune)[dy][dx] == " ":
                    continue
                if done:
                    color = mix(_WHITE, gold, (morph - switch) * 1.2)
                else:
                    color = mix(_WHITE, _EMBER, age / _RUNE_HOLD)
                pixels[(left + dx, stage.title_y + dy)] = color
        left += len(letter[0]) + 1


def _draw_bridge(stage: Stage, pixels: Pixels, t: float, reveal: float) -> None:
    """Le Bifröst : un fil arc-en-ciel sous le nom, parcouru par la lumière."""
    if stage.title_y is None:
        return
    y = stage.title_y + GLYPH_HEIGHT + 1
    for offset in range(int(TITLE_WIDTH * _clamp(reveal))):
        hue = (offset / TITLE_WIDTH * (len(_BIFROST) - 1) - t * 1.5) % len(_BIFROST)
        index = int(hue) % len(_BIFROST)  # -1e-17 % 6 vaut 6.0, hors du tuple
        color = mix(_BIFROST[index], _BIFROST[(index + 1) % len(_BIFROST)], hue % 1)
        pixels[(stage.text_col + offset, y)] = color


def _shine_title(stage: Stage, pixels: Pixels, position: float) -> None:
    if stage.title_y is None:
        return
    for dy in range(GLYPH_HEIGHT):
        for dx in range(TITLE_WIDTH):
            strength = 1 - abs(dx + dy * 0.6 - position) / 4
            point = (stage.text_col + dx, stage.title_y + dy)
            if strength > 0 and point in pixels and max(pixels[point]) > 180:  # noqa: PLR2004
                pixels[point] = mix(pixels[point], _WHITE, strength)


def _reveal_text(stage: Stage, radius: float) -> Text:
    out: Text = {}
    for (row, col), cell in stage.text.items():
        age = radius - stage.from_bell(col, row * 2)
        if age >= 0:
            fresh = mix(_WHITE, cell.fg or GREY, age / 26)
            out[(row, col)] = cell._replace(fg=fresh)
    return out


def _shake(pixels: Pixels, t: float, age: float) -> Pixels:
    """Secousse d'un pixel à l'instant de l'appel."""
    if not -0.15 <= age < 0.28:  # noqa: PLR2004 - fenêtre de la secousse, en secondes
        return pixels
    tick = int(t * 30)
    dx, dy = tick % 2, (tick // 2) % 2
    return {(x + dx, y - dy): color for (x, y), color in pixels.items()}


def _visible(stage: Stage, pixels: Pixels) -> Pixels:
    """Coupe ce qui dépasse de la scène."""
    height = len(stage.grid)
    return {
        (x, y): color
        for (x, y), color in pixels.items()
        if 0 <= x < stage.width and 0 <= y < height
    }


def still(stage: Stage) -> tuple[Pixels, Text]:
    """Image fixe : cor, nom, pont et texte, sans le ciel."""
    pixels = dict(stage.horn)
    _draw_title(stage, pixels, None)
    _draw_bridge(stage, pixels, 0.0, 1.0)
    return pixels, stage.text


def scene(stage: Stage, t: float, *, loop: bool = False) -> tuple[Pixels, Text]:
    """Image à l'instant ``t`` (secondes) ; en boucle, le ruban ne tarit pas."""
    if t >= stage.end and not loop:
        return still(stage)
    age = t - stage.blast
    radius = age * stage.wave_speed
    flow = (age - 0.35) * stage.wave_speed * 0.8

    pixels: Pixels = {}
    _draw_horn(stage, pixels, t)
    _draw_forge_sparks(stage, pixels, t)
    _draw_bolt(stage, pixels, t - stage.strike)
    _draw_breath(stage, pixels, (t - stage.breath) / (stage.blast - stage.breath))
    # Le ruban dure le temps d'un souffle, ou sans fin en boucle.
    held = (stage.end - stage.blast) * 0.45 * stage.wave_speed * 0.8
    # Appels suivants, en boucle seulement : sans secousse, pour rester calme.
    beat = age % LOOP_PERIOD if loop and age >= 0 else age
    span = (-99.0 if loop else flow - held, flow)
    _draw_ribbon(stage, pixels, t, span, beat * stage.wave_speed * 0.6)
    if loop and age >= 0:
        _draw_breath(stage, pixels, (beat - LOOP_PERIOD + _LOOP_BREATH) / _LOOP_BREATH)
        _glow(stage, pixels, (beat - 4.0) / 1.6, GOLD, 0.12)
    # Les arcs ne passent qu'une fois : ensuite, ils brouilleraient le nom.
    _draw_call(stage, pixels, beat, (1.0, 0.6) if beat == age else ())
    _draw_title(stage, pixels, t)
    _draw_bridge(stage, pixels, t - stage.end, (age - 0.7) / 0.6)
    _shine_title(stage, pixels, (beat - 1.5) * 55)
    _shine_title(stage, pixels, (beat - 5.6) * 40)
    pixels = _visible(stage, _shake(pixels, t, age))
    text = _reveal_text(stage, radius)
    # Dégage le texte : la lumière passe autour, il reste lisible.
    for row, col in text:
        for x in (col - 1, col, col + 1):
            pixels.pop((x, row * 2), None)
            pixels.pop((x, row * 2 + 1), None)
    leaving = 1.0 if loop else _clamp((stage.end - t) / 0.9)
    _add_stars(stage, pixels, text, t, _clamp(t / 0.4) * leaving)
    return pixels, text
