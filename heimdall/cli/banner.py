"""Commande ``heimdall banner`` : rendu terminal du Gjallarhorn.

Les dessins sont dans ``banner_art``, l'animation dans ``banner_scene``. Ce
module convertit les pixels en demi-blocs (deux pixels par cellule) et pilote le
terminal.

Invariants :
- aucune écriture disque, stdlib pure ; ``heimdall scan`` n'est pas concerné ;
- aucune ligne plus large que le terminal, et toutes les images de même hauteur
  (sinon la remontée du curseur décale l'animation) ;
- sans TTY, sans couleur, sans UTF-8 ou sans place : image fixe.
"""

from __future__ import annotations

import os
import shutil
import sys
import time
import unicodedata
from typing import Final, TextIO

import typer

from heimdall.cli.banner_scene import (
    COMMANDS,
    COMPACT_HINT,
    NAME_TEXT,
    Cell,
    Pixels,
    Stage,
    Text,
    compact_stage,
    full_stage,
    scene,
    still,
)

_FPS: Final[int] = 30
_FULL_MIN_COLS: Final[int] = 80
_MAX_WIDTH: Final[int] = 110

_RESET: Final[str] = "\x1b[0m"
_HIDE_CURSOR: Final[str] = "\x1b[?25l"
_SHOW_CURSOR: Final[str] = "\x1b[?25h"
_ALT_SCREEN: Final[str] = "\x1b[?1049h"
_MAIN_SCREEN: Final[str] = "\x1b[?1049l"
# Mise à jour synchronisée : évite le scintillement, ignorée si non gérée.
_SYNC_START: Final[str] = "\x1b[?2026h"
_SYNC_END: Final[str] = "\x1b[?2026l"


def _supports_utf8(stream: TextIO) -> bool:
    return "utf" in (getattr(stream, "encoding", None) or "").lower()


def _supports_color(stream: TextIO, *, no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _terminal_size() -> os.terminal_size:
    return shutil.get_terminal_size(fallback=(110, 28))


def _pick_stage(cols: int, *, compact: bool) -> Stage | None:
    if compact or cols < _FULL_MIN_COLS:
        return compact_stage(cols)
    return full_stage(min(cols - 1, _MAX_WIDTH))


def _render(pixels: Pixels, text: Text, rows: int, *, use_color: bool = True) -> list[str]:
    """Convertit pixels et texte en lignes ; le texte passe devant les pixels."""
    width = max([x for x, _ in pixels] + [col for _, col in text], default=0) + 1
    lines: list[str] = []
    for row in range(rows):
        cells: list[Cell] = []
        for col in range(width):
            top, bottom = pixels.get((col, row * 2)), pixels.get((col, row * 2 + 1))
            letter = text.get((row, col))
            if letter:
                cells.append(letter)
            elif top and bottom:
                cells.append(Cell("▀", top, bottom) if use_color else Cell("█"))
            elif top or bottom:
                cells.append(Cell("▀" if top else "▄", top or bottom))
            else:
                cells.append(Cell(" "))
        while cells and cells[-1].char == " ":
            cells.pop()
        lines.append(_encode(cells) if use_color else "".join(cell.char for cell in cells))
    return lines


def _encode(cells: list[Cell]) -> str:
    parts: list[str] = []
    style = ""
    for cell in cells:
        wanted = "\x1b[1m" if cell.bold else ""
        if cell.fg:
            wanted += "\x1b[38;2;{};{};{}m".format(*cell.fg)
        if cell.bg:
            wanted += "\x1b[48;2;{};{};{}m".format(*cell.bg)
        if wanted != style:
            parts.append((_RESET if style else "") + wanted)
            style = wanted
        parts.append(cell.char)
    return "".join(parts) + (_RESET if style else "")


def _plain(cols: int, *, compact: bool) -> str:
    """Version texte pour les sorties sans UTF-8."""
    lines = [NAME_TEXT, ""]
    if compact:
        lines.append(COMPACT_HINT.replace("·", "-"))
    else:
        lines += [f"{command:<16}{summary}" for command, summary in COMMANDS]
    ascii_lines = (
        unicodedata.normalize("NFKD", line).encode("ascii", "ignore").decode() for line in lines
    )
    return "\n".join(line[:cols] for line in ascii_lines)


def render_gjallarhorn_static(
    *,
    stream: TextIO | None = None,
    compact: bool = False,
    no_color: bool = False,
) -> str:
    """Rend l'image fixe, en miniature si le terminal est étroit."""
    target = stream if stream is not None else sys.stdout
    cols = _terminal_size().columns
    if not _supports_utf8(target):
        return _plain(cols, compact=compact)
    stage = _pick_stage(cols, compact=compact)
    if stage is None:
        return "HEIMDALL"
    use_color = _supports_color(target, no_color=no_color)
    return "\n".join(["", *_render(*still(stage), stage.rows, use_color=use_color), ""])


def render_compact_emblem(*, stream: TextIO | None = None, no_color: bool = False) -> str:
    """Rend l'image fixe miniature (accueil de ``heimdall init``)."""
    target = stream if stream is not None else sys.stderr
    return render_gjallarhorn_static(stream=target, compact=True, no_color=no_color)


def _play_once(target: TextIO, stage: Stage, *, frame_delay: float) -> None:
    height = stage.rows + 2

    def draw(at: float, *, first: bool = False) -> None:
        frame = ["", *_render(*scene(stage, at), stage.rows), ""]
        up = "" if first else f"\x1b[{height}A"
        body = "".join(f"\r{line}\x1b[K\n" for line in frame)
        target.write(f"{_SYNC_START}{up}{body}{_SYNC_END}")
        target.flush()

    try:
        target.write(_HIDE_CURSOR)
        draw(0.0, first=True)
        started = time.monotonic()
        tick = 1
        while tick / _FPS < stage.end:
            draw(tick / _FPS)
            tick += 1
            if frame_delay > 0:
                late = time.monotonic() - started - tick * frame_delay
                time.sleep(max(0.0, -late))
                # Terminal lent : on saute des images, la durée reste la même.
                tick += max(0, int(late / frame_delay))
        draw(stage.end)
    except KeyboardInterrupt:
        draw(stage.end)
    finally:
        target.write(_SHOW_CURSOR)
        target.flush()


def _play_loop(target: TextIO, *, compact: bool) -> None:
    """Joue sans fin sur l'écran secondaire, jusqu'à Ctrl-C."""
    size = _terminal_size()
    stage = _pick_stage(size.columns, compact=compact)
    started = time.monotonic()
    try:
        target.write(_ALT_SCREEN + _HIDE_CURSOR)
        while True:
            began = time.monotonic()
            clear = ""
            if (current := _terminal_size()) != size:
                size = current
                stage = _pick_stage(size.columns, compact=compact)
                clear = "\x1b[2J"
            if stage is None or size.lines < stage.rows:
                return
            top = (size.lines - stage.rows) // 2
            left = " " * ((size.columns - stage.width) // 2)
            frame = _render(*scene(stage, began - started, loop=True), stage.rows)
            body = "".join(
                f"\x1b[{top + row + 1};1H{left}{line}\x1b[K" for row, line in enumerate(frame)
            )
            target.write(f"{_SYNC_START}{clear}{body}{_SYNC_END}")
            target.flush()
            time.sleep(max(0.0, 1 / _FPS - (time.monotonic() - began)))
    except KeyboardInterrupt:
        return
    finally:
        target.write(_SHOW_CURSOR + _MAIN_SCREEN)
        target.flush()


def play_gjallarhorn_animation(
    stream: TextIO | None = None,
    *,
    compact: bool = False,
    no_color: bool = False,
    loop: bool = False,
    frame_delay: float = 1 / _FPS,
) -> None:
    """Joue l'animation ; Ctrl-C passe directement à l'image finale."""
    target = stream if stream is not None else sys.stdout
    size = _terminal_size()
    stage = _pick_stage(size.columns, compact=compact)
    if (
        stage is not None
        and size.lines > stage.rows + 2
        and _supports_utf8(target)
        and _supports_color(target, no_color=no_color)
    ):
        if not loop:
            _play_once(target, stage, frame_delay=frame_delay)
            return
        _play_loop(target, compact=compact)
    target.write(render_gjallarhorn_static(stream=target, compact=compact, no_color=no_color))
    target.write("\n")
    target.flush()


def banner_command(
    animate: bool = typer.Option(
        True,
        "--animate/--no-animate",
        help="Anime le Gjallarhorn (en TTY) ou affiche l'image fixe.",
    ),
    compact: bool = typer.Option(False, "--compact", help="Affiche le Gjallarhorn miniature."),
    loop: bool = typer.Option(
        False, "--loop", help="Garde la scène vivante jusqu'à Ctrl-C (en TTY)."
    ),
    no_color: bool = typer.Option(
        False, "--no-color", help="Désactive les couleurs (et donc l'animation)."
    ),
) -> None:
    """Affiche et anime le Gjallarhorn, égérie de Heimdall (aucune écriture disque)."""
    if animate:
        play_gjallarhorn_animation(sys.stdout, compact=compact, no_color=no_color, loop=loop)
        return
    typer.echo(render_gjallarhorn_static(stream=sys.stdout, compact=compact, no_color=no_color))


__all__ = [
    "banner_command",
    "play_gjallarhorn_animation",
    "render_compact_emblem",
    "render_gjallarhorn_static",
]
