"""Tests de la bannière et de l'animation Gjallarhorn (`heimdall/cli/banner.py`)."""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from heimdall.cli import banner, banner_scene
from heimdall.cli.main import app

RUNNER = CliRunner()
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class _Stream(io.StringIO):
    def __init__(self, *, tty: bool = True, encoding: str = "utf-8") -> None:
        super().__init__()
        self._tty = tty
        self._encoding = encoding

    def isatty(self) -> bool:
        return self._tty

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return self._encoding


@pytest.fixture(autouse=True)
def _color_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")


def _size(cols: int, lines: int = 30):  # type: ignore[no-untyped-def]
    return patch("shutil.get_terminal_size", return_value=os.terminal_size((cols, lines)))


def _play(cols: int, lines: int = 30, **kwargs: bool) -> str:
    tty = _Stream()
    with _size(cols, lines):
        banner.play_gjallarhorn_animation(tty, frame_delay=0.0, **kwargs)
    return tty.getvalue()


def test_banner_cli_static_and_compact() -> None:
    with _size(110):
        full = RUNNER.invoke(app, ["banner", "--no-animate", "--no-color"])
        compact = RUNNER.invoke(app, ["banner", "--compact", "--no-color"])
    for result in (full, compact):
        assert result.exit_code == 0, result.output
        assert "█" in result.stdout
        assert "heimdall init" in result.stdout
        assert "\x1b[" not in result.stdout


@pytest.mark.parametrize("cols", range(10, 131))
def test_no_line_is_wider_than_the_terminal(cols: int) -> None:
    with _size(cols):
        static = banner.render_gjallarhorn_static(stream=_Stream())
        compact = banner.render_compact_emblem(stream=_Stream())
    for output in (static, compact):
        assert max(len(line) for line in _ANSI.sub("", output).split("\n")) <= cols


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("cols", [40, 58, 80, 97, 130])
def test_animation_frames_fit_and_share_the_same_height(cols: int, compact: bool) -> None:
    out = _play(cols, compact=compact)
    frames = out.split(banner._SYNC_START)[1:]
    assert len(frames) > 2
    heights = {frame.count("\n") for frame in frames}
    assert len(heights) == 1
    height = heights.pop()
    assert all(frame.startswith(f"\x1b[{height}A") for frame in frames[1:])
    assert max(len(line.strip("\r")) for line in _ANSI.sub("", out).split("\n")) < cols
    assert out.endswith(banner._SHOW_CURSOR)


def test_animation_ends_on_the_static_banner() -> None:
    last = _ANSI.sub("", _play(110).split(banner._SYNC_START)[-1]).replace("\r", "")
    with _size(110):
        static = banner.render_gjallarhorn_static(stream=_Stream())
    assert last == _ANSI.sub("", static) + "\n"


def test_animation_is_skipped_when_the_terminal_cannot_show_it() -> None:
    for out in (_play(30), _play(110, lines=22), _play(110, no_color=True)):
        assert banner._HIDE_CURSOR not in out
        assert out.strip()


def test_interrupt_shows_the_final_frame_and_restores_the_cursor() -> None:
    with patch("heimdall.cli.banner.time.sleep", side_effect=KeyboardInterrupt):
        out = _play(110)
    assert "heimdall init" in _ANSI.sub("", out)
    assert out.endswith(banner._SHOW_CURSOR)


def test_non_utf8_output_is_pure_ascii() -> None:
    with _size(110):
        for compact in (False, True):
            stream = _Stream(tty=False, encoding="ascii")
            output = banner.render_gjallarhorn_static(stream=stream, compact=compact)
            assert output.isascii()
            assert "H E I M D A L L" in output


def test_loop_uses_the_alternate_screen_and_leaves_the_static_banner() -> None:
    naps = [None] * 5 + [KeyboardInterrupt]
    tty = _Stream()
    with _size(110), patch("heimdall.cli.banner.time.sleep", side_effect=naps):
        banner.play_gjallarhorn_animation(tty, loop=True)
        static = banner.render_gjallarhorn_static(stream=_Stream())
    before, after = tty.getvalue().split(banner._MAIN_SCREEN)
    assert before.startswith(banner._ALT_SCREEN)
    assert before.endswith(banner._SHOW_CURSOR)
    assert after == static + "\n"


def test_scenes_stay_inside_the_stage_even_when_looping() -> None:
    stages = [banner_scene.full_stage(79), banner_scene.compact_stage(60)]
    for stage in stages:
        assert stage is not None
        for tick in range(0, 160):
            pixels, _ = banner_scene.scene(stage, tick / 10, loop=True)
            assert all(0 <= x < stage.width and 0 <= y < stage.rows * 2 for x, y in pixels)


def test_scene_is_deterministic() -> None:
    stage = banner_scene.full_stage(100)
    assert banner_scene.scene(stage, 2.7) == banner_scene.scene(stage, 2.7)


def test_lights_never_darken_the_terminal_background() -> None:
    """Sur un fond clair ou une image, un pixel sombre ferait un pavé visible."""
    for stage in (banner_scene.full_stage(100), banner_scene.compact_stage(80)):
        assert stage is not None
        near_horn = {(x + dx, y - dy) for x, y in stage.horn for dx in (0, 1) for dy in (0, 1)}
        for tick in range(0, 300):
            pixels, text = banner_scene.scene(stage, tick / 30, loop=True)
            lights = [color for point, color in pixels.items() if point not in near_horn]
            assert all(max(color) >= 140 for color in lights)
            assert all(cell.bg is None for cell in text.values())


def test_bridge_survives_float_rounding_at_the_end_of_the_intro() -> None:
    for stage in (banner_scene.full_stage(100), banner_scene.compact_stage(80)):
        assert stage is not None
        for tick in range(0, 900):
            banner_scene.scene(stage, tick / 30, loop=True)
        for nudge in (-1e-16, 0.0, 1e-16, 1e-9):
            banner_scene._draw_bridge(stage, {}, nudge, 1.0)


def test_readme_shows_the_current_banner() -> None:
    """L'image du README est celle de `heimdall banner`, jamais une ancienne."""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(root / "scripts/generate_banner_svg.py"), "--check"],
        capture_output=True, text=True, check=False, env={"PYTHONPATH": str(root)},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "docs/assets/banner.svg" in (root / "README.md").read_text(encoding="utf-8")
