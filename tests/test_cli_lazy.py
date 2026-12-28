"""Démarrage de la CLI sans les modules lourds (#328)."""

from __future__ import annotations

import subprocess
import sys

import pytest
import typer
from click import unstyle
from typer.testing import CliRunner

from heimdall.cli import main as main_module
from heimdall.cli.lazy import LazyGroup

HEAVY = ("mcp", "fastapi", "ollama", "heimdall.vault.app", "heimdall.mcp.server")
PROBE = """
import sys
from typer.testing import CliRunner
from heimdall.cli.main import app
result = CliRunner().invoke(app, sys.argv[1].split())
print(result.exit_code, [name for name in {heavy!r} if name in sys.modules])
"""


@pytest.mark.parametrize(
    ("command", "code"), [("--version", 0), ("scan .", 0), ("scan --help", 0), ("hook --help", 0)]
)
def test_light_commands_load_no_heavy_module(command, code, tmp_path):
    (tmp_path / "a.txt").write_text("rien\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", PROBE.format(heavy=HEAVY), command],
        capture_output=True, text=True, cwd=tmp_path, check=True,
    )
    assert result.stdout.strip() == f"{code} []"


@pytest.mark.parametrize("package", ["heimdall.vault", "heimdall.remediation"])
def test_lazy_packages_expose_every_public_name(package):
    code = (
        f"import {package} as p, sys\n"
        "assert not [m for m in sys.modules if m.startswith(p.__name__ + '.')]\n"
        "assert all(getattr(p, name) is not None for name in p.__all__)\n"
        "assert set(p.__all__) <= set(dir(p))\n"
        "try:\n    p.absent\nexcept AttributeError:\n    print('ok')\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "ok"


@pytest.mark.parametrize("name", ["init", "doctor", "fix", "run", "vault"])
def test_a_broken_late_import_is_a_tool_failure(name, monkeypatch):
    """Jamais 1 (secrets avérés), jamais une trace qui citerait un chemin."""

    def broken(_parent: typer.Typer) -> None:
        raise ImportError("/chemin/secret")

    monkeypatch.setattr(main_module._RootGroup, "lazy", {name: broken})
    result = CliRunner().invoke(main_module.app, [name])
    assert result.exit_code == 2
    assert "erreur d'outillage" in result.output
    assert "/chemin/secret" not in result.output


def test_help_lists_every_command_in_order():
    output = CliRunner().invoke(main_module.app, ["--help"], env={"COLUMNS": "120"}).output
    lines = [line.strip("│ ").split(" ")[0] for line in unstyle(output).splitlines()]
    shown = [word for word in lines if word in main_module._RootGroup.order]
    assert shown[: len(main_module._RootGroup.order)] == list(main_module._RootGroup.order)


def test_unknown_command_suggests_a_lazy_one():
    result = CliRunner().invoke(main_module.app, ["vaul"])
    assert result.exit_code == 2
    assert "vault" in result.output


def test_a_group_without_lazy_command_is_a_plain_group():
    app = typer.Typer(cls=LazyGroup)
    app.command("a")(lambda: None)
    app.command("b")(lambda: None)
    assert CliRunner().invoke(app, ["a"]).exit_code == 0
