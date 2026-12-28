"""Chargement à la demande des parties lourdes de la CLI (#328).

``heimdall --version`` et ``heimdall scan`` n'ont besoin ni du serveur MCP, ni
de FastAPI, ni des clients HTTP et Ollama. Les charger au démarrage coûtait plus
d'une seconde à chaque commit. L'aide générale, elle, charge tout : elle affiche
la description de chaque commande.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from typing import Any, ClassVar

import typer
from typer.core import TyperGroup


def deferred(module: str, name: str) -> Callable[..., Any]:
    """Fonction ``module.name``, importée seulement quand elle est appelée."""

    def call(*args: Any, **kwargs: Any) -> Any:
        return getattr(importlib.import_module(module), name)(*args, **kwargs)

    call.__name__ = call.__qualname__ = name
    return call


def _build(name: str, register: Callable[[typer.Typer], None]) -> Any:
    """Commande ``name``, construite comme si elle était déclarée à la racine."""
    parent = typer.Typer(add_completion=False)
    parent.callback()(lambda: None)
    try:
        register(parent)
    except Exception:
        # Installation abîmée : panne d'outillage, jamais le code 1 (invariant 11).
        typer.echo("heimdall : chargement impossible (erreur d'outillage).", err=True)
        raise typer.Exit(code=2) from None
    group: Any = typer.main.get_command(parent)
    return group.commands[name]


class LazyGroup(TyperGroup):
    """Groupe dont certaines commandes ne sont importées que si on les nomme."""

    #: Nom de commande : fonction qui l'importe et la déclare.
    lazy: ClassVar[Mapping[str, Callable[[typer.Typer], None]]] = {}
    #: Ordre d'affichage dans l'aide.
    order: ClassVar[tuple[str, ...]] = ()

    def _load(self, name: str) -> None:
        if name in self.lazy and name not in self.commands:
            self.commands[name] = _build(name, self.lazy[name])

    def list_commands(self, ctx: Any) -> list[str]:
        """Toutes les commandes, chargées ou non, dans l'ordre de l'aide."""
        known = [name for name in self.order if name in self.lazy or name in self.commands]
        return known + [name for name in super().list_commands(ctx) if name not in known]

    def get_command(self, ctx: Any, cmd_name: str) -> Any:
        self._load(cmd_name)
        return super().get_command(ctx, cmd_name)

    def resolve_command(self, ctx: Any, args: list[str]) -> Any:
        """Nom inconnu : tout est chargé, pour proposer la commande la plus proche."""
        if args and args[0] not in self.list_commands(ctx):
            for name in self.lazy:
                self._load(name)
        return super().resolve_command(ctx, args)


__all__ = ["LazyGroup", "deferred"]
