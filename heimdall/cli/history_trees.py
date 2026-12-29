"""Arbres Git d'un historique, lus une seule fois par identifiant (#332).

``git ls-tree -r`` relit tout l'arbre à chaque commit alors qu'un commit n'en
change que quelques dossiers. Un arbre Git est désigné par l'empreinte de son
contenu : deux commits qui partagent un dossier partagent son identifiant.

Rien n'est ignoré pour autant. Un dossier n'est sauté que si ce même dossier, au
même chemin, a déjà été parcouru en entier **sans aucun résultat ni exclusion** ;
ses fichiers restent comptés dans les limites.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Final

from heimdall.mcp.errors import ToolFailure
from heimdall.mcp.gitdiff import _checked_object
from heimdall.scanner.errors import ScanError
from heimdall.scanner.finding import validate_relative_path

_ERROR: Final[str] = "arbre historique non analysable"
_TREE: Final[bytes] = b"40000"
_SUBMODULE: Final[bytes] = b"160000"
_BLOBS: Final[frozenset[bytes]] = frozenset({b"100644", b"100755", b"120000"})
#: Bornes de mémoire : entrées gardées pour tous les arbres, puis dossiers sans résultat.
MAX_CACHED_ENTRIES: Final[int] = 200_000
MAX_CLEAN_FOLDERS: Final[int] = 50_000
MAX_DEPTH: Final[int] = 512

#: Nom, identifiant, et vrai pour un dossier.
TreeEntry = tuple[str, str, bool]


def parse_tree(raw: bytes, oid_bytes: int) -> tuple[TreeEntry, ...]:
    """Entrées d'un objet arbre : ``mode nom\\0`` puis l'identifiant binaire."""
    entries: list[TreeEntry] = []
    position = 0
    while position < len(raw):
        end = raw.find(b"\0", position)
        mode, separator, name = raw[position:end].partition(b" ")
        position = end + 1 + oid_bytes
        if end < 0 or not separator or not name or b"/" in name or position > len(raw):
            raise ScanError(_ERROR)
        if mode == _SUBMODULE:
            continue  # l'identifiant d'un sous-module est un commit, pas un blob
        if mode != _TREE and mode not in _BLOBS:
            raise ScanError(_ERROR)
        try:
            text = name.decode("utf-8")
        except UnicodeDecodeError:
            raise ScanError(_ERROR) from None
        entries.append((text, raw[end + 1 : position].hex(), mode == _TREE))
    return tuple(entries)


@dataclass
class _Folder:
    """Dossier en cours de parcours."""

    prefix: str
    oid: str
    rest: Iterator[TreeEntry]
    files: int = 0
    clean: bool = True


@dataclass
class TreeWalker:
    """Fichiers de chaque commit, dans l'ordre de ``git ls-tree -r``."""

    #: Lit le contenu brut d'un objet arbre.
    read: Callable[[str], bytes]
    #: Refuse le parcours quand le délai est dépassé.
    check: Callable[[], object]
    _trees: OrderedDict[str, tuple[TreeEntry, ...]] = field(default_factory=OrderedDict)
    _cached: int = 0
    _clean: dict[tuple[str, str], int] = field(default_factory=dict)
    _stack: list[_Folder] = field(default_factory=list)
    #: Fichiers comptés sans être rendus, depuis le dernier relevé.
    _unseen: int = 0

    def take_unseen(self) -> int:
        """Nombre de fichiers des dossiers sautés depuis le dernier appel."""
        unseen, self._unseen = self._unseen, 0
        return unseen

    def mark(self) -> None:
        """Le dernier fichier rendu porte un résultat : ses dossiers seront reparcourus."""
        for folder in self._stack:
            folder.clean = False

    def files(self, root: str) -> Iterator[tuple[str, str]]:
        """Couples ``(chemin, blob)`` de l'arbre ``root``."""
        self._stack = []
        self._enter("", root)
        while self._stack:
            folder = self._stack[-1]
            entry = next(folder.rest, None)
            if entry is None:
                self._leave()
                continue
            name, oid, is_folder = entry
            path = folder.prefix + name
            if is_folder:
                self._enter(path + "/", oid)
                continue
            try:
                validate_relative_path(path)
            except ValueError:
                raise ScanError(_ERROR) from None
            folder.files += 1
            yield path, oid

    def _enter(self, prefix: str, oid: str) -> None:
        known = self._clean.get((prefix, oid))
        if known is not None:
            self._unseen += known
            if self._stack:
                self._stack[-1].files += known
            return
        if len(self._stack) >= MAX_DEPTH:
            raise ScanError(_ERROR)
        self.check()
        self._stack.append(_Folder(prefix, oid, iter(self._entries(oid))))

    def _leave(self) -> None:
        folder = self._stack.pop()
        if self._stack:
            self._stack[-1].files += folder.files
        if folder.clean:
            if len(self._clean) >= MAX_CLEAN_FOLDERS:
                self._clean.clear()
            self._clean[folder.prefix, folder.oid] = folder.files

    def _entries(self, oid: str) -> tuple[TreeEntry, ...]:
        entries = self._trees.get(oid)
        if entries is not None:
            self._trees.move_to_end(oid)
            return entries
        try:
            entries = parse_tree(self.read(_checked_object(oid)), len(oid) // 2)
        except ToolFailure:
            raise ScanError(_ERROR) from None
        self._trees[oid] = entries
        self._cached += len(entries)
        while self._cached > MAX_CACHED_ENTRIES and len(self._trees) > 1:
            self._cached -= len(self._trees.popitem(last=False)[1])
        return entries


__all__ = ["TreeWalker", "parse_tree"]
