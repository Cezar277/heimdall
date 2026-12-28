"""Lecture de nombreux objets Git avec un seul processus (#329).

Un ``git cat-file`` par objet coûte plus cher que son analyse. Ici, un unique
``git cat-file --batch`` reçoit les noms d'objets sur son entrée et rend, pour
chacun, une ligne ``<oid> <type> <taille>`` puis le contenu.

Seule exception à la règle « stdin fermé » de ``gitdiff`` : l'entrée est un tube
**dédié**, jamais le canal JSON-RPC du serveur MCP. On n'y écrit que des noms
d'objets hexadécimaux déjà validés. Le reste ne change pas : argv figé,
environnement confiné, aucun fetch, remplacements d'objets ignorés, délai sur
chaque lecture. À la moindre anomalie, le processus est tué et c'est une panne.
"""

from __future__ import annotations

import re
import subprocess  # nosec B404
import threading
from collections.abc import Mapping
from typing import Final

from heimdall.mcp.errors import ToolFailure

_HEADER: Final[re.Pattern[bytes]] = re.compile(
    rb"(?P<oid>[0-9a-f]{40}|[0-9a-f]{64}) (?P<kind>blob|tree|commit|tag) (?P<size>[0-9]{1,18})\n"
)
#: Revérifié ici, même si ``gitdiff`` valide déjà : un saut de ligne dans un nom
#: enverrait une seconde demande et décalerait toutes les réponses suivantes.
_OBJECT_NAME: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_MAX_HEADER_BYTES: Final[int] = 128
#: Contenu non voulu : lu et jeté jusqu'ici, au-delà le processus est relancé.
_MAX_DRAIN_BYTES: Final[int] = 1024 * 1024
_CLOSE_SECONDS: Final[float] = 0.5


class ObjectReader:
    """Processus ``cat-file --batch``, lancé à la première demande."""

    def __init__(self, git: str, overrides: tuple[str, ...], root: str, env: Mapping[str, str]):
        self._git = git
        self._overrides = overrides
        self._root = root
        self._env = dict(env)
        self._process: subprocess.Popen[bytes] | None = None
        #: Objet annoncé dont le contenu attend encore dans le tube.
        self._pending: tuple[str, str, int] | None = None

    def _start(self) -> subprocess.Popen[bytes]:
        if self._process is None:
            try:
                self._process = subprocess.Popen(  # noqa: S603 # nosec B603
                    [
                        self._git,
                        *self._overrides,
                        "-C",
                        self._root,
                        "--no-replace-objects",
                        "cat-file",
                        "--batch",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=self._env,
                )
            except OSError:
                raise ToolFailure("INTERNAL") from None
        return self._process

    def close(self) -> None:
        """Tue le processus et ferme ses tubes ; sans effet s'il n'existe pas."""
        process, self._process, self._pending = self._process, None, None
        if process is None:
            return
        try:
            process.kill()
            process.wait(timeout=_CLOSE_SECONDS)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for pipe in (process.stdin, process.stdout):
            try:
                if pipe is not None:
                    pipe.close()
            except OSError:
                pass

    def size(self, oid: str, kind: str, *, timeout: float) -> int:
        """Taille annoncée d'un objet, sans lire son contenu."""
        return self._announce(oid, kind, timeout)

    def read(self, oid: str, kind: str, max_bytes: int, *, timeout: float) -> bytes:
        """Contenu exact d'un objet, refusé s'il dépasse ``max_bytes``."""
        size = self._announce(oid, kind, timeout)
        if size > max_bytes:
            self.close()
            raise ToolFailure("INTERNAL")
        return self._content(size, timeout)

    def _announce(self, oid: str, kind: str, timeout: float) -> int:
        if _OBJECT_NAME.fullmatch(oid) is None:
            self.close()
            raise ToolFailure("INTERNAL")
        if self._pending is None or self._pending[0] != oid:
            self._drain(timeout)
            header = _HEADER.fullmatch(self._exchange(oid, _MAX_HEADER_BYTES, timeout))
            if header is None or header["oid"].decode() != oid:
                # Objet absent (« missing »), réponse coupée ou décalée.
                self.close()
                raise ToolFailure("INTERNAL")
            self._pending = (oid, header["kind"].decode(), int(header["size"]))
        if self._pending[1] != kind:
            self.close()
            raise ToolFailure("INTERNAL")
        return self._pending[2]

    def _drain(self, timeout: float) -> None:
        """Écarte le contenu annoncé mais jamais lu (fichier trop gros)."""
        if self._pending is None:
            return
        size = self._pending[2]
        if size > _MAX_DRAIN_BYTES:
            self.close()
            return
        self._content(size, timeout)

    def _content(self, size: int, timeout: float) -> bytes:
        """Contenu annoncé, exactement ``size`` octets et un saut de ligne."""
        data = self._exchange(None, size + 1, timeout)
        self._pending = None
        if len(data) != size + 1 or not data.endswith(b"\n"):
            self.close()
            raise ToolFailure("INTERNAL")
        return data[:-1]

    def _exchange(self, oid: str | None, max_bytes: int, timeout: float) -> bytes:
        """Demande ``oid`` et lit une ligne ; sans ``oid``, lit ``max_bytes`` octets.

        Passé ``timeout``, le processus est tué : la lecture en cours rend alors
        une réponse courte, que l'appelant refuse.
        """
        if timeout <= 0:
            # Sans ce refus, Git pourrait répondre avant le premier tour du minuteur.
            self.close()
            raise ToolFailure("INTERNAL")
        process = self._start()
        timer = threading.Timer(timeout, process.kill)
        timer.daemon = True
        timer.start()
        try:
            if process.stdin is None or process.stdout is None:
                raise OSError
            if oid is None:
                return process.stdout.read(max_bytes)
            process.stdin.write(oid.encode("ascii") + b"\n")
            process.stdin.flush()
            return process.stdout.readline(max_bytes)
        except (OSError, ValueError):
            self.close()
            raise ToolFailure("INTERNAL") from None
        finally:
            timer.cancel()


__all__ = ["ObjectReader"]
