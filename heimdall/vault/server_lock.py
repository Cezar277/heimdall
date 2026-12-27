"""Verrou consultatif partagé (``fcntl.flock``) entre serveur Vault et restauration.

Modèle de verrouillage :
- Chaque serveur Vault actif sur une base SQLite acquiert un verrou **partagé**
  (``LOCK_SH | LOCK_NB``) sur ``<vault.db>.server.lock`` pour toute la durée de
  son cycle de vie ASGI/processus (permet plusieurs workers/clients partageant
  la base tout en signalant qu'au moins un serveur est actif).
- ``vault restore`` acquiert un verrou **exclusif** (``LOCK_EX | LOCK_NB``) sur
  ce même fichier pendant toute la restauration. Si un serveur actif (quel que
  soit son port TCP ou son environnement) détient ``LOCK_SH``, la restauration
  est refusée fail-closed.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import ModuleType, TracebackType
from typing import Final

_fcntl: ModuleType | None
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - plateformes non POSIX
    _fcntl = None

_LOCK_MODE: Final[int] = 0o600


class VaultLockError(RuntimeError):
    """Échec d'acquisition du verrou serveur/restauration (sans fuite de secret)."""


def lock_path_for_db(db_path: Path) -> Path:
    """Retourne le chemin canonique du verrou associé à ``db_path``."""
    return db_path.with_name(f"{db_path.name}.server.lock")


def _open_lock_fd(lock_path: Path) -> int:
    parent = lock_path.parent
    if os.path.islink(parent):
        raise VaultLockError("répertoire parent du verrou est un lien symbolique")
    parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(lock_path):
        raise VaultLockError("fichier de verrou est un lien symbolique")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, _LOCK_MODE)
    except OSError:
        raise VaultLockError("impossible d'ouvrir le fichier de verrou Vault") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise VaultLockError("fichier de verrou Vault non régulier")
        if os.name == "posix":
            os.fchmod(fd, _LOCK_MODE)
    except BaseException:
        os.close(fd)
        raise
    return fd


class VaultDbLock:
    """Gestionnaire de contexte ``flock`` (partagé pour serveur, exclusif pour restore)."""

    __slots__ = ("_db_path", "_exclusive", "_fd")

    def __init__(self, db_path: Path, *, exclusive: bool) -> None:
        self._db_path = db_path
        self._exclusive = exclusive
        self._fd: int | None = None

    def acquire(self) -> None:
        if _fcntl is None:  # pragma: no cover
            return
        if self._fd is not None:
            return
        lock_path = lock_path_for_db(self._db_path)
        fd = _open_lock_fd(lock_path)
        mode = (_fcntl.LOCK_EX if self._exclusive else _fcntl.LOCK_SH) | _fcntl.LOCK_NB
        try:
            _fcntl.flock(fd, mode)
        except BlockingIOError:
            os.close(fd)
            if self._exclusive:
                raise VaultLockError(
                    "base Vault verrouillée par un serveur actif : arrêtez le serveur "
                    "avant la restauration"
                ) from None
            raise VaultLockError(
                "base Vault en cours de restauration : réessayez après la fin de l'opération"
            ) from None
        except OSError:
            os.close(fd)
            raise VaultLockError("échec d'acquisition du verrou Vault") from None
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> VaultDbLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()


__all__ = ["VaultDbLock", "VaultLockError", "lock_path_for_db"]
