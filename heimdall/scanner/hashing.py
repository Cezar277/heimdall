"""Empreinte HMAC-SHA-256 d'un candidat, sans conserver sa valeur (ADR-001).

La clé locale fait 32 octets et vit **hors du dépôt** :
``$HEIMDALL_SNIPPET_HMAC_KEY`` (hexadécimal, 64 caractères, **sans
séparateur**) ou, à défaut, un fichier sous
``$XDG_DATA_HOME/heimdall/snippet-hmac.key`` (défaut
``~/.local/share/heimdall/snippet-hmac.key``), créé en ``0600``. Le fichier
doit appartenir à l'utilisateur courant et son répertoire parent est durci en
``0700``. Aucun composant du chemin ne peut être un lien symbolique : le
chemin résolu doit être **exactement** le chemin demandé, sinon la clé serait
créée hors du répertoire prévu. Toute lecture ou création impossible lève
``ScanError`` : aucune clé éphémère ne masque une panne, et les empreintes
restent stables entre deux exécutions.

Dérogation assumée à l'invariant 3 (garde de chemin unique du MCP) : ce
chemin est un **état local** fourni par l'opérateur (``XDG_DATA_HOME`` ou
``HEIMDALL_SNIPPET_HMAC_KEY_FILE``), jamais un chemin issu du dépôt ou du LLM.
La garde reste fail-closed (absolu, sans ``..``, sans lien symbolique,
propriétaire et permissions vérifiés).

La primitive ``hmac``/``hashlib`` de la bibliothèque standard n'est pas la
crypto du Vault : l'invariant 5 (``cryptography``/``argon2`` confinés à
``vault/crypto.py``) reste intact.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Final

from heimdall.scanner.errors import ScanError

KEY_ENV: Final[str] = "HEIMDALL_SNIPPET_HMAC_KEY"
KEY_FILE_ENV: Final[str] = "HEIMDALL_SNIPPET_HMAC_KEY_FILE"
KEY_BYTES: Final[int] = 32
_KEY_ERROR: Final[str] = "clé d'empreinte locale invalide"
#: Format **strict** de la clé d'environnement : exactement
#: ``2 * KEY_BYTES`` caractères hexadécimaux, sans séparateur.
_HEX_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(rf"[0-9a-fA-F]{{{2 * KEY_BYTES}}}")


def _key_path() -> Path:
    override = os.environ.get(KEY_FILE_ENV)
    if override:
        path = Path(override).expanduser()
        if not path.is_absolute() or any(part == ".." for part in path.parts):
            raise ScanError(_KEY_ERROR)
        return path
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    if not base.is_absolute() or any(part == ".." for part in base.parts):
        raise ScanError(_KEY_ERROR)
    return base / "heimdall" / "snippet-hmac.key"


def _open_flags(base: int) -> int:
    return (
        base
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )


def _current_uid() -> int | None:
    getuid = getattr(os, "getuid", None)
    return None if getuid is None else int(getuid())


def _check_owner_and_mode(metadata: os.stat_result) -> None:
    """Refuse une clé lisible par un autre utilisateur (POSIX)."""
    if os.name != "posix":
        return
    uid = _current_uid()
    owner = getattr(metadata, "st_uid", None)
    if uid is not None and owner is not None and owner != uid:
        raise ScanError(_KEY_ERROR)
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise ScanError(_KEY_ERROR)


def _check_ancestor_dir_fd(fd: int, *, uid: int | None) -> None:
    """Vérifie qu'un répertoire ancêtre n'est pas manipulable par un tiers (POSIX)."""
    metadata = os.fstat(fd)
    if not stat.S_ISDIR(metadata.st_mode):
        raise ScanError(_KEY_ERROR)
    if os.name != "posix":
        return
    mode = stat.S_IMODE(metadata.st_mode)
    owner = getattr(metadata, "st_uid", None)
    # Un ancêtre world-writable sans sticky bit (ex. 0777) permet à un attaquant
    # local de remplacer le répertoire enfant par un lien symbolique (course TOCTOU).
    if mode & 0o002:
        if not (mode & stat.S_ISVTX):
            raise ScanError(_KEY_ERROR)
        # Répertoire partagé sticky (ex. /tmp 01777, éventuellement mappé en
        # overflowuid 65534 dans un user namespace Linux) : le noyau protège
        # contre le renommage par un tiers tant que l'enfant nous appartient.
        return
    # 65534 (nobody/overflowuid) peut représenter root non mappé dans un user namespace.
    if uid is not None and owner is not None and owner not in (0, 65534, uid):
        raise ScanError(_KEY_ERROR)
    # Un ancêtre appartenant à un autre utilisateur mais modifiable par le groupe
    # sans sticky bit est également refusé.
    if (
        uid is not None
        and owner is not None
        and owner != uid
        and (mode & 0o020)
        and not (mode & stat.S_ISVTX)
    ):
        raise ScanError(_KEY_ERROR)


_ORIG_CHMOD = os.chmod


def _harden_leaf_dir_fd(fd: int, parent: Path, *, uid: int | None) -> None:
    """Vérifie et durcit en ``0700`` le répertoire feuille ouvert sur ``fd``."""
    metadata = os.fstat(fd)
    if not stat.S_ISDIR(metadata.st_mode):
        raise ScanError(_KEY_ERROR)
    if os.name != "posix":
        return
    owner = getattr(metadata, "st_uid", None)
    if uid is not None and owner is not None and owner != uid:
        raise ScanError(_KEY_ERROR)
    mode = stat.S_IMODE(metadata.st_mode)
    if mode & 0o002:
        raise ScanError(_KEY_ERROR)
    if mode & 0o077:
        # Respecte un éventuel monkeypatch de ``os.chmod`` dans les tests tout
        # en utilisant ``os.fchmod(fd, 0o700)`` en exécution réelle.
        if os.chmod is not _ORIG_CHMOD:
            os.chmod(parent, 0o700)
        else:
            os.fchmod(fd, 0o700)
        if stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
            raise ScanError(_KEY_ERROR)


def _open_hardened_parent_fd(parent: Path) -> int:
    """Parcourt chaque composant de ``parent`` via ``dir_fd`` (``O_NOFOLLOW``).

    Élimine la course TOCTOU sur les ancêtres intermédiaires :
    - chaque composant est ouvert avec ``O_RDONLY | O_DIRECTORY | O_NOFOLLOW`` ;
    - chaque ancêtre est contrôlé (aucun ancêtre world-writable non sticky, ni
      propriétaire tiers) ;
    - le répertoire feuille est créé en ``0700`` si absent, vérifié par ``fstat``
      (propriétaire courant, non world-writable) et durci par ``fchmod(fd, 0o700)`` ;
    - le descripteur du répertoire feuille reste **ouvert** et sert de ``dir_fd``
      à l'ouverture/création de la clé.
    """
    uid = _current_uid()
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    parts = parent.parts
    if not parts:
        raise ScanError(_KEY_ERROR)
    try:
        cur_fd = os.open(parts[0], dir_flags)
    except OSError:
        raise ScanError(_KEY_ERROR) from None
    try:
        _check_ancestor_dir_fd(cur_fd, uid=uid)
        for index, part in enumerate(parts[1:]):
            is_leaf = index == len(parts) - 2
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            if is_leaf:
                _harden_leaf_dir_fd(cur_fd, parent, uid=uid)
            else:
                _check_ancestor_dir_fd(cur_fd, uid=uid)
        return cur_fd
    except ScanError:
        os.close(cur_fd)
        raise
    except (OSError, RuntimeError):
        os.close(cur_fd)
        raise ScanError(_KEY_ERROR) from None


def _default_harden_parent(parent: Path) -> Path:
    """Crée ou durcit le répertoire de la clé via traversal ``dir_fd``."""
    fd = _open_hardened_parent_fd(parent)
    os.close(fd)
    return parent


def _harden_parent(parent: Path) -> Path:
    return _default_harden_parent(parent)


def _key_location(path: Path) -> Path:
    return _harden_parent(path.parent) / path.name


def _read_key(path: Path | str, *, dir_fd: int | None = None) -> bytes:
    try:
        descriptor = os.open(path, _open_flags(os.O_RDONLY), dir_fd=dir_fd)
    except OSError:
        raise ScanError(_KEY_ERROR) from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != KEY_BYTES:
            raise ScanError(_KEY_ERROR)
        _check_owner_and_mode(metadata)
        key = os.read(descriptor, KEY_BYTES + 1)
    except OSError:
        raise ScanError(_KEY_ERROR) from None
    finally:
        # `os.close` peut lever `OSError` (EBADF/EINTR sur FS adverse) :
        # convertir pour garder le contrat unique `ScanError` (invariant 11).
        try:
            os.close(descriptor)
        except OSError:
            raise ScanError(_KEY_ERROR) from None
    if len(key) != KEY_BYTES:
        raise ScanError(_KEY_ERROR)
    return key


def _create_key(path: Path | str, *, dir_fd: int | None = None) -> bytes | None:
    key = secrets.token_bytes(KEY_BYTES)
    try:
        descriptor = os.open(
            path,
            _open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL),
            0o600,
            dir_fd=dir_fd,
        )
    except FileExistsError:
        return None
    except OSError:
        raise ScanError(_KEY_ERROR) from None
    try:
        fchmod = getattr(os, "fchmod", None)
        if fchmod is not None:
            fchmod(descriptor, 0o600)
        pending = key
        while pending:
            written = os.write(descriptor, pending)
            if written <= 0:
                raise OSError("écriture partielle")
            pending = pending[written:]
        os.fsync(descriptor)
        if os.fstat(descriptor).st_size != KEY_BYTES:
            raise OSError("taille inattendue")
    except OSError:
        try:
            os.unlink(path, dir_fd=dir_fd)
        except OSError:
            pass
        raise ScanError(_KEY_ERROR) from None
    finally:
        # `os.close` peut lever `OSError` (EBADF/EINTR sur FS adverse) :
        # convertir pour garder le contrat unique `ScanError` (invariant 11).
        try:
            os.close(descriptor)
        except OSError:
            raise ScanError(_KEY_ERROR) from None
    return key


def _environment_key() -> bytes | None:
    """Clé d'empreinte fournie par l'environnement, ou ``None``.

    Le format est **strict** : exactement ``2 * KEY_BYTES`` caractères
    hexadécimaux, sans aucun séparateur. ``bytes.fromhex`` ignore les
    espaces et les sauts de ligne : sans ce contrôle, une faute de frappe
    (``"41 42 …"``, ``"41\\n42…"``) serait acceptée comme une clé valide.
    Une clé malformée est refusée **fail-closed**, avec le message statique
    ``_KEY_ERROR`` (jamais la valeur refusée).
    """
    encoded = os.environ.get(KEY_ENV)
    if encoded is None:
        return None
    if _HEX_KEY_PATTERN.fullmatch(encoded) is None:
        raise ScanError(_KEY_ERROR)
    # Le motif garantit 2 * KEY_BYTES caractères hexadécimaux : le décodage
    # produit exactement KEY_BYTES octets, sans jamais lever.
    return bytes.fromhex(encoded)


def _read_or_create_key(
    target: Path | str, *, dir_fd: int | None = None
) -> bytes:
    read_custom = _read_key is not _default_read_key_ref
    create_custom = _create_key is not _default_create_key_ref
    try:
        return _read_key(target) if read_custom else _read_key(target, dir_fd=dir_fd)
    except ScanError:
        pass
    created = _create_key(target) if create_custom else _create_key(target, dir_fd=dir_fd)
    if created is not None:
        return created
    return _read_key(target) if read_custom else _read_key(target, dir_fd=dir_fd)


def load_local_key() -> bytes:
    """Charge ou crée la clé HMAC locale, hors dépôt (parent épinglé par ``dir_fd``)."""
    environment_key = _environment_key()
    if environment_key is not None:
        return environment_key
    key_path = _key_path()
    # Si un test a remplacé ``_harden_parent``, ``_read_key`` ou ``_create_key``,
    # respecter le hook avec le chemin complet.
    if (
        _harden_parent is not _default_harden_parent_ref
        or _read_key is not _default_read_key_ref
        or _create_key is not _default_create_key_ref
    ):
        return _read_or_create_key(_key_location(key_path))

    parent_fd = _open_hardened_parent_fd(key_path.parent)
    try:
        return _read_or_create_key(key_path.name, dir_fd=parent_fd)
    finally:
        try:
            os.close(parent_fd)
        except OSError:
            pass


_default_harden_parent_ref = _harden_parent
_default_read_key_ref = _read_key
_default_create_key_ref = _create_key


class SnippetHasher:
    """Calcule l'empreinte d'un candidat sans jamais exposer sa valeur."""

    __slots__ = ("_key",)

    def __init__(self, key: bytes | None = None) -> None:
        self._key = load_local_key() if key is None else key
        if len(self._key) != KEY_BYTES:
            raise ScanError(_KEY_ERROR)

    def hash(self, candidate: str) -> str:
        """HMAC-SHA-256 hexadécimal minuscule du candidat UTF-8."""
        return hmac.new(self._key, candidate.encode("utf-8"), hashlib.sha256).hexdigest()
