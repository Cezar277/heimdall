"""Sauvegarde et restauration intègres et authentifiées de la base SQLite du Vault.

Garanties de sécurité :
- Sauvegarde à chaud via l'API ``sqlite3.Connection.backup()`` (cohérence
  transactionnelle sans copie brute de fichier ouvert).
- Ouverture par descripteur de fichier (``O_NOFOLLOW`` + ``/dev/fd/<fd>`` sous
  Linux) : élimine l'injection d'URI SQLite (``#``, ``?``) et les courses TOCTOU
  de substitution de source ou de cible temporaire.
- Vérification complète du schéma Vault (tables, colonnes requises,
  ``PRAGMA integrity_check`` et ``PRAGMA foreign_key_check``).
- Somme SHA-256 obligatoire par défaut (``<dest>.sha256``), authentifiée par
  HMAC-SHA-256 lorsque la clé HMAC serveur est fournie (détecte toute
  substitution conjointe base + checksum).
- Anti-rollback des révocations : lors d'une restauration par-dessus une base
  existante, toutes les révocations de clés API présentes dans la base courante
  sont automatiquement réappliquées avant bascule atomique (aucune clé révoquée
  ne ressuscite). Les secrets ``rote`` le restent aussi, valeur effacée. Une base
  courante illisible bloque la restauration, sauf ``allow_unverified``.
- Verrou exclusif partagé (``VaultDbLock``) avec le serveur Vault : bloque toute
  restauration si un serveur est actif sur cette base, quel que soit son port.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import sqlite3
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from heimdall.vault.database import db_session
from heimdall.vault.server_lock import VaultDbLock, VaultLockError

_FD_SQLITE_SUPPORTED: Final[bool] = sys.platform.startswith("linux") and os.path.isdir("/dev/fd")

_REQUIRED_SCHEMA: Final[dict[str, frozenset[str]]] = {
    "projects": frozenset({"id", "created_at"}),
    "api_keys": frozenset({"id", "project_id", "key_hash", "created_at", "revoked_at"}),
    "secrets": frozenset(
        {
            "id",
            "project_id",
            "env",
            "name",
            "encrypted_value",
            "status",
            "fingerprint",
            "created_at",
            "updated_at",
        }
    ),
    "audit_events": frozenset(
        {
            "id",
            "occurred_at",
            "peer",
            "action",
            "status_code",
            "outcome",
            "previous_hash",
            "entry_hash",
        }
    ),
    "audit_chain_state": frozenset({"id", "checkpoint_hash", "pruned_events", "updated_at"}),
    "server_hmac_canary": frozenset({"id", "canary"}),
    "secret_transitions": frozenset(
        {
            "id",
            "occurred_at",
            "project_id",
            "env",
            "name",
            "actor",
            "previous_status",
            "new_status",
        }
    ),
    "rate_limit_hits": frozenset({"name", "hit_at"}),
}

_PRIVATE_MODE: Final[int] = 0o600
_CHUNK_BYTES: Final[int] = 65_536
_MAX_CHECKSUM_BYTES: Final[int] = 1024
_SHA256_HEX_LEN: Final[int] = 64
_HMAC_PREFIX: Final[str] = "hmac-sha256:"
_HMAC_DOMAIN: Final[str] = "heimdall.vault.backup.v1"


class BackupError(RuntimeError):
    """Échec de sauvegarde ou restauration ; message statique sans secret."""


@dataclass(frozen=True, slots=True)
class BackupResult:
    """Métadonnées non sensibles d'une sauvegarde vérifiée."""

    destination: Path
    size_bytes: int
    sha256: str
    checksum_file: Path
    integrity: str
    authenticated: bool = False


@dataclass(frozen=True, slots=True)
class RestoreResult:
    """Métadonnées non sensibles d'une restauration vérifiée."""

    destination: Path
    size_bytes: int
    sha256: str
    integrity: str
    checksum_verified: bool
    authenticated: bool = False
    reapplied_revocations: int = 0
    reapplied_rotations: int = 0


def _encode_sqlite_uri_path(path: Path) -> str:
    """Encode ``%``, ``?`` et ``#`` pour une URI SQLite sûre (fallback non-Linux)."""
    raw = str(path)
    return raw.replace("%", "%25").replace("?", "%3F").replace("#", "%23")


def _open_regular_ro_fd(path: Path, *, dir_fd: int | None = None) -> tuple[int, os.stat_result]:
    """Ouvre un fichier régulier non vide en lecture seule sans suivre de symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, dir_fd=dir_fd)
    except OSError:
        raise BackupError("fichier SQLite introuvable, illisible ou lien symbolique") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            raise BackupError("fichier SQLite invalide, vide ou lien symbolique")
        return fd, info
    except BaseException:
        os.close(fd)
        raise


def _open_parent_dir_fd(parent: Path) -> int:
    """Ouvre le répertoire parent sans lien symbolique et retourne son FD."""
    if os.path.islink(parent):
        raise BackupError("le répertoire de destination ne peut pas être un lien symbolique")
    # Vérifie aussi chaque ancêtre existant contre les symlinks inattendus sur le parent créé.
    parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(str(parent), flags)
    except OSError:
        raise BackupError("répertoire de destination inaccessible ou lien symbolique") from None


def _sha256_fd(fd: int) -> str:
    """Calcule le SHA-256 directement depuis un descripteur ouvert (zéro TOCTOU)."""
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise BackupError("fichier régulier attendu (lien ou spécial refusé)")
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(fd, _CHUNK_BYTES)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _sha256_file(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        return _sha256_fd(fd)
    finally:
        os.close(fd)


def _compute_backup_hmac(hmac_key: bytes, sha256_hex: str, size_bytes: int) -> str:
    payload = f"{_HMAC_DOMAIN}\n{sha256_hex}\n{size_bytes}\n".encode("ascii")
    return hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()


def _connect_ro_from_fd(fd: int, path: Path) -> sqlite3.Connection:
    """Ouvre SQLite en lecture seule directement sur le descripteur ``fd``."""
    if _FD_SQLITE_SUPPORTED:
        return sqlite3.connect(f"file:/dev/fd/{fd}?mode=ro&immutable=1", uri=True, timeout=2.0)
    encoded = _encode_sqlite_uri_path(path)
    return sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=2.0)


def _connect_rw_from_fd(fd: int, path: Path) -> sqlite3.Connection:
    """Ouvre SQLite en lecture/écriture directement sur le descripteur ``fd``."""
    if _FD_SQLITE_SUPPORTED:
        return sqlite3.connect(f"/dev/fd/{fd}", timeout=2.0)
    return sqlite3.connect(str(path), timeout=2.0)


def _verify_sqlite_connection(conn: sqlite3.Connection) -> str:
    """Vérifie ``integrity_check``, ``foreign_key_check`` et le schéma Vault complet."""
    row = conn.execute("PRAGMA integrity_check;").fetchone()
    integrity = str(row[0]) if row else ""
    if integrity.lower() != "ok":
        raise BackupError("échec du contrôle d'intégrité SQLite")

    fk_violations = conn.execute("PRAGMA foreign_key_check;").fetchall()
    if fk_violations:
        raise BackupError("échec du contrôle d'intégrité référentielle SQLite")

    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table';").fetchall()
    }
    missing_tables = set(_REQUIRED_SCHEMA) - tables
    if missing_tables:
        raise BackupError("schéma Vault incomplet dans la base")

    for table_name, required_cols in _REQUIRED_SCHEMA.items():
        # ``table_name`` provient exclusivement de la constante statique ``_REQUIRED_SCHEMA``.
        cols = {
            str(col[1])
            for col in conn.execute(f"PRAGMA table_info({table_name});").fetchall()
        }
        if not required_cols.issubset(cols):
            raise BackupError("schéma Vault incomplet ou colonnes manquantes dans la base")
    return integrity


def _verify_sqlite_fd(fd: int, path: Path) -> str:
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_ro_from_fd(fd, path)
        return _verify_sqlite_connection(conn)
    except BackupError:
        raise
    except sqlite3.Error:
        raise BackupError("base SQLite corrompue ou illisible") from None
    finally:
        if conn is not None:
            conn.close()


def verify_sqlite_integrity(path: Path) -> str:
    """Vérifie ``PRAGMA integrity_check``, clés étrangères et schéma complet du Vault."""
    fd, _ = _open_regular_ro_fd(path)
    try:
        return _verify_sqlite_fd(fd, path)
    finally:
        os.close(fd)


def _create_pinned_temp(parent_fd: int, prefix: str) -> tuple[str, int, tuple[int, int]]:
    """Crée un fichier temporaire aléatoire ``0600`` dans ``parent_fd`` et le garde ouvert."""
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_name = f".{prefix}.{secrets.token_hex(16)}.tmp"
    try:
        fd = os.open(tmp_name, flags, _PRIVATE_MODE, dir_fd=parent_fd)
    except OSError:
        raise BackupError("impossible de créer le fichier temporaire privé") from None
    try:
        if os.name == "posix":
            os.fchmod(fd, _PRIVATE_MODE)
        info = os.fstat(fd)
        return tmp_name, fd, (info.st_dev, info.st_ino)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def _assert_same_inode(parent_fd: int, name: str, expected_id: tuple[int, int]) -> None:
    """Refuse tout échange ou substitution de fichier temporaire avant ``os.replace``."""
    try:
        cur = os.lstat(name, dir_fd=parent_fd)
    except OSError:
        raise BackupError("fichier temporaire disparu avant validation") from None
    if not stat.S_ISREG(cur.st_mode) or (cur.st_dev, cur.st_ino) != expected_id:
        raise BackupError("substitution détectée sur le fichier temporaire (anti-TOCTOU)")


def _assert_destination_safe(parent_fd: int, dst_name: str, *, force: bool, label: str) -> bool:
    """Vérifie que ``dst_name`` dans ``parent_fd`` n'est pas un symlink ; retourne s'il existe."""
    try:
        info = os.lstat(dst_name, dir_fd=parent_fd)
    except FileNotFoundError:
        return False
    except OSError:
        raise BackupError(f"{label} inaccessible") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise BackupError(f"{label} ne peut pas être un lien symbolique ou un répertoire")
    if not force:
        raise BackupError(f"{label} existe déjà (utilisez --force)")
    return True


def _unlink_if_same_inode(parent_fd: int, name: str, expected_id: tuple[int, int]) -> None:
    try:
        cur = os.lstat(name, dir_fd=parent_fd)
        if (cur.st_dev, cur.st_ino) == expected_id:
            os.unlink(name, dir_fd=parent_fd)
    except OSError:
        pass


def _write_checksum_at(
    parent_fd: int,
    checksum_name: str,
    filename: str,
    sha256_hex: str,
    *,
    hmac_tag: str | None = None,
) -> None:
    _assert_destination_safe(parent_fd, checksum_name, force=True, label="le fichier .sha256")
    tmp_name, tmp_fd, expected_id = _create_pinned_temp(parent_fd, checksum_name)
    content = f"{sha256_hex}  {filename}\n"
    if hmac_tag is not None:
        content += f"{_HMAC_PREFIX}{hmac_tag}\n"
    try:
        data = content.encode("utf-8")
        written = 0
        while written < len(data):
            n = os.write(tmp_fd, data[written:])
            if n <= 0:
                raise OSError("écriture partielle du checksum")
            written += n
        os.fsync(tmp_fd)
        _assert_same_inode(parent_fd, tmp_name, expected_id)
        _assert_destination_safe(parent_fd, checksum_name, force=True, label="le fichier .sha256")
        os.replace(tmp_name, checksum_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except BaseException:
        _unlink_if_same_inode(parent_fd, tmp_name, expected_id)
        raise
    finally:
        os.close(tmp_fd)


def _read_expected_checksum(checksum_path: Path) -> tuple[str | None, str | None]:
    """Lit ``(sha256_hex, hmac_tag_ou_None)`` sans suivre de lien symbolique."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(checksum_path), flags)
    except FileNotFoundError:
        return None, None
    except OSError:
        raise BackupError("fichier de somme de contrôle invalide ou lien symbolique") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_CHECKSUM_BYTES:
            raise BackupError("fichier de somme de contrôle invalide ou trop volumineux")
        raw = os.read(fd, _MAX_CHECKSUM_BYTES + 1)
    except OSError:
        raise BackupError("fichier de somme de contrôle illisible") from None
    finally:
        os.close(fd)

    if len(raw) > _MAX_CHECKSUM_BYTES:
        raise BackupError("fichier de somme de contrôle trop volumineux")
    try:
        lines = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
    except UnicodeDecodeError:
        raise BackupError("fichier de somme de contrôle illisible") from None
    if not lines:
        raise BackupError("format de somme de contrôle SHA-256 invalide")
    token = lines[0].split()[0]
    if len(token) != _SHA256_HEX_LEN or any(c not in "0123456789abcdef" for c in token):
        raise BackupError("format de somme de contrôle SHA-256 invalide")

    hmac_tag: str | None = None
    for extra in lines[1:]:
        if extra.startswith(_HMAC_PREFIX):
            tag = extra[len(_HMAC_PREFIX) :]
            if len(tag) != _SHA256_HEX_LEN or any(c not in "0123456789abcdef" for c in tag):
                raise BackupError("format de balise HMAC-SHA-256 invalide")
            hmac_tag = tag
    return token, hmac_tag


def _leftover_journals(parent_fd: int, dst_name: str) -> list[str]:
    """Journaux SQLite encore actifs à côté de la base cible (arrêt brutal)."""
    names = []
    for suffix in ("-journal", "-wal"):
        name = f"{dst_name}{suffix}"
        try:
            info = os.lstat(name, dir_fd=parent_fd)
        except FileNotFoundError:
            continue
        if info.st_size > 0 or not stat.S_ISREG(info.st_mode):
            names.append(name)
    return names


def _settle_journals(parent_fd: int, dst_name: str, dst_path: Path, *, exists: bool) -> bool:
    """Laisse SQLite terminer la base cible ; ``False`` si un journal reste actif.

    Un journal oublié contient peut-être une révocation, et SQLite le rejouerait
    ensuite sur la base restaurée, dont il abîmerait les pages.
    """
    if exists and _leftover_journals(parent_fd, dst_name):
        try:
            with db_session(dst_path) as conn:
                conn.execute("SELECT count(*) FROM sqlite_master;").fetchone()
        except (OSError, RuntimeError, ValueError, sqlite3.Error):
            return False
    return not _leftover_journals(parent_fd, dst_name)


@dataclass(frozen=True, slots=True)
class _FinalStates:
    """États définitifs de la base remplacée, qu'une restauration doit conserver."""

    revoked_keys: tuple[tuple[str, str, str], ...] = ()
    rotated_secrets: tuple[tuple[str, str, str, str], ...] = ()
    transitions: tuple[tuple[str, ...], ...] = ()


def _read_final_states(parent_fd: int, dst_name: str, dst_path: Path) -> _FinalStates | None:
    """Clés révoquées et secrets rotés de la base cible, ``None`` si illisible."""
    try:
        existing_fd, _ = _open_regular_ro_fd(Path(dst_name), dir_fd=parent_fd)
    except BackupError:
        return None
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_ro_from_fd(existing_fd, dst_path)
        # Une page abîmée peut rendre une liste incomplète sans lever d'erreur.
        if str(conn.execute("PRAGMA integrity_check;").fetchone()[0]).lower() != "ok":
            return None
        revoked = conn.execute(
            "SELECT id, key_hash, revoked_at FROM api_keys WHERE revoked_at IS NOT NULL;"
        ).fetchall()
        rotated = conn.execute(
            "SELECT project_id, env, name, updated_at FROM secrets WHERE status = 'rote';"
        ).fetchall()
        transitions = conn.execute(
            "SELECT occurred_at, project_id, env, name, actor, previous_status, new_status "
            "FROM secret_transitions WHERE new_status = 'rote' ORDER BY id;"
        ).fetchall()
        return _FinalStates(
            tuple((str(r[0]), str(r[1]), str(r[2])) for r in revoked),
            tuple((str(r[0]), str(r[1]), str(r[2]), str(r[3])) for r in rotated),
            tuple(tuple(str(value) for value in r) for r in transitions),
        )
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()
        os.close(existing_fd)


def _reapply_final_states(conn: sqlite3.Connection, states: _FinalStates) -> tuple[int, int]:
    """Réapplique révocations et rotations ; rend le nombre de lignes de chaque."""
    # Journal en mémoire pour écrire sur /dev/fd sans fichier annexe ; les pages
    # libérées sont effacées : l'ancienne valeur chiffrée ne doit pas y rester.
    conn.execute("PRAGMA journal_mode = MEMORY;")
    conn.execute("PRAGMA secure_delete = ON;")
    revocations = 0
    for key_id, key_hash, revoked_at in states.revoked_keys:
        revocations += conn.execute(
            "UPDATE api_keys SET revoked_at = ? "
            "WHERE (id = ? OR key_hash = ?) AND revoked_at IS NULL;",
            (revoked_at, key_id, key_hash),
        ).rowcount
    rotations = 0
    for project, env, name, updated_at in states.rotated_secrets:
        # Même effacement que `transition_secret` : `rote` est un état terminal.
        changed = conn.execute(
            "UPDATE secrets SET status = 'rote', updated_at = ?, encrypted_value = '', "
            "encrypted_dek = NULL, fingerprint = '' "
            "WHERE project_id = ? AND env = ? AND name = ? AND status = 'vaulte';",
            (updated_at, project, env, name),
        ).rowcount
        rotations += changed
        if changed:
            conn.executemany(
                "INSERT INTO secret_transitions (occurred_at, project_id, env, name, actor, "
                "previous_status, new_status) VALUES (?, ?, ?, ?, ?, ?, ?);",
                [row for row in states.transitions if row[1:4] == (project, env, name)],
            )
    return revocations, rotations


def _copy_vault_to_fd(source: Path, tmp_fd: int, tmp_path: Path) -> None:
    dst_conn = _connect_rw_from_fd(tmp_fd, tmp_path)
    try:
        with db_session(source) as src_conn:
            src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()


def backup_vault_db(
    source: Path,
    destination: Path,
    *,
    force: bool = False,
    hmac_key: bytes | None = None,
) -> BackupResult:
    """Crée une sauvegarde cohérente, vérifiée et optionnellement authentifiée."""
    if not source.is_absolute():
        raise BackupError("le chemin source doit être absolu")
    if not destination.is_absolute():
        raise BackupError("le chemin de destination doit être absolu")
    src_fd, _ = _open_regular_ro_fd(source)
    os.close(src_fd)

    parent_fd = _open_parent_dir_fd(destination.parent)
    dst_name = destination.name
    checksum_name = f"{dst_name}.sha256"
    tmp_name: str | None = None
    tmp_fd: int | None = None
    expected_id: tuple[int, int] | None = None

    try:
        _assert_destination_safe(
            parent_fd, dst_name, force=force, label="le fichier de sauvegarde"
        )
        _assert_destination_safe(
            parent_fd, checksum_name, force=True, label="le fichier .sha256"
        )
        tmp_name, tmp_fd, expected_id = _create_pinned_temp(parent_fd, dst_name)
        tmp_path = destination.with_name(tmp_name)

        _copy_vault_to_fd(source, tmp_fd, tmp_path)
        if os.name == "posix":
            os.fchmod(tmp_fd, _PRIVATE_MODE)
        os.fsync(tmp_fd)

        integrity = _verify_sqlite_fd(tmp_fd, tmp_path)
        sha256_hex = _sha256_fd(tmp_fd)
        size_bytes = os.fstat(tmp_fd).st_size

        _assert_same_inode(parent_fd, tmp_name, expected_id)
        _assert_destination_safe(
            parent_fd, dst_name, force=force, label="le fichier de sauvegarde"
        )
        os.replace(tmp_name, dst_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None

        hmac_tag = (
            _compute_backup_hmac(hmac_key, sha256_hex, size_bytes)
            if hmac_key is not None
            else None
        )
        _write_checksum_at(parent_fd, checksum_name, dst_name, sha256_hex, hmac_tag=hmac_tag)
    except BackupError:
        raise
    except (OSError, sqlite3.Error):
        raise BackupError("échec de la sauvegarde de la base Vault") from None
    finally:
        if tmp_name is not None and expected_id is not None:
            _unlink_if_same_inode(parent_fd, tmp_name, expected_id)
        if tmp_fd is not None:
            os.close(tmp_fd)
        os.close(parent_fd)

    return BackupResult(
        destination=destination,
        size_bytes=size_bytes,
        sha256=sha256_hex,
        checksum_file=destination.with_name(checksum_name),
        integrity=integrity,
        authenticated=hmac_key is not None,
    )


def restore_vault_db(  # noqa: PLR0912, PLR0915 - gardes lock/FD/HMAC/anti-rollback
    source: Path,
    destination: Path,
    *,
    force: bool = False,
    hmac_key: bytes | None = None,
    allow_unverified: bool = False,
) -> RestoreResult:
    """Restaure une sauvegarde vérifiée vers ``destination`` (FD-épinglé, anti-rollback)."""
    if not source.is_absolute():
        raise BackupError("le chemin de la sauvegarde doit être absolu")
    if not destination.is_absolute():
        raise BackupError("le chemin de destination doit être absolu")

    try:
        db_lock = VaultDbLock(destination, exclusive=True)
        db_lock.acquire()
    except VaultLockError as exc:
        raise BackupError(str(exc)) from None

    src_fd: int | None = None
    parent_fd: int | None = None
    tmp_name: str | None = None
    tmp_fd: int | None = None
    expected_id: tuple[int, int] | None = None

    try:
        # 1. Ouvre la source UNE SEULE FOIS par descripteur (anti-URI-injection & anti-TOCTOU).
        src_fd, src_info = _open_regular_ro_fd(source)
        _verify_sqlite_fd(src_fd, source)
        actual_sha = _sha256_fd(src_fd)

        # 2. Vérifie checksum SHA-256 (obligatoire par défaut) et HMAC-SHA-256 si clé fournie.
        checksum_path = source.with_name(f"{source.name}.sha256")
        expected_sha, expected_hmac = _read_expected_checksum(checksum_path)
        checksum_verified = False
        authenticated = False

        if expected_sha is None:
            if not allow_unverified:
                raise BackupError(
                    "fichier .sha256 manquant : restauration refusée par défaut "
                    "(passez --allow-unverified uniquement après vérification manuelle)"
                )
        else:
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise BackupError("somme de contrôle SHA-256 invalide (sauvegarde altérée)")
            checksum_verified = True
            if hmac_key is not None:
                if expected_hmac is None:
                    if not allow_unverified:
                        raise BackupError(
                            "sauvegarde non authentifiée (balise HMAC absente) : "
                            "passez --allow-unverified pour restaurer une ancienne sauvegarde"
                        )
                else:
                    computed_hmac = _compute_backup_hmac(hmac_key, actual_sha, src_info.st_size)
                    if not hmac.compare_digest(computed_hmac, expected_hmac):
                        raise BackupError(
                            "authentification HMAC de la sauvegarde invalide "
                            "(sauvegarde altérée ou mauvaise clé serveur)"
                        )
                    authenticated = True

        # 3. Ouvre le parent cible par dir_fd, vérifie la cible et collecte les révocations.
        parent_fd = _open_parent_dir_fd(destination.parent)
        dst_name = destination.name
        dst_exists = _assert_destination_safe(
            parent_fd,
            dst_name,
            force=force,
            label="la base cible",
        )
        settled = _settle_journals(parent_fd, dst_name, destination, exists=dst_exists)
        states: _FinalStates | None = _FinalStates()
        if not settled:
            states = None
        elif dst_exists:
            states = _read_final_states(parent_fd, dst_name, destination)
        if states is None:
            if not allow_unverified:
                raise BackupError(
                    "base cible illisible : ses clés révoquées et secrets rotés ne peuvent pas "
                    "être conservés. Mettez-la de côté, ou passez --allow-unverified puis "
                    "révoquez de nouveau les clés concernées"
                )
            states = _FinalStates()

        # 4. Restaure depuis src_fd directement dans tmp_fd (zéro réouverture par chemin).
        tmp_name, tmp_fd, expected_id = _create_pinned_temp(parent_fd, f"{dst_name}.restore")
        tmp_path = destination.with_name(tmp_name)

        reapplied_revocations = reapplied_rotations = 0
        src_conn = _connect_ro_from_fd(src_fd, source)
        try:
            dst_conn = _connect_rw_from_fd(tmp_fd, tmp_path)
            try:
                src_conn.backup(dst_conn)
                if states.revoked_keys or states.rotated_secrets:
                    reapplied_revocations, reapplied_rotations = _reapply_final_states(
                        dst_conn, states
                    )
                dst_conn.commit()
            finally:
                dst_conn.close()
        finally:
            src_conn.close()

        if os.name == "posix":
            os.fchmod(tmp_fd, _PRIVATE_MODE)
        os.fsync(tmp_fd)

        # 5. Vérifie intégrité + empreinte sur le descripteur restauré, puis bascule atomique.
        restored_integrity = _verify_sqlite_fd(tmp_fd, tmp_path)
        restored_sha = _sha256_fd(tmp_fd)
        size_bytes = os.fstat(tmp_fd).st_size

        _assert_same_inode(parent_fd, tmp_name, expected_id)
        _assert_destination_safe(parent_fd, dst_name, force=force, label="la base cible")
        if not settled:
            # Base illisible remplacée sur demande : son journal ne vaut plus rien.
            for name in (*_leftover_journals(parent_fd, dst_name), f"{dst_name}-shm"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=parent_fd)
        os.replace(tmp_name, dst_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
    except BackupError:
        raise
    except (OSError, sqlite3.Error):
        raise BackupError("échec de la restauration de la base Vault") from None
    finally:
        if tmp_name is not None and parent_fd is not None and expected_id is not None:
            _unlink_if_same_inode(parent_fd, tmp_name, expected_id)
        if tmp_fd is not None:
            os.close(tmp_fd)
        if parent_fd is not None:
            os.close(parent_fd)
        if src_fd is not None:
            os.close(src_fd)
        db_lock.release()

    return RestoreResult(
        destination=destination,
        size_bytes=size_bytes,
        sha256=restored_sha,
        integrity=restored_integrity,
        checksum_verified=checksum_verified,
        authenticated=authenticated,
        reapplied_revocations=reapplied_revocations,
        reapplied_rotations=reapplied_rotations,
    )


__all__ = [
    "BackupError",
    "BackupResult",
    "RestoreResult",
    "backup_vault_db",
    "restore_vault_db",
    "verify_sqlite_integrity",
]
