"""Fichier de référence (baseline) pour ignorer des secrets déjà connus.

Permet d'adopter Heimdall sur un dépôt existant sans être bloqué par les
détections historiques (qui doivent néanmoins être révoquées et traitées).

Sécurité (invariant 8) :
- Ne contient **aucune valeur secrète**, uniquement ``(file, type, snippet_hash)``.
- Ouverture sans suivi de lien symbolique (``O_NOFOLLOW``) et taille bornée.
- Schéma fermé ``heimdall.baseline.v1`` : toute corruption lève ``ScanError``.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from heimdall.scanner.errors import ScanError
from heimdall.scanner.finding import Finding, validate_relative_path
from heimdall.scanner.interface import _open_flags

BASELINE_SCHEMA: Final[str] = "heimdall.baseline.v1"
MAX_BASELINE_BYTES: Final[int] = 10 * 1024 * 1024
MAX_BASELINE_ENTRIES: Final[int] = 50_000
_HASH_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_TYPE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ERROR_MSG: Final[str] = "fichier de baseline invalide ou illisible"


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    """Identifiant stable (sans valeur ni numéro de ligne) d'un Finding connu."""

    file: str
    type: str
    snippet_hash: str

    def __post_init__(self) -> None:
        try:
            validate_relative_path(self.file)
        except ValueError:
            raise ScanError(_ERROR_MSG) from None
        if not isinstance(self.type, str) or _TYPE_RE.fullmatch(self.type) is None:
            raise ScanError(_ERROR_MSG)
        if not isinstance(self.snippet_hash, str) or _HASH_RE.fullmatch(self.snippet_hash) is None:
            raise ScanError(_ERROR_MSG)

    def key(self) -> tuple[str, str, str]:
        return (self.file, self.type, self.snippet_hash)

    def as_dict(self) -> dict[str, str]:
        return {
            "file": self.file,
            "type": self.type,
            "snippet_hash": self.snippet_hash,
        }


class Baseline:
    """Ensemble figé de Findings connus à écarter lors d'un scan."""

    __slots__ = ("_entries", "_keys")

    def __init__(self, entries: Iterable[BaselineEntry]) -> None:
        unique = {entry.key(): entry for entry in entries}
        if len(unique) > MAX_BASELINE_ENTRIES:
            raise ScanError(_ERROR_MSG)
        ordered = tuple(sorted(unique.values(), key=lambda item: item.key()))
        self._entries: tuple[BaselineEntry, ...] = ordered
        self._keys: frozenset[tuple[str, str, str]] = frozenset(unique)

    @property
    def entries(self) -> tuple[BaselineEntry, ...]:
        return self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def contains(self, finding: Finding) -> bool:
        return (finding.file, finding.type, finding.snippet_hash) in self._keys

    def filter_findings(
        self, findings: Iterable[Finding]
    ) -> tuple[tuple[Finding, ...], int]:
        kept: list[Finding] = []
        ignored = 0
        for finding in findings:
            if self.contains(finding):
                ignored += 1
            else:
                kept.append(finding)
        return tuple(kept), ignored

    def to_json(self) -> str:
        payload = {
            "schema": BASELINE_SCHEMA,
            "count": len(self._entries),
            "entries": [entry.as_dict() for entry in self._entries],
        }
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    @classmethod
    def from_findings(cls, findings: Iterable[Finding]) -> Baseline:
        return cls(
            BaselineEntry(
                file=finding.file,
                type=finding.type,
                snippet_hash=finding.snippet_hash,
            )
            for finding in findings
        )


def _parse_baseline_data(data: object) -> Baseline:
    if not isinstance(data, dict):
        raise ScanError(_ERROR_MSG)
    if set(data.keys()) != {"schema", "count", "entries"}:
        raise ScanError(_ERROR_MSG)
    if data.get("schema") != BASELINE_SCHEMA:
        raise ScanError(_ERROR_MSG)
    raw_entries = data.get("entries")
    raw_count = data.get("count")
    if (
        type(raw_count) is not int
        or not isinstance(raw_entries, list)
        or len(raw_entries) > MAX_BASELINE_ENTRIES
        or raw_count != len(raw_entries)
    ):
        raise ScanError(_ERROR_MSG)
    entries: list[BaselineEntry] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for item in raw_entries:
        if not isinstance(item, dict):
            raise ScanError(_ERROR_MSG)
        if set(item.keys()) != {"file", "type", "snippet_hash"}:
            raise ScanError(_ERROR_MSG)
        entry = BaselineEntry(
            file=item["file"],
            type=item["type"],
            snippet_hash=item["snippet_hash"],
        )
        if entry.key() in seen_keys:
            raise ScanError(_ERROR_MSG)
        seen_keys.add(entry.key())
        entries.append(entry)
    return Baseline(entries)


def load_baseline_bytes(raw: bytes) -> Baseline:
    """Parse et valide un document baseline déjà lu en mémoire (anti-TOCTOU)."""
    if len(raw) > MAX_BASELINE_BYTES:
        raise ScanError(_ERROR_MSG)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ScanError(_ERROR_MSG) from None
    return _parse_baseline_data(data)


def load_baseline(path: str | Path) -> Baseline:
    """Charge et valide un fichier de baseline (fail-closed, sans symlink)."""
    try:
        target = Path(path)
        descriptor = os.open(target, _open_flags() | getattr(os, "O_NONBLOCK", 0))
    except (OSError, TypeError, ValueError):
        raise ScanError(_ERROR_MSG) from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BASELINE_BYTES:
            raise ScanError(_ERROR_MSG)
        chunks: list[bytes] = []
        remaining = info.st_size + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) != info.st_size:
            raise ScanError(_ERROR_MSG)
    except OSError:
        raise ScanError(_ERROR_MSG) from None
    finally:
        os.close(descriptor)

    return load_baseline_bytes(raw)


def write_baseline(path: str | Path, findings: Iterable[Finding]) -> Baseline:
    """Écrit atomiquement un fichier de baseline (sans aucune valeur secrète)."""
    baseline = Baseline.from_findings(findings)
    try:
        target = Path(path)
        if target.is_symlink():
            raise ScanError(_ERROR_MSG)
        parent = target.parent
        parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        if os.path.lexists(tmp):
            raise ScanError(_ERROR_MSG)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(baseline.to_json())
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, target)
    except ScanError:
        raise
    except (OSError, TypeError, ValueError):
        raise ScanError(_ERROR_MSG) from None
    return baseline


__all__ = [
    "BASELINE_SCHEMA",
    "Baseline",
    "BaselineEntry",
    "load_baseline",
    "load_baseline_bytes",
    "write_baseline",
]
