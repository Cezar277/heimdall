"""Aide UX pour les digests publics, sans modifier le verdict du scanner (#298).

Ce module reconnaît uniquement des syntaxes non ambiguës pour enrichir le
message humain. Il ne décide jamais qu'une valeur est publique : le Finding
``high_entropy_hex`` et son code de sortie restent inchangés. Les métadonnées
conservées ne contiennent jamais la valeur candidate.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Literal

from heimdall.scanner.finding import validate_relative_path

PublicDigestKind = Literal["docker", "lockfile", "github_action"]

_LABELS: Final[dict[PublicDigestKind, str]] = {
    "docker": "digest Docker @sha256",
    "lockfile": "hash lockfile --hash=sha256",
    "github_action": "SHA GitHub Actions",
}
_HEX64: Final[str] = r"[0-9a-fA-F]{64}"
_SHA256_HEX_LEN: Final[int] = 64
_HEX40: Final[str] = r"[0-9a-fA-F]{40}"
_END: Final[str] = r"(?=$|[\"'\s,}])"

# Clé `image` YAML/TOML/JSON et référence OCI. Le délimiteur final refuse
# les digests tronqués ou prolongés par un caractère non syntaxique.
_IMAGE: Final[re.Pattern[str]] = re.compile(
    r"\bimage\b[\"']?\s*[:=]\s*[\"']?"
    r"[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:"
    rf"(?P<digest>{_HEX64}){_END}"
)
# Dockerfile, avec plateforme et suffixe de stage/commentaire éventuels.
_FROM: Final[re.Pattern[str]] = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)*\S+@sha256:"
    rf"(?P<digest>{_HEX64})(?=$|\s)"
)
_LOCKFILE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_-])--hash=sha256:"
    rf"(?P<digest>{_HEX64})(?=$|\s)"
)
_GITHUB_ACTION: Final[re.Pattern[str]] = re.compile(
    r"\buses\b[\"']?\s*:\s*[\"']?"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@"
    rf"(?P<digest>{_HEX40}){_END}"
)


@dataclass(frozen=True, slots=True)
class PublicDigestWarning:
    """Métadonnée non sensible d'un WARN ; aucun digest n'est stocké."""

    kind: PublicDigestKind
    file: str
    line: int
    snippet_hash: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in _LABELS:
            raise ValueError("type de digest public invalide")
        try:
            validate_relative_path(self.file)
        except ValueError:
            raise ValueError("chemin de digest public invalide") from None
        if type(self.line) is not int or self.line < 1:
            raise ValueError("numéro de ligne de digest public invalide")
        if self.snippet_hash is not None and (
            not isinstance(self.snippet_hash, str)
            or len(self.snippet_hash) != _SHA256_HEX_LEN
            or any(c not in "0123456789abcdef" for c in self.snippet_hash)
        ):
            raise ValueError("empreinte de digest public invalide")

    @property
    def label(self) -> str:
        """Libellé syntaxique sûr à afficher."""
        return _LABELS[self.kind]


def public_digest_kinds(line: str) -> dict[tuple[int, int], PublicDigestKind]:
    """Indexe les spans de digests reconnus dans ``line``, en une passe.

    Le résultat associe ``(début, fin)`` au type syntaxique. L'appelant ne
    retient un WARN que si ce span est exactement celui d'un finding
    ``high_entropy_hex`` non allowlisté. Les marqueurs rapides évitent tout
    travail regex sur les lignes sans syntaxe concernée.
    """
    kinds: dict[tuple[int, int], PublicDigestKind] = {}
    patterns: list[tuple[PublicDigestKind, re.Pattern[str]]] = []
    if "@sha256:" in line:
        patterns.extend((("docker", _IMAGE), ("docker", _FROM)))
    if "--hash=sha256:" in line:
        patterns.append(("lockfile", _LOCKFILE))
    if "uses" in line:
        patterns.append(("github_action", _GITHUB_ACTION))
    for kind, pattern in patterns:
        for match in pattern.finditer(line):
            kinds.setdefault(match.span("digest"), kind)
    return kinds


__all__ = ["PublicDigestKind", "PublicDigestWarning", "public_digest_kinds"]
