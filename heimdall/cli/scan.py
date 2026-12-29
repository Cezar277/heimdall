"""Scan de la CLI ``heimdall scan`` (#29).

Ce module porte la **logique** du scan ; ``heimdall/cli/main.py`` ne fait que
traduire le résultat en code de sortie et en affichage. Il n'écrit **rien
dans le dépôt scanné** : un scan est une lecture, jamais une remédiation
(celle-ci arrive avec #32, et seulement après validation humaine Y/N/E). La
seule écriture possible est la clé d'empreinte locale, hors dépôt
(``$XDG_DATA_HOME/heimdall/snippet-hmac.key``, créée en 0600 au premier
run) ; son indisponibilité est une erreur d'outillage (code 2), jamais un
verdict propre.

Deux périmètres, un seul verdict :

- ``working-tree`` (par défaut) : l'arbre de travail, en mode tolérant —
  la base VCS et les entrées **non suivies** qu'un ``.gitignore`` du dépôt
  déclare ignorées sont écartées ; ``vendor/``, ``third_party/``, les
  lockfiles et les fichiers de contrôle sont parcourus dès qu'ils sont
  suivis ou non ignorés, parce qu'un secret y est un secret ;
- ``staged`` (``--staged``) : les blobs **ajoutés ou modifiés** dans l'index
  git, lus blob par blob, **sans aucune exclusion de chemin**. C'est ce que
  le commit va contenir, donc ce que le hook et la CI doivent juger.

Invariant 8 : **aucun secret n'est jamais affiché**. Un ``Finding`` ne porte
qu'une empreinte HMAC-SHA-256 et une entropie ; la sortie de la CLI ne fait
que relire ces champs. Les messages d'erreur sont **statiques** : ni le
chemin fourni, ni le contenu analysé ne sont reflétés.

Invariant fail-closed (REQ-SEC-07) : une entrée non analysable (racine
absente, blob illisible, index en conflit, fichier modifié pendant la
lecture) est une **erreur** — code 2 — jamais un verdict « propre ». Un
résultat partiel n'est jamais présenté comme complet.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal

from heimdall.mcp.errors import ToolFailure
from heimdall.mcp.gitdiff import GIT_TIMEOUT_SECONDS, GitAccess, StagedChange
from heimdall.scanner.allowlist import (
    MAX_CONFIG_BYTES,
    Allowlist,
    AllowlistTrace,
    load_allowlist,
    parse_allowlist_bytes,
)
from heimdall.scanner.baseline import (
    MAX_BASELINE_BYTES,
    Baseline,
    load_baseline,
    load_baseline_bytes,
)
from heimdall.scanner.detect import MAX_FILE_BYTES
from heimdall.scanner.detect import Scanner as TreeScanner
from heimdall.scanner.errors import ScanError
from heimdall.scanner.exclusions import decode_text
from heimdall.scanner.finding import Finding
from heimdall.scanner.hashing import SnippetHasher
from heimdall.scanner.interface import FileTarget, _open_flags, _resolve_root
from heimdall.scanner.interface import Scanner as TargetScanner
from heimdall.scanner.parallel import MAX_JOBS, default_jobs
from heimdall.scanner.policy import (
    ScanSkip,
    prepare_binary,
    prepare_text,
    signatures_only,
    skip_file,
)
from heimdall.scanner.public_digests import PublicDigestWarning
from heimdall.scanner.signature_engine import SignatureEngine

#: Codes de sortie (invariant 11, REQ-SEC-07).
#: 0 = aucun secret détecté, 1 = secrets détectés, 2 = erreur d'outillage.
EXIT_CLEAN: Final[int] = 0
EXIT_FINDINGS: Final[int] = 1
EXIT_ERROR: Final[int] = 2

#: Périmètres contractuels du scan (contrat de sortie JSON, `scope`).
Scope = Literal["working-tree", "staged", "diff"]

#: Périmètre « arbre de travail ».
SCOPE_TREE: Final[Scope] = "working-tree"
#: Périmètre « index git ».
SCOPE_STAGED: Final[Scope] = "staged"
#: Périmètre « plage de commits » (#278) : base..HEAD.
SCOPE_DIFF: Final[Scope] = "diff"

#: Version du contrat de sortie JSON (``--json``).
JSON_SCHEMA: Final[str] = "heimdall.scan.v1"
#: URI de schéma SARIF 2.1.0 (onglet Security de GitHub Code Scanning).
SARIF_SCHEMA_URI: Final[str] = (
    "https://json.schemastore.org/sarif-2.1.0.json"
)

#: Plafond du nombre de blobs indexés analysés en une passe. Au-delà, le
#: scan est **refusé** (code 2) : un résultat tronqué ne vaut pas verdict
#: propre.
MAX_STAGED_FILES: Final[int] = 1000
#: Limites de parcours, y compris les changements dédupliqués.
MAX_DIFF_COMMITS: Final[int] = 1000
#: Taille maximale d'un objet commit ; au-delà, le scan échoue (fail-closed).
MAX_COMMIT_BYTES: Final[int] = 1024 * 1024
#: Emplacement affiché pour un secret trouvé dans un message de commit. Git ne
#: peut suivre aucun fichier sous ``.git`` : pas de collision possible.
COMMIT_MESSAGE_PATH: Final[str] = ".git/COMMIT_EDITMSG"
TAG_MESSAGE_PATH: Final[str] = ".git/TAG_EDITMSG"
#: `<ref locale> <objet local> <ref distante> <objet distant>` (githooks(5)).
_PUSH_FIELDS: Final[int] = 4
MAX_DIFF_CHANGES: Final[int] = 10_000
#: Plafond du volume total de blobs indexés lus (octets).
MAX_STAGED_BYTES: Final[int] = 32 * 1024 * 1024
#: Plafond du nombre de Findings rendus en une passe `--staged`. Les bornes
#: d'entrée ne suffisent pas : un millier de blobs denses en candidats
#: ferait gonfler la liste et le tri final. Au-delà, refus (code 2), jamais
#: un rapport tronqué présenté comme complet (même valeur que le mode arbre).
MAX_STAGED_FINDINGS: Final[int] = 10_000
#: Deadline globale d'une passe `--staged`, en secondes. Les bornes de volume
#: ne bornent pas le nombre d'appels `git cat-file` (deux par blob, 2 000 au
#: plus) ni leur durée cumulée : un index adverse ferait durer la CI sans
#: verdict. Au-delà, refus (code 2). Chaque appel git garde son timeout
#: unitaire (30 s) ; la deadline empêche d'en lancer de nouveaux.
MAX_STAGED_SECONDS: Final[float] = 120.0
#: Deadline globale du mode arbre, en secondes. Les plafonds de volume
#: (50 000 fichiers, 256 Mio) ne bornent pas le temps de regex + HMAC : un
#: dépôt adverse de petits fichiers pourrait faire durer la CI sans verdict.
#: Au-delà, refus (code 2), vérifié entre chaque fichier et avant le rendu.
MAX_TREE_SECONDS: Final[float] = 120.0

#: Messages d'erreur **statiques** (invariant 8 : aucune entrée reflétée).
_MSG_NOT_A_REPO: Final[str] = "scan impossible : entrée non analysable"
_MSG_TOO_MANY_FILES: Final[str] = "scan impossible : entrée non analysable"
_MSG_TOO_LARGE: Final[str] = "scan impossible : entrée non analysable"
_MSG_TOO_MANY_FINDINGS: Final[str] = "scan impossible : entrée non analysable"
_MSG_BLOB_CHANGED: Final[str] = "scan impossible : entrée non analysable"
_MSG_INDEX_CHANGED: Final[str] = "scan impossible : entrée non analysable"
_MSG_ROOT_CHANGED: Final[str] = "scan impossible : entrée non analysable"
_MSG_TIMEOUT: Final[str] = "scan impossible : entrée non analysable"
_MSG_INVALID_SCOPE: Final[str] = "scan impossible : entrée non analysable"
#: Mode CI strict : un arbre réduit à ses exclusions (base VCS ou entrées
#: `.gitignore`) n'a lu aucun contenu. Le code 2 évite qu'une automatisation
#: ne confonde « propre » et « non parcouru ».
_MSG_NO_CONTENT_READ: Final[str] = "scan impossible : entrée non analysable"

#: Journal de diagnostic (niveau debug uniquement) : les causes de refus de
#: la garde anti auto-attestation y sont distinguées par des libellés
#: statiques (aucune entrée ni secret reflété, invariant 8).
logger = logging.getLogger("heimdall.cli.scan")

#: Libellés du périmètre, affichés à l'humain.
_SCOPE_LABELS: Final[dict[Scope, str]] = {
    SCOPE_TREE: "arbre de travail (base VCS et entrées .gitignore non suivies écartées)",
    SCOPE_STAGED: "index git (blobs ajoutés ou modifiés, aucune exclusion de chemin)",
    SCOPE_DIFF: "plage de commits (base..HEAD, blobs ajoutés ou modifiés)",
}

#: Rappel du contrat de codes de sortie, affiché à l'humain.
_CODES_LINE: Final[str] = (
    "Codes de sortie : 0 = aucun secret, 1 = secrets détectés, 2 = erreur d'outillage."
)

#: Longueur de l'empreinte affichée à l'humain (le reste est dans le JSON).
_HASH_PREFIX: Final[int] = 12

#: Catégories Unicode jamais affichées brutes à l'humain : contrôles (Cc),
#: caractères de format (Cf : marques directionnelles U+202A-E, U+2066-9,
#: U+200E-F, espaces de largeur nulle U+200B-D, U+FEFF…), séparateurs de
#: ligne et de paragraphe (Zl, Zp).
_ESCAPED_CATEGORIES: Final[frozenset[str]] = frozenset({"Cc", "Cf", "Zl", "Zp"})


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Le résultat d'un scan : un périmètre, des Findings et traces d'allowlist.

    Les Findings ne contiennent aucun secret (contrat #14) : les reporter
    tels quels, y compris dans le JSON, ne fuit rien.
    Les traces d'allowlist (#24) ne portent que : règle, fichier, ligne.
    """

    scope: Scope
    findings: tuple[Finding, ...]
    traces: tuple[AllowlistTrace, ...] = ()
    #: Aide UX interne (#298), jamais sérialisée dans le contrat JSON v1.
    public_digest_warnings: tuple[PublicDigestWarning, ...] = ()
    config_hash: str | None = None
    vcs_ignored: int = 0
    git_ignored: int = 0
    #: Nombre de fichiers/blobs effectivement analysés, pour le résumé
    #: ``--ci`` sur stderr. Ce champ n'est **pas** sérialisé dans le JSON
    #: (contrat v1 inchangé) : il rend seulement observable une plage vide
    #: (``--diff HEAD``) ou un périmètre sans contenu.
    scanned_files: int | None = None
    skipped: tuple[ScanSkip, ...] = ()
    finding_commits: tuple[str, ...] = ()
    #: Nombre de findings écartés par ``--baseline`` (distinct de ``ignored_count``
    #: qui reste strictement dédié à l'allowlist). Sérialisé en JSON uniquement
    #: lorsqu'il est non nul pour préserver les clés exactes sans baseline, et
    #: toujours exposé en SARIF dans ``runs[0].properties``.
    baseline_ignored: int = 0

    @property
    def complete(self) -> bool:
        return not self.skipped

    def __post_init__(self) -> None:
        # Garde runtime pour les appelants non typés : le `Literal` protège
        # mypy, cette vérification protège l'exécution (jamais de `KeyError`
        # ni de `TypeError` hors contrat dans `render_text`).
        if not isinstance(self.scope, str) or self.scope not in _SCOPE_LABELS:
            raise ScanError(_MSG_INVALID_SCOPE)
        if type(self.vcs_ignored) is not int or self.vcs_ignored < 0:
            raise ScanError(_MSG_INVALID_SCOPE)
        if type(self.git_ignored) is not int or self.git_ignored < 0:
            raise ScanError(_MSG_INVALID_SCOPE)
        if type(self.baseline_ignored) is not int or self.baseline_ignored < 0:
            raise ScanError(_MSG_INVALID_SCOPE)
        if any(
            not isinstance(item, PublicDigestWarning) for item in self.public_digest_warnings
        ):
            raise ScanError(_MSG_INVALID_SCOPE)
        if self.scanned_files is not None and (
            type(self.scanned_files) is not int or self.scanned_files < 0
        ):
            raise ScanError(_MSG_INVALID_SCOPE)
        if self.scope != SCOPE_DIFF and self.finding_commits:
            raise ScanError(_MSG_INVALID_SCOPE)
        if self.scope == SCOPE_DIFF:
            if len(self.finding_commits) != len(self.findings) or any(
                not isinstance(commit, str)
                or re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit) is None
                for commit in self.finding_commits
            ):
                raise ScanError(_MSG_INVALID_SCOPE)

    @property
    def ignored_count(self) -> int:
        """Nombre de findings ignorés par l'allowlist déterministe (#24)."""
        return len(self.traces)


def collect(  # noqa: PLR0912, PLR0913 - explicit scan options
    root: Path,
    *,
    staged: bool,
    diff: str | None = None,
    pushed: str | None = None,
    config: str | Path | None = None,
    allowlist: Allowlist | None = None,
    ci: bool = False,
    max_file_bytes: int | None = None,
    skipped_files: list[str] | None = None,
    respect_gitignore: bool = True,
    strict: bool = True,
    jobs: int | None = None,
) -> ScanReport:
    """Analyse ``root`` et rend ses Findings et traces d'allowlist (#24).

    Les exclusions de contenu prévues sont rendues dans ScanReport.skipped
    (#229) avec strict=False, ou refusées par défaut. Les erreurs de lecture restent
    des ScanError, transformées en code 2 par l'appelant.

    ``max_file_bytes`` et ``skipped_files`` sont réservés au mode arbre.
    Les fournir avec ``staged=True`` lève ``ScanError`` avant tout accès Git.

    ``respect_gitignore`` (défaut ``True``) est la politique d'exclusion du
    mode arbre : ``False`` restaure un parcours intégral (``--no-gitignore``).
    Une valeur non booléenne est refusée (``ScanError``) au lieu d'activer ou
    de désactiver l'exclusion par accident. L'option est sans effet avec
    ``staged=True`` et avec ``diff`` : ces périmètres ne consultent jamais
    ``.gitignore``.

    ``diff`` (#37) active le périmètre différentiel ``base...HEAD`` (trois
    points = depuis l'ancêtre commun). Il exige ``ci=True``, est incompa-
    tible avec ``staged=True`` et avec les options réservées à l'arbre
    (``max_file_bytes``, ``skipped_files``). La référence est validée puis
    résolue en SHA avant tout appel git ; un clone superficiel sans ancêtre
    commun est une erreur d'outillage (code 2), jamais un verdict propre.

    ``jobs`` : processus d'analyse du mode arbre (#330), choisi selon la
    machine si ``None``. Il ne change jamais le résultat.

    ``pushed`` est l'entrée standard d'un hook ``pre-push`` : les commits et
    tags envoyés, absents de tout distant connu, sont analysés avec
    l'allowlist du dépôt, sous les mêmes gardes que ``staged``.

    **Auto-attestation (CWE-345)** : si ``allowlist`` est fourni (API), la
    garde anti auto-attestation est contournée. Le seul usage légitime dans
    les chemins CLI/hook est ``Allowlist.empty()`` via ``--no-allowlist``.
    Pour tout autre ``Allowlist`` injecté, **l'appelant assume** que celui-ci
    ne provient pas du dépôt scanné et ne doit pas permettre l'auto-attestation
    de ``heimdall.toml`` interne. En cas de doute, ne pas injecter
    d'allowlist non-vide ou utiliser ``config`` externe / ``--no-allowlist``.
    """
    if type(strict) is not bool:
        raise ScanError("politique de contenu invalide")
    if diff is not None:
        if staged:
            raise ScanError("périmètres incompatibles")
        if not isinstance(diff, str) or not diff:
            raise ScanError("référence de diff invalide")
        if not ci:
            raise ScanError("le mode diff exige --ci")
        if max_file_bytes is not None or skipped_files is not None:
            raise ScanError("limite de fichier invalide")
    if pushed is not None and (staged or diff is not None or ci):
        raise ScanError("périmètres incompatibles")
    if staged and (max_file_bytes is not None or skipped_files is not None):
        raise ScanError("limite de fichier invalide")
    if max_file_bytes is not None and (
        type(max_file_bytes) is not int or not 1 <= max_file_bytes <= MAX_FILE_BYTES
    ):
        raise ScanError("limite de fichier invalide")
    if not isinstance(respect_gitignore, bool):
        raise ScanError("politique d'exclusions Git invalide")
    if jobs is not None and (type(jobs) is not int or not 1 <= jobs <= MAX_JOBS):
        raise ScanError("nombre de processus invalide")
    try:
        if diff is not None:
            return _collect_diff(
                root, base=diff, config=config, custom_allowlist=allowlist, strict=strict
            )
        if pushed is not None:
            return _collect_pushed(
                root, pushed=pushed, config=config, custom_allowlist=allowlist, strict=strict
            )
        if staged:
            return _collect_staged(
                root, config=config, custom_allowlist=allowlist, ci=ci, strict=strict
            )
        return _collect_tree(
            root,
            config=config,
            custom_allowlist=allowlist,
            ci=ci,
            max_file_bytes=max_file_bytes,
            skipped_files=skipped_files,
            respect_gitignore=respect_gitignore,
            strict=strict,
            jobs=jobs,
        )
    except ToolFailure:
        raise ScanError(_MSG_NOT_A_REPO) from None


def _verify_root_unchanged(access: GitAccess, root: Path) -> None:
    """Refuse si la racine a été échangée pendant le scan (TOCTOU).

    `access` fige la racine résolue ET son identité à l'entrée ; une
    reconstruction fraîche refait la garde unique (refus symlink compris).
    Toute différence — chemin résolu différent, identité (`st_dev`,
    `st_ino`, `st_ctime_ns`) différente — refuse le verdict : un dossier
    remplacé par un autre au même chemin a le même résolu mais pas la même
    identité, même quand le système lui recycle l'inode. Pur `lstat`/`stat`,
    aucun `git`.
    """
    try:
        current = GitAccess(root)
    except ToolFailure:
        raise ScanError(_MSG_ROOT_CHANGED) from None
    if current.root != access.root or current.root_id != access.root_id:
        raise ScanError(_MSG_ROOT_CHANGED)


def _read_worktree_file(path: Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> bytes | None:
    """Lit un fichier du worktree via la garde unique, sans suivre de lien.

    Retourne ``None`` au moindre doute : chemin non résoluble, lien
    symbolique, non-régulier, trop gros ou lecture incomplète. La taille est
    bornée par :data:`MAX_CONFIG_BYTES` pour la config ; le cold start peut
    demander au plus :data:`MAX_FILE_BYTES` pour un contexte candidat.
    """
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FILE_BYTES:
        return None
    try:
        resolved = _resolve_root(path)
        # O_NONBLOCK évite qu'un FIFO placé à la place du fichier ne bloque
        # l'ouverture ; le fstat ci-dessous refuse ensuite tout non-régulier.
        descriptor = os.open(resolved, _open_flags() | getattr(os, "O_NONBLOCK", 0))
    except (ScanError, OSError):
        return None
    # Le `try` interne calcule le résultat, le `finally` ferme toujours le
    # descripteur, et le `except` externe convertit toute `OSError` (lecture
    # comme `os.close` en échec — EBADF/EINTR sur FS adverse) en `None`
    # fail-closed : jamais d'`OSError` brute vers l'appelant.
    try:
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
                return None
            expected = metadata.st_size
            chunks: list[bytes] = []
            remaining = expected + 1  # un octet de plus détecte une croissance
            while remaining > 0:
                chunk = os.read(descriptor, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            # Refuser aussi une réécriture de même taille pendant la lecture.
            final = os.fstat(descriptor)
            if (
                len(content) != expected
                or final.st_size != metadata.st_size
                or final.st_mtime_ns != metadata.st_mtime_ns
            ):
                return None
            return content
        finally:
            os.close(descriptor)
    except OSError:
        return None


def _is_worktree_file_clean_and_tracked(
    access: GitAccess,
    rel_path: str,
    *,
    timeout: float,
) -> bytes | None:
    """Vérifie que le fichier du worktree est suivi dans l'index et non modifié (CWE-345).

    Retourne le contenu vérifié (``bytes``) si et seulement si :
    1. Le fichier existe, est un fichier ordinaire et est lisible dans l'arbre
       de travail (ouverture `O_NOFOLLOW` via la garde unique) ;
    2. Le fichier est présent dans l'index Git au stage 0, en mode fichier
       ordinaire (git plumbing `ls-files -s`, donc index v2/v3/v4, worktrees
       et sous-modules couverts sans parseur DIRC maison) ;
    3. L'empreinte de blob Git du contenu du worktree correspond exactement à
       l'index (SHA-1 ou SHA-256).

    Le contenu est rendu pour que l'appelant parse exactement les octets
    vérifiés, sans relire le fichier (fenêtre TOCTOU éliminée). En cas de
    doute (erreur I/O, index symlinké, format non reconnu, dirty/untracked,
    sous-module), retourne ``None`` : l'appelant refuse le scan. Chaque
    cause de refus est journalisée en debug avec un libellé statique
    (distinguer un `None` légitime d'une panne, sans rien refléter).
    """
    content = _read_worktree_file(access.root / rel_path)
    if content is None:
        logger.debug("refus anti auto-attestation : lecture worktree impossible (CWE-345)")
        return None
    try:
        entry = access.index_entry(rel_path, timeout=timeout)
    except ToolFailure:
        # Index illisible (symlinké, git en échec) : panne d'outillage,
        # fail-closed comme un untracked, mais journalisée distinctement.
        logger.debug("refus anti auto-attestation : lecture index impossible (CWE-345)")
        return None
    except Exception:
        logger.debug("refus anti auto-attestation : entrée index inattendue (CWE-345)")
        return None
    if entry is None:
        logger.debug("refus anti auto-attestation : configuration non suivie (CWE-345)")
        return None
    verified: bytes | None
    try:
        _, index_sha = entry
        blob_sha1 = hashlib.sha1(
            f"blob {len(content)}\0".encode("ascii") + content,
            usedforsecurity=False,
        ).hexdigest()
        blob_sha256 = hashlib.sha256(f"blob {len(content)}\0".encode("ascii") + content).hexdigest()
        verified = content if index_sha in (blob_sha1, blob_sha256) else None
        if verified is None:
            logger.debug("refus anti auto-attestation : configuration divergente (CWE-345)")
    except Exception:
        logger.debug("refus anti auto-attestation : empreinte incalculable (CWE-345)")
        verified = None
    return verified


@dataclass(frozen=True, slots=True)
class _VerifiedConfig:
    """Contenu de configuration vérifié contre l'index (CWE-345)."""

    path: str
    content: bytes


def _default_config_present(root: Path) -> bool:
    """Vrai si `heimdall.toml` existe à la racine du dépôt.

    `exists()` lève `OSError` sur un répertoire illisible (panne
    d'outillage) : c'est un `ScanError` statique (code 2, invariant 11),
    pas une absence silencieuse — comme `load_allowlist` le fait déjà.
    """
    try:
        return (root / "heimdall.toml").exists()
    except OSError:
        raise ScanError(_MSG_NOT_A_REPO) from None


def _guard_anti_self_attestation(  # noqa: PLR0912, PLR0913
    access: GitAccess,
    *,
    ci: bool,
    config: str | Path | None,
    custom_allowlist: Allowlist | None,
    staged_changes: Sequence[object],
    timeout: float,
    is_staged_scan: bool = False,
) -> _VerifiedConfig | None:
    """Protection anti auto-attestation (CWE-345).

    1. En mode CI, la configuration du dépôt scanné ne peut JAMAIS s'auto-attester :
       - si --config est passé, il DOIT être situé hors du dépôt scanné.
       - si aucun --config n'est passé et que heimdall.toml existe dans le dépôt,
         refuser en code 2 (exiger --config externe ou --no-allowlist).
    2. En mode hors CI :
       - si la configuration (heimdall.toml ou --config interne) est modifiée/ajoutée
         dans l'index (staged_changes), refuser en code 2.
       - en mode --staged, si la configuration du worktree est modifiée (dirty) ou
         non suivie (untracked) par rapport à l'index, refuser en code 2 (fail-closed).
         Le contenu vérifié est rendu pour être parsé sans relecture.
       - en mode arbre local, la propreté du worktree n'est PAS vérifiée
         (seule une configuration stagée est refusée) : ce périmètre est
         indicatif, seuls --ci et --staged sont opposables.
    3. Un `--config` explicite peut vivre hors du dépôt scanné, y compris hors
       CI : c'est un choix opérateur (disponibilité), équivalent au cas CI.
       La garde unique `_resolve_root` + `O_NOFOLLOW`, le plafond de taille et
       le contrat fermé s'appliquent dans les deux cas ; le contenu ne peut
       pas rendre l'allowlist aveugle (motifs universels refusés).

    Remarque (CWE-345) : si `custom_allowlist` est injecté (API), cette garde
    est **contournée par conception**. Le chemin CLI ne l'utilise qu'avec
    `Allowlist.empty()` via `--no-allowlist`. Tout autre injecteur assume la
    provenance hors dépôt et la responsabilité de l'absence d'auto-attestation.
    """
    if custom_allowlist is not None:
        return None

    root = access.root
    rel_cfg: str | None = None
    if config is not None:
        # `Path()` lève `ValueError` sur un octet NUL : fail-closed en
        # `ScanError` statique (contrat unique, invariant 11), comme
        # `_resolve_root` ci-dessous. Le texte est volontairement le message
        # générique (aucune entrée reflétée, invariant 8).
        try:
            cfg_path = Path(config)
        except (OSError, RuntimeError, ValueError, TypeError):
            raise ScanError(_MSG_NOT_A_REPO) from None
        if not cfg_path.is_absolute():
            cfg_path = root / cfg_path
        resolved_cfg = _resolve_root(cfg_path)
        if resolved_cfg.is_relative_to(root):
            rel_cfg = resolved_cfg.relative_to(root).as_posix()
    elif _default_config_present(root):
        rel_cfg = "heimdall.toml"

    if ci:
        if rel_cfg is not None:
            if config is None:
                raise ScanError(
                    "auto-attestation refusée : en mode --ci, l'allowlist du dépôt exige "
                    "--config externe ou --no-allowlist (CWE-345)"
                )
            raise ScanError(
                "auto-attestation refusée : en mode --ci, la configuration ne peut pas "
                "provenir du dépôt scanné (CWE-345)"
            )
        return None

    if rel_cfg is not None:
        # Comparaison stricte sur le chemin normalisé : un `subdir/heimdall.toml`
        # stagé n'est PAS la config chargée (`rel_cfg == "heimdall.toml"`) et ne
        # doit pas bloquer le scan (disponibilité). Idem pour `--config`
        # interne (`subdir/custom.toml` vs `other/subdir/custom.toml`).
        # Les deux côtés sont déjà normalisés (relatif au dépôt, `/`).
        is_cfg_staged = any(getattr(change, "path", None) == rel_cfg for change in staged_changes)
        if is_cfg_staged:
            # Message strictement statique : `rel_cfg` (entrée opérateur
            # normalisée) n'est jamais reflété (invariant 8). En CLI le
            # libellé est de toute façon masqué par le message générique.
            raise ScanError("auto-attestation refusée : configuration stagée (CWE-345)")
        if is_staged_scan:
            content = _is_worktree_file_clean_and_tracked(
                access,
                rel_cfg,
                timeout=timeout,
            )
            if content is None:
                raise ScanError(
                    "auto-attestation refusée : configuration du worktree non propre "
                    "ou non suivie en mode --staged (CWE-345)"
                )
            return _VerifiedConfig(path=rel_cfg, content=content)
    return None


def _load_allowlist_verified(
    access: GitAccess,
    verified: _VerifiedConfig,
) -> Allowlist:
    """Parse le contenu déjà vérifié, puis re-contrôle le fichier (CWE-345).

    Le parseur ne relit jamais la configuration : il consomme les octets
    validés contre l'index par la garde. Un second contrôle détecte une
    substitution concurrente entre la garde et le parsing et refuse en code 2.
    """
    allowlist = parse_allowlist_bytes(verified.content)
    current = _read_worktree_file(access.root / verified.path)
    if current is None or current != verified.content:
        # Message strictement statique : `verified.path` (entrée opérateur)
        # n'est jamais reflété (invariant 8), comme pour la garde ci-dessus.
        raise ScanError(
            "auto-attestation refusée : configuration modifiée pendant le chargement (CWE-345)"
        )
    return allowlist


def _collect_tree(  # noqa: PLR0913 - explicit scan options
    root: Path,
    *,
    config: str | Path | None = None,
    custom_allowlist: Allowlist | None = None,
    ci: bool = False,
    max_file_bytes: int | None = None,
    skipped_files: list[str] | None = None,
    respect_gitignore: bool = True,
    strict: bool = True,
    jobs: int | None = None,
) -> ScanReport:
    """Scanne l'arbre de travail, en mode strict (#29) avec allowlist (#24).

    ``strict=True`` ne change plus le périmètre : seule la base VCS est
    écartée (comptée dans :attr:`ScanReport.vcs_ignored`) ; ``vendor/``, les
    lockfiles et les fichiers de contrôle sont parcourus. Un secret y est un
    secret. Un fichier binaire connu est refusé (``ScanError``, code 2),
    comme en ``--staged`` : aucun contenu n'est sauté en silence.

    ``respect_gitignore`` (défaut ``True``) ajoute une exclusion **sûre** :
    les entrées non suivies qu'un ``.gitignore`` du dépôt déclare ignorées
    sont écartées et comptées dans :attr:`ScanReport.git_ignored`. Un
    fichier **suivi** reste toujours scanné (``git add -f``), donc aucun nom
    ni motif ne peut cacher un secret qui peut partir dans un commit. Une
    panne de Git désactive l'exclusion et parcourt tout l'arbre (le scanner
    lit plus, jamais moins). ``False`` restaure un parcours intégral.

    Un arbre vide (seule la base VCS existe) reste un verdict 0 en local : il
    est réellement vide, pas illisible. En revanche, le mode **``--ci``** est
    strict : dès qu'une exclusion a été appliquée **sans aucun contenu lu**
    (``vcs_ignored > 0`` ou ``git_ignored > 0``, et ``files_scanned == 0``),
    le scan est refusé (``ScanError``, code 2) — une automatisation qui ne
    lit que le code de sortie ne doit jamais confondre « propre » et « non
    parcouru ». ``--staged`` reste le périmètre opposable pour le contenu
    indexé.

    L'allowlist déterministe (#24) écarte les cas évidents (example,
    changeme, dummy, fixtures de test) et produit une trace pour chaque rejet.

    Le périmètre contractuel est la **racine d'un dépôt git** : hors dépôt
    (répertoire quelconque, fichier isolé), pas de verdict « propre » mais
    une erreur — une CI mal configurée (mauvais chemin) doit échouer loud,
    pas rendre 0 en silence. Le scan de fichier isolé reste possible en
    bibliothèque (`Scanner`, #22), hors contrat hook/CI.
    """
    if not isinstance(respect_gitignore, bool):
        raise ScanError("politique d'exclusions Git invalide")
    deadline = time.monotonic() + MAX_TREE_SECONDS
    access = GitAccess(root)
    if not access.is_repository(timeout=_call_timeout(deadline)):
        raise ScanError(_MSG_NOT_A_REPO)

    staged_changes = access.staged_changes(timeout=_call_timeout(deadline))
    verified = _guard_anti_self_attestation(
        access,
        ci=ci,
        config=config,
        custom_allowlist=custom_allowlist,
        staged_changes=staged_changes,
        timeout=_call_timeout(deadline),
        is_staged_scan=False,
    )

    allowlist = (
        custom_allowlist
        if custom_allowlist is not None
        else (
            _load_allowlist_verified(access, verified)
            if verified is not None
            else load_allowlist(
                access.root,
                config_file=config,
                allow_external=ci or config is not None,
            )
        )
    )
    scanner = TreeScanner(
        access.root,
        strict=strict,
        allowlist=allowlist,
        max_file_bytes=max_file_bytes,
        skipped_files=skipped_files,
        respect_gitignore=respect_gitignore,
        jobs=default_jobs() if jobs is None else jobs,
    )
    skipped_before = len(skipped_files) if skipped_files is not None else 0
    findings = scanner.scan(deadline=deadline)
    skipped_now = len(skipped_files) - skipped_before if skipped_files is not None else 0
    if (
        ci
        and (scanner.vcs_ignored > 0 or scanner.git_ignored > 0)
        and scanner.files_scanned == 0
        and skipped_now == 0
        and not scanner.skipped
    ):
        # Aucun contenu n'a été lu : le seul périmètre observé est une base
        # VCS ou des entrées `.gitignore` élaguées. En CI stricte, un code 0
        # serait indistinguable d'un dépôt propre pour une automatisation qui
        # ne lit que la sortie. Le cold start rend explicitement les fichiers
        # trop volumineux dans un rapport incomplet (code 2) : ce cas n'est
        # pas un arbre réduit à ses seules exclusions.
        logger.debug("refus --ci : arbre réduit à ses exclusions (aucun contenu lu)")
        raise ScanError(_MSG_NO_CONTENT_READ)
    _call_timeout(deadline)
    _verify_root_unchanged(access, root)
    traces = scanner.traces
    return ScanReport(
        scope=SCOPE_TREE,
        findings=tuple(findings),
        traces=tuple(traces),
        public_digest_warnings=scanner.public_digest_warnings,
        config_hash=allowlist.sha256,
        vcs_ignored=scanner.vcs_ignored,
        git_ignored=scanner.git_ignored,
        scanned_files=scanner.files_scanned,
        skipped=scanner.skipped,
    )


def _call_timeout(deadline: float) -> float:
    """Timeout à passer au prochain appel git, borné par la deadline globale.

    Le restant de deadline est propagé comme ``timeout``, mais jamais au-delà
    du timeout unitaire : un git bloqué ne peut donc dépasser ni les 30 s
    unitaires ni la deadline (le prochain contrôle refuse). Deadline expirée
    → ``ScanError`` avant de lancer l'appel.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanError(_MSG_TIMEOUT)
    return min(remaining, GIT_TIMEOUT_SECONDS)


def _check_skip_budget(skipped: Sequence[ScanSkip]) -> None:
    if len(skipped) > MAX_STAGED_FINDINGS:
        raise ScanError(_MSG_TOO_MANY_FINDINGS)


def _scan_blob(  # noqa: PLR0913 - accès, bornes et politique de contenu explicites
    access: GitAccess,
    change: StagedChange,
    size: int,
    deadline: float,
    scanner: TargetScanner,
    *,
    strict: bool,
    skipped: list[ScanSkip],
) -> list[Finding]:
    if size > MAX_FILE_BYTES:
        skip_file(change.path, "too_large", strict=strict, skipped=skipped)
        return []
    data = access.blob_bytes(change.blob, timeout=_call_timeout(deadline))
    if len(data) != size:
        raise ScanError(_MSG_BLOB_CHANGED)
    if len(data) > MAX_FILE_BYTES:
        raise ScanError(_MSG_TOO_LARGE)
    text = decode_text(data, strict=strict)
    if text is None:
        text = prepare_binary(data, change.path, strict=strict, skipped=skipped)
        _check_skip_budget(skipped)
        return signatures_only(scanner.scan(FileTarget(path=change.path, text=text)))
    text = prepare_text(text, change.path, strict=strict, skipped=skipped)
    _check_skip_budget(skipped)
    return scanner.scan(FileTarget(path=change.path, text=text))


def _scan_changes(  # noqa: PLR0913 - politique et collecteur de traces explicites
    access: GitAccess,
    changes: Sequence[StagedChange],
    allowlist: Allowlist,
    deadline: float,
    *,
    strict: bool = True,
    skipped: list[ScanSkip] | None = None,
    public_digest_warnings: list[PublicDigestWarning] | None = None,
    commit_by_change: Mapping[StagedChange, str] | None = None,
) -> tuple[list[Finding], tuple[AllowlistTrace, ...], tuple[str, ...], int]:
    """Scanne les blobs d'une liste de changements (index ou plage de commits).

    Mutualise les bornes et le moteur entre ``--staged`` (#29) et ``--diff``
    (#37). Chaque blob est lu, décodé, scanné puis oublié avant le suivant :
    au plus un blob (1 Mio) vit en mémoire, pas les 32 Mio du périmètre. Les
    Findings sont triés (fichier, ligne, type, empreinte) ; les traces de
    l'allowlist sont rendues avec eux.
    """
    # Même échéance que la passe : un blob dense est interrompu à l'intérieur,
    # pas seulement entre deux blobs (cf. `SignatureEngine`, `deadline`).
    if skipped is None:
        skipped = []
    _check_skip_budget(skipped)
    engine = SignatureEngine(
        max_findings=MAX_STAGED_FINDINGS,
        deadline=deadline,
        allowlist=allowlist,
        strict=strict,
    )
    moteur = TargetScanner(engine)
    located: list[tuple[Finding, str]] = []
    traces: list[AllowlistTrace] = []
    warnings = public_digest_warnings if public_digest_warnings is not None else []
    diff = commit_by_change is not None
    by_blob = diff and not any(rule.paths for rule in allowlist.rules)
    groups: dict[str | StagedChange, list[StagedChange]] = {}
    for change in changes:
        groups.setdefault(change.blob if by_blob else change, []).append(change)
    if diff and len(groups) > MAX_STAGED_FILES:
        raise ScanError(_MSG_TOO_MANY_FILES)

    total = scanned = 0
    for paths in groups.values():
        change = paths[0]
        size = access.blob_size(change.blob, timeout=_call_timeout(deadline))
        # Plancher explicite : même si un `GitAccess` dérivé rendait une
        # taille négative, `total` ne doit jamais reculer (la borne de
        # volume serait sinon contournable). Zéro reste valide : un blob
        # vide ne porte aucun candidat.
        if size < 0:
            raise ScanError(_MSG_TOO_LARGE)
        total += size
        if total > MAX_STAGED_BYTES:
            raise ScanError(_MSG_TOO_LARGE)
        exclusions: list[ScanSkip] = []
        findings = _scan_blob(
            access, change, size, deadline, moteur, strict=strict, skipped=exclusions
        )
        blob_traces = engine.take_traces()
        blob_warnings = engine.take_public_digest_warnings()
        scanned += int(not exclusions)
        if (
            len(located) + len(paths) * len(findings) > MAX_STAGED_FINDINGS
            or len(skipped) + len(paths) * len(exclusions) > MAX_STAGED_FINDINGS
            or len(warnings) + len(paths) * len(blob_warnings) > MAX_STAGED_FINDINGS
            or (diff and len(traces) + len(paths) * len(blob_traces) > MAX_STAGED_FINDINGS)
        ):
            raise ScanError(_MSG_TOO_MANY_FINDINGS)
        # Le moteur ne conserve que des empreintes. Copier les résultats
        # pour les autres chemins du blob ne relit pas le contenu.
        for location in paths:
            commit = commit_by_change[location] if commit_by_change is not None else ""
            if location == change:
                located.extend((item, commit) for item in findings)
                skipped.extend(exclusions)
                traces.extend(blob_traces)
                warnings.extend(blob_warnings)
            else:
                located.extend((replace(item, file=location.path), commit) for item in findings)
                skipped.extend(replace(item, file=location.path) for item in exclusions)
                traces.extend(replace(item, file=location.path) for item in blob_traces)
                warnings.extend(replace(item, file=location.path) for item in blob_warnings)
    located.sort(
        key=lambda item: (
            item[0].file,
            item[0].line,
            item[0].type,
            item[0].snippet_hash,
        )
    )
    warnings.sort(key=lambda item: (item.file, item.line, item.kind))
    findings = [finding for finding, _ in located]
    commits = tuple(commit for _, commit in located) if commit_by_change is not None else ()
    return findings, tuple(traces), commits, scanned


def _collect_staged(
    root: Path,
    *,
    config: str | Path | None = None,
    custom_allowlist: Allowlist | None = None,
    ci: bool = False,
    strict: bool = True,
) -> ScanReport:
    """Scanne les blobs **ajoutés ou modifiés** de l'index git avec allowlist (#24).

    Aucune exclusion de chemin : c'est le contenu que le commit va contenir
    qui est jugé, quel que soit son chemin (``vendor/evil.py``,
    ``package-lock.json``…). Les binaires et blobs trop gros sont tracés
    dans le rapport partiel, ou refusés avec strict=True. Un blob illisible
    ou modifié pendant sa lecture reste une erreur d'outillage (code 2).

    Les lectures sont adressées par SHA : un ``git add`` concurrent ne peut
    pas corrompre un blob déjà lu, mais la **liste** figée au départ peut
    devenir périmée (un fichier ajouté après le snapshot sera committé sans
    avoir été scanné). L'index est donc relu après l'analyse, et toute
    divergence refuse le scan (code 2) : un verdict sur un snapshot périmé
    ne vaut ni 0 ni 1. Une **deadline globale** (:data:`MAX_STAGED_SECONDS`)
    borne aussi la durée cumulée des appels git : un index adverse ne peut
    pas enchaîner 2 000 lectures jusqu'à épuisement du job CI.
    """
    deadline = time.monotonic() + MAX_STAGED_SECONDS
    access = GitAccess(root, index_file=os.environ.get("GIT_INDEX_FILE"))
    if not access.is_repository(timeout=_call_timeout(deadline)):
        raise ScanError(_MSG_NOT_A_REPO)
    changes = access.staged_changes(timeout=_call_timeout(deadline))
    if len(changes) > MAX_STAGED_FILES:
        raise ScanError(_MSG_TOO_MANY_FILES)

    verified = _guard_anti_self_attestation(
        access,
        ci=ci,
        config=config,
        custom_allowlist=custom_allowlist,
        staged_changes=changes,
        timeout=_call_timeout(deadline),
        is_staged_scan=True,
    )

    allowlist = (
        custom_allowlist
        if custom_allowlist is not None
        else (
            _load_allowlist_verified(access, verified)
            if verified is not None
            else load_allowlist(
                access.root,
                config_file=config,
                allow_external=ci or config is not None,
            )
        )
    )
    skipped: list[ScanSkip] = []
    public_digest_warnings: list[PublicDigestWarning] = []
    with access.object_reader():
        findings, traces, _, _ = _scan_changes(
            access,
            changes,
            allowlist,
            deadline,
            strict=strict,
            skipped=skipped,
            public_digest_warnings=public_digest_warnings,
        )
    if set(access.staged_changes(timeout=_call_timeout(deadline))) != set(changes):
        # L'index a bougé pendant le scan : le snapshot analysé ne décrit
        # plus ce qui sera committé. Refus, pas de verdict périmé. La
        # comparaison est **insensible à l'ordre** : `diff --cached --raw`
        # n'offre pas d'ordre contractuel, et une permutation à contenu
        # identique ne doit pas faire échouer un scan sain.
        raise ScanError(_MSG_INDEX_CHANGED)
    _call_timeout(deadline)
    _verify_root_unchanged(access, root)
    return ScanReport(
        scope=SCOPE_STAGED,
        findings=tuple(findings),
        traces=traces,
        public_digest_warnings=tuple(public_digest_warnings),
        config_hash=allowlist.sha256,
        scanned_files=len(changes) - len({item.file for item in skipped}),
        skipped=tuple(skipped),
    )


def _collect_diff(
    root: Path,
    *,
    base: str,
    config: str | Path | None = None,
    custom_allowlist: Allowlist | None = None,
    strict: bool = True,
) -> ScanReport:
    """Scanne les blobs ajoutés ou modifiés par chaque commit de base..HEAD."""
    deadline = time.monotonic() + MAX_STAGED_SECONDS
    access = GitAccess(root)
    if not access.is_repository(timeout=_call_timeout(deadline)):
        raise ScanError(_MSG_NOT_A_REPO)
    base_sha = access.resolve_commit(base, timeout=_call_timeout(deadline))
    head_sha = access.resolve_commit("HEAD", timeout=_call_timeout(deadline))
    access.require_full_history(timeout=_call_timeout(deadline))

    # Le mode diff est un mode CI : la configuration du dépôt scanné ne peut
    # jamais s'auto-attester. Un `--config` externe reste autorisé. En CI, la
    # garde ne rend jamais de `_VerifiedConfig` : soit elle refuse, soit la
    # configuration est externe (ou absente).
    _guard_anti_self_attestation(
        access,
        ci=True,
        config=config,
        custom_allowlist=custom_allowlist,
        staged_changes=(),
        timeout=_call_timeout(deadline),
        is_staged_scan=False,
    )
    allowlist = (
        custom_allowlist
        if custom_allowlist is not None
        else load_allowlist(
            access.root,
            config_file=config,
            allow_external=True,
        )
    )
    commits = access.commits_in_range(
        base_sha, head_sha, max_commits=MAX_DIFF_COMMITS, timeout=_call_timeout(deadline)
    )
    report = _scan_commits(access, commits, (), allowlist, deadline, strict=strict)
    if access.resolve_commit("HEAD", timeout=_call_timeout(deadline)) != head_sha:
        # HEAD a bougé pendant l'analyse : le diff figé ne décrit plus le
        # commit courant. Refus, pas de verdict périmé.
        raise ScanError(_MSG_INDEX_CHANGED)
    access.require_full_history(timeout=_call_timeout(deadline))
    _call_timeout(deadline)
    _verify_root_unchanged(access, root)
    return report


def _pushed_objects(pushed: str) -> tuple[list[str], list[str]]:
    """Objets envoyés et objets déjà distants, lus sur l'entrée d'un ``pre-push``."""
    sent: list[str] = []
    remote: list[str] = []
    for line in pushed.splitlines():
        if not line.strip():
            continue
        fields = line.split(" ")
        if len(fields) != _PUSH_FIELDS:
            raise ScanError(_MSG_NOT_A_REPO)
        # Que des zéros : référence supprimée (envoi) ou nouvelle (distant).
        if fields[1].strip("0"):
            sent.append(fields[1])
        if fields[3].strip("0"):
            remote.append(fields[3])
    return sent, remote


def _collect_pushed(
    root: Path,
    *,
    pushed: str,
    config: str | Path | None,
    custom_allowlist: Allowlist | None,
    strict: bool,
) -> ScanReport:
    """Scanne ce qu'un ``git push`` s'apprête à publier.

    Dernier contrôle local : il voit les commits que ``pre-commit`` ne voit pas
    (avance rapide, ``cherry-pick``, ``rebase``, ``--no-verify``), leurs
    messages et ceux des tags annotés.
    """
    deadline = time.monotonic() + MAX_STAGED_SECONDS
    access = GitAccess(root)
    if not access.is_repository(timeout=_call_timeout(deadline)):
        raise ScanError(_MSG_NOT_A_REPO)
    verified = _guard_anti_self_attestation(
        access,
        ci=False,
        config=config,
        custom_allowlist=custom_allowlist,
        staged_changes=access.staged_changes(timeout=_call_timeout(deadline)),
        timeout=_call_timeout(deadline),
        is_staged_scan=True,
    )
    if custom_allowlist is not None:
        allowlist = custom_allowlist
    elif verified is not None:
        allowlist = _load_allowlist_verified(access, verified)
    else:
        allowlist = load_allowlist(
            access.root, config_file=config, allow_external=config is not None
        )
    sent, remote = _pushed_objects(pushed)
    tags: list[str] = []
    tips: list[str] = []
    for item in sent:
        target: str | None = item
        while target is not None:
            kind = access.object_type(target, timeout=_call_timeout(deadline))
            if kind == "tag":
                if target in tags or len(tags) >= MAX_DIFF_COMMITS:
                    break
                tags.append(target)
                _text, target = access.tag_message(
                    target, max_bytes=MAX_COMMIT_BYTES, timeout=_call_timeout(deadline)
                )
                continue
            if kind != "commit":
                # Arbre, blob ou objet absent : périmètre non analysable.
                raise ScanError(_MSG_NOT_A_REPO)
            tips.append(target)
            target = None
    known = [
        item
        for item in remote
        if access.object_type(item, timeout=_call_timeout(deadline)) in {"commit", "tag"}
    ]
    commits = (
        access.outgoing_commits(
            tips, known, max_commits=MAX_DIFF_COMMITS, timeout=_call_timeout(deadline)
        )
        if tips
        else []
    )
    report = _scan_commits(access, commits, tags, allowlist, deadline, strict=strict)
    _call_timeout(deadline)
    _verify_root_unchanged(access, root)
    return report


def _scan_commits(  # noqa: PLR0913 - périmètre et politique explicites
    access: GitAccess,
    commits: Sequence[tuple[str, tuple[str, ...]]],
    tags: Sequence[str],
    allowlist: Allowlist,
    deadline: float,
    *,
    strict: bool,
) -> ScanReport:
    """Blobs et messages d'une liste de commits, plus les messages de tags."""
    by_change = _diff_blobs(access, commits, deadline)
    skipped: list[ScanSkip] = []
    public_digest_warnings: list[PublicDigestWarning] = []
    with access.object_reader():
        messages = _scan_commit_messages(
            access, tuple(commit for commit, _parents in commits), tags, allowlist, deadline
        )
        findings, traces, finding_commits, scanned = _scan_changes(
            access,
            tuple(by_change),
            allowlist,
            deadline,
            strict=strict,
            skipped=skipped,
            public_digest_warnings=public_digest_warnings,
            commit_by_change=by_change,
        )
    findings.extend(finding for finding, _commit in messages)
    finding_commits += tuple(commit for _finding, commit in messages)
    if len(findings) > MAX_STAGED_FINDINGS:
        raise ScanError(_MSG_TOO_MANY_FINDINGS)
    return ScanReport(
        scope=SCOPE_DIFF,
        findings=tuple(findings),
        traces=traces,
        public_digest_warnings=tuple(public_digest_warnings),
        config_hash=allowlist.sha256,
        scanned_files=scanned,
        skipped=tuple(skipped),
        finding_commits=finding_commits,
    )


def _scan_commit_messages(
    access: GitAccess,
    commits: Sequence[str],
    tags: Sequence[str],
    allowlist: Allowlist | None,
    deadline: float,
) -> list[tuple[Finding, str]]:
    """Secrets écrits dans les messages de commit, publiés avec l'historique."""
    engine = SignatureEngine(
        max_findings=MAX_STAGED_FINDINGS, deadline=deadline, allowlist=allowlist, strict=False
    )
    found: list[tuple[Finding, str]] = []
    for commit in commits:
        found.extend(
            (finding, commit)
            for finding in scan_commit_message(access, commit, TargetScanner(engine), deadline)
        )
    for tag in tags:
        found.extend(
            (finding, tag)
            for finding in scan_tag_message(access, tag, TargetScanner(engine), deadline)
        )
        engine.take_traces()
        engine.take_public_digest_warnings()
    return found


def scan_commit_message(
    access: GitAccess, commit: str, scanner: TargetScanner, deadline: float
) -> list[Finding]:
    """Analyse un message ; les identifiants de commit cités sont ignorés.

    « This reverts commit <sha> » est écrit par Git lui-même : une suite
    hexadécimale sans nom sensible devant elle n'est donc pas signalée ici.
    """
    text = access.commit_message(
        commit, max_bytes=MAX_COMMIT_BYTES, timeout=_call_timeout(deadline)
    )
    return _scan_message(text, COMMIT_MESSAGE_PATH, scanner)


def scan_tag_message(
    access: GitAccess, tag: str, scanner: TargetScanner, deadline: float
) -> list[Finding]:
    """Analyse le message d'un tag annoté, signature exclue."""
    text, _target = access.tag_message(
        tag, max_bytes=MAX_COMMIT_BYTES, timeout=_call_timeout(deadline)
    )
    return _scan_message(text, TAG_MESSAGE_PATH, scanner)


def _scan_message(text: str, path: str, scanner: TargetScanner) -> list[Finding]:
    text = prepare_text(text, path, strict=False, skipped=[])
    return [
        finding
        for finding in scanner.scan(FileTarget(path=path, text=text))
        if finding.type != "high_entropy_hex"
    ]


def _diff_blobs(
    access: GitAccess,
    commits: Sequence[tuple[str, tuple[str, ...]]],
    deadline: float,
) -> dict[StagedChange, str]:
    by_change: dict[StagedChange, str] = {}
    total = 0
    for commit, parents in commits:
        first = parents[0] if parents else None
        changes = access.commit_changes(commit, first, timeout=_call_timeout(deadline))
        total += len(changes)
        # Un blob hérité à l'identique de l'un des parents n'est pas une
        # modification de la fusion elle-même. Les parents hors base sont
        # parcourus séparément, y compris les commits des branches fusionnées.
        for parent in parents[1:]:
            if not changes:
                break
            other = access.commit_changes(commit, parent, timeout=_call_timeout(deadline))
            total += len(other)
            if total > MAX_DIFF_CHANGES:
                raise ScanError(_MSG_TOO_MANY_FILES)
            other_changes = set(other)
            changes = [change for change in changes if change in other_changes]
        if total > MAX_DIFF_CHANGES:
            raise ScanError(_MSG_TOO_MANY_FILES)
        for change in changes:
            by_change.setdefault(change, commit)
    return by_change


def render_json(report: ScanReport) -> str:
    """Rend le rapport au format JSON (contrat machine ``--json``).

    Le document contient le périmètre, le nombre de Findings et les Findings
    eux-mêmes (les sept champs du contrat #14), ainsi que le nombre de
    findings ignorés et les traces de chaque rejet par l'allowlist (#24), le
    nombre de bases VCS élaguées (``vcs_ignored``, toujours 0 en
    ``--staged`` et ``--diff``) et le nombre d'entrées non suivies ignorées
    par ``.gitignore`` (``git_ignored``, toujours 0 en ``--staged``,
    ``--diff`` et avec ``--no-gitignore``). Aucun secret n'est inclus.
    """
    payload: dict[str, object] = {
        "schema": JSON_SCHEMA,
        "scope": report.scope,
        "count": len(report.findings),
        "findings": [finding.as_dict() for finding in report.findings],
        "ignored_count": report.ignored_count,
        "traces": [trace.as_dict() for trace in report.traces],
        "config_hash": report.config_hash,
        "vcs_ignored": report.vcs_ignored,
        "git_ignored": report.git_ignored,
        "complete": report.complete,
        "skipped_count": len({item.file for item in report.skipped}),
        "skipped": [item.as_dict() for item in report.skipped],
    }
    if report.scope == SCOPE_DIFF:
        payload["finding_commits"] = report.finding_commits
    if report.baseline_ignored > 0:
        payload["baseline_ignored"] = report.baseline_ignored
    return json.dumps(
        payload,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
        allow_nan=False,
    )


def load_guarded_baseline(
    root: Path,
    baseline_path: str | Path,
    *,
    ci: bool,
    staged: bool,
) -> tuple[Baseline, str | None]:
    """Charge une baseline avec garde anti-auto-attestation (CWE-345).

    - En mode ``--ci`` : la baseline DOIT vivre **hors** du dépôt scanné (une PR
      ne peut pas s'auto-attester en y ajoutant ses propres secrets).
    - Hors CI : si la baseline est dans le dépôt et modifiée dans l'index
      (stagée), refus en ``ScanError`` (code 2). En mode ``--staged``, elle
      doit en outre être suivie et propre par rapport à l'index (anti-TOCTOU).
    - Retourne ``(baseline, rel_path_in_repo_ou_None)``. Un fichier baseline
      validé contre le schéma fermé ``heimdall.baseline.v1`` ne contient que
      des empreintes HMAC : son propre chemin relatif peut donc être écarté
      des détections sans risque de masquer un vrai secret.
    """
    access = GitAccess(root, index_file=os.environ.get("GIT_INDEX_FILE") if staged else None)
    try:
        candidate = Path(baseline_path)
    except (OSError, RuntimeError, ValueError, TypeError):
        raise ScanError(_MSG_NOT_A_REPO) from None
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    resolved = _resolve_root(candidate)
    rel_baseline: str | None = None
    if resolved.is_relative_to(access.root):
        rel_baseline = resolved.relative_to(access.root).as_posix()

    if ci:
        if rel_baseline is not None:
            raise ScanError(
                "auto-attestation refusée : en mode --ci, la baseline doit être "
                "située hors du dépôt scanné (CWE-345)"
            )
        return load_baseline(resolved), None

    if rel_baseline is not None:
        staged_changes = access.staged_changes(timeout=GIT_TIMEOUT_SECONDS)
        if any(getattr(change, "path", None) == rel_baseline for change in staged_changes):
            raise ScanError("auto-attestation refusée : baseline stagée (CWE-345)")
        if staged:
            verified = _is_worktree_file_clean_and_tracked(
                access,
                rel_baseline,
                timeout=GIT_TIMEOUT_SECONDS,
            )
            if verified is None:
                raise ScanError(
                    "auto-attestation refusée : baseline non suivie ou modifiée en mode --staged"
                )
            loaded = load_baseline_bytes(verified)
            recheck = _read_worktree_file(
                access.root / rel_baseline, max_bytes=MAX_BASELINE_BYTES
            )
            if recheck is None or recheck != verified:
                raise ScanError(
                    "auto-attestation refusée : baseline modifiée pendant le chargement"
                )
            return loaded, rel_baseline
    return load_baseline(resolved), rel_baseline


_URI_SAFE_CHARS: Final[frozenset[str]] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/:@!$&'()*+,;="
)


def _encode_sarif_uri(path: str) -> str:
    """Encode un chemin relatif POSIX en URI RFC 3986 sans importer urllib."""
    out: list[str] = []
    for ch in path:
        if ch in _URI_SAFE_CHARS:
            out.append(ch)
        else:
            out.extend(f"%{byte:02X}" for byte in ch.encode("utf-8"))
    return "".join(out)


def apply_baseline(
    report: ScanReport,
    baseline: Baseline,
    *,
    baseline_rel_path: str | None = None,
) -> tuple[ScanReport, int]:
    """Filtre les findings exactement présents dans la baseline et les WARN associés.

    Ne supprime JAMAIS un fichier entier par son chemin et ne fait jamais
    confiance à un ``snippet_hash`` arbitraire : pour un fichier baseline
    interne au dépôt (mode local uniquement ; refusé en ``--ci``), seules les
    empreintes ``high_entropy_hex`` correspondant aux entrées qui ont
    **effectivement correspondu à un finding réel hors baseline** sont
    écartées. Un secret brut de 64 hex glissé dans ``snippet_hash`` ne
    correspond à aucun finding réel du dépôt et reste donc détecté (fail-closed).
    """
    baseline_self_hashes: frozenset[str] = frozenset()
    if baseline_rel_path is not None and baseline.entries:
        matched_non_baseline_keys = {
            (finding.file, finding.type, finding.snippet_hash)
            for finding in report.findings
            if finding.file != baseline_rel_path and baseline.contains(finding)
        }
        if matched_non_baseline_keys:
            hasher = SnippetHasher()
            baseline_self_hashes = frozenset(
                hasher.hash(entry.snippet_hash)
                for entry in baseline.entries
                if entry.key() in matched_non_baseline_keys
            )

    def _is_suppressed(finding: Finding) -> bool:
        if baseline.contains(finding):
            return True
        if (
            baseline_rel_path is not None
            and finding.file == baseline_rel_path
            and finding.type == "high_entropy_hex"
            and finding.snippet_hash in baseline_self_hashes
        ):
            return True
        return False

    if report.finding_commits:
        kept_pairs = [
            (finding, commit)
            for finding, commit in zip(report.findings, report.finding_commits, strict=True)
            if not _is_suppressed(finding)
        ]
        ignored = len(report.findings) - len(kept_pairs)
        kept_findings = tuple(item[0] for item in kept_pairs)
        kept_commits = tuple(item[1] for item in kept_pairs)
    else:
        kept_list = [finding for finding in report.findings if not _is_suppressed(finding)]
        ignored = len(report.findings) - len(kept_list)
        kept_findings = tuple(kept_list)
        kept_commits = ()

    remaining_hex_identities = {
        (finding.file, finding.line, finding.snippet_hash)
        for finding in kept_findings
        if finding.type == "high_entropy_hex"
    }
    remaining_hex_locations = {
        (finding.file, finding.line)
        for finding in kept_findings
        if finding.type == "high_entropy_hex"
    }
    kept_warnings = tuple(
        warning
        for warning in report.public_digest_warnings
        if (
            (warning.file, warning.line, warning.snippet_hash) in remaining_hex_identities
            if warning.snippet_hash is not None
            else (warning.file, warning.line) in remaining_hex_locations
        )
    )
    filtered = ScanReport(
        scope=report.scope,
        findings=kept_findings,
        traces=report.traces,
        public_digest_warnings=kept_warnings,
        config_hash=report.config_hash,
        vcs_ignored=report.vcs_ignored,
        git_ignored=report.git_ignored,
        scanned_files=report.scanned_files,
        skipped=report.skipped,
        finding_commits=kept_commits,
        baseline_ignored=report.baseline_ignored + ignored,
    )
    return filtered, ignored


def render_sarif(report: ScanReport, *, version: str = "0.1.0") -> str:
    """Rend le rapport au format SARIF 2.1.0 pour GitHub Code Scanning.

    Aucune valeur secrète n'est incluse : seuls le fichier, la ligne, le type
    de règle, l'entropie et l'empreinte HMAC-SHA-256 (``partialFingerprints``)
    sont émis.
    """
    rule_ids = sorted({finding.type for finding in report.findings})
    rules = [
        {
            "id": f"heimdall/{rule_id}",
            "name": rule_id,
            "shortDescription": {"text": f"Secret detected ({rule_id})"},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "secrets"]},
        }
        for rule_id in rule_ids
    ]
    results = []
    for index, finding in enumerate(report.findings):
        properties: dict[str, object] = {
            "entropy": finding.entropy,
            "source": finding.source,
            "status": finding.status,
        }
        if report.finding_commits:
            properties["commit"] = report.finding_commits[index]
        results.append(
            {
                "ruleId": f"heimdall/{finding.type}",
                "level": "error",
                "message": {
                    "text": (
                        f"Potential secret detected (type={finding.type}, "
                        f"source={finding.source}, entropy={finding.entropy}). "
                        "Value is redacted."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _encode_sarif_uri(finding.file),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": finding.line,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "heimdall/snippet_hash/v1": finding.snippet_hash,
                },
                "properties": properties,
            }
        )
    sarif_doc: dict[str, object] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Heimdall",
                        "version": version,
                        "informationUri": "https://github.com/Cezar277/heimdall",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {
                        "description": {
                            "text": "Repository root directory.",
                        }
                    }
                },
                "properties": {
                    "baselineIgnored": report.baseline_ignored,
                    "allowlistIgnored": report.ignored_count,
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)


def visible_text(chemin: str) -> str:
    """Chemin tel qu'il s'affiche : caractères invisibles ou directionnels échappés.

    Un nom de fichier peut porter U+202E (RLO), qui inverse l'ordre visuel de
    ce qui suit : affiché brut, le nom ment sur le fichier où se trouve le
    secret, au moment même où l'opérateur valide (Y/N/E). Le contrat Finding v1
    autorise ces caractères (son schéma ne les exclut pas) : le chemin n'est donc
    pas refusé, il est échappé **à l'affichage seulement**. Le JSON garde le
    chemin exact.
    """
    return "".join(
        caractere.encode("unicode_escape").decode("ascii")
        if unicodedata.category(caractere) in _ESCAPED_CATEGORIES
        else caractere
        for caractere in chemin
    )


def render_public_digest_warnings(report: ScanReport) -> str:
    """Rend les WARN #298 sans valeur candidate ni champ JSON supplémentaire."""
    lines = [
        f"WARN {warning.label} : {visible_text(warning.file)}:{warning.line} — "
        "digest public probable, toujours bloquant par sécurité (exit 1)."
        for warning in sorted(
            report.public_digest_warnings,
            key=lambda item: (item.file, item.line, item.kind),
        )
    ]
    if lines:
        lines.append(
            "Autorisation explicite après vérification humaine : [[allowlist.rules]] "
            "avec paths, secret_types = [\"high_entropy_hex\"] et "
            "exact_keywords = [\"<digest_verifie>\"] dans heimdall.toml en local, "
            "ou --config /chemin/externe.toml en --ci. "
            "Ne jamais taire un finding sur le seul mot sha256."
        )
    return "\n".join(lines)


def render_text(report: ScanReport) -> str:
    """Rend le rapport pour un humain.

    Jamais la valeur d'un secret : ni le contenu analysé, ni un extrait de
    ligne — seulement le chemin, le numéro de ligne, le type, l'entropie et
    un début d'empreinte (qui permet de rapprocher deux scans du même
    candidat sans le révéler). Le chemin est affiché échappé (:func:`visible_text`).
    Affiche toujours le nombre de findings ignorés par l'allowlist (#24).
    """
    lines = [f"heimdall scan : périmètre {_SCOPE_LABELS[report.scope]}"]
    if report.skipped:
        lines.append("Analyse partielle : certains contenus ont été écartés.")
        for item in report.skipped:
            location = f":{item.line}" if item.line is not None else ""
            lines.append(f"  {visible_text(item.file)}{location}  ignoré={item.reason}")
    if not report.findings:
        lines.append(
            "ANALYSE PARTIELLE : aucun secret détecté dans le contenu analysé ; "
            "ne pas déployer (code 2)."
            if report.skipped else "Aucun secret détecté."
        )
    else:
        lines.append(f"{len(report.findings)} secret(s) détecté(s) :")
        for index, finding in enumerate(report.findings):
            commit = f"  commit={report.finding_commits[index]}" if report.finding_commits else ""
            lines.append(
                f"  {visible_text(finding.file)}:{finding.line}  type={finding.type}  "
                f"entropie={finding.entropy}  "
                f"empreinte={finding.snippet_hash[:_HASH_PREFIX]}…  "
                f"source={finding.source}{commit}"
            )
    warning_text = render_public_digest_warnings(report)
    if warning_text:
        lines.extend(warning_text.splitlines())
    if not report.traces:
        lines.append("Allowlist : 0 finding(s) ignoré(s).")
    else:
        lines.append(f"Allowlist : {report.ignored_count} finding(s) ignoré(s) :")
        for trace in report.traces:
            lines.append(f"  {visible_text(trace.file)}:{trace.line}  règle={trace.rule}")
    # L'élagage VCS est une politique, pas un résultat : l'afficher évite de
    # lire un « aucun secret » comme une couverture de l'historique.
    if report.scope != SCOPE_DIFF:
        lines.append(
            f"Base VCS : {report.vcs_ignored} base(s) élaguée(s) (historique non parcouru)."
        )
    # Les exclusions .gitignore sont aussi une politique : un fichier non
    # suivi et ignoré n'a pas été lu. Le compteur évite de lire un « aucun
    # secret » comme une couverture de ces entrées.
    lines.append(
        f"Gitignore : {report.git_ignored} entrée(s) non suivie(s) et ignorée(s) "
        "écartée(s) (non analysée(s))."
    )
    lines.append(_CODES_LINE)
    if not report.complete and not report.findings:
        lines.append("ANALYSE PARTIELLE : ne pas déployer (code 2).")
    return "\n".join(lines)


__all__ = [
    "EXIT_CLEAN",
    "EXIT_ERROR",
    "EXIT_FINDINGS",
    "JSON_SCHEMA",
    "SARIF_SCHEMA_URI",
    "MAX_STAGED_BYTES",
    "MAX_STAGED_FILES",
    "MAX_STAGED_FINDINGS",
    "MAX_STAGED_SECONDS",
    "MAX_TREE_SECONDS",
    "SCOPE_DIFF",
    "SCOPE_STAGED",
    "SCOPE_TREE",
    "ScanReport",
    "Scope",
    "ToolFailure",
    "apply_baseline",
    "collect",
    "load_guarded_baseline",
    "render_json",
    "render_public_digest_warnings",
    "render_sarif",
    "render_text",
    "visible_text",
]
