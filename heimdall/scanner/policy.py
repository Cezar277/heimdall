"""Exclusions de contenu explicites, bornées et sans extrait de secret (#229)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from typing import Literal

from heimdall.scanner.errors import ScanError
from heimdall.scanner.exclusions import binary_strings, is_plain_binary
from heimdall.scanner.finding import Finding, validate_relative_path
from heimdall.scanner.limits import MAX_TOKEN_LENGTH, TEXT_WINDOW_BYTES
from heimdall.scanner.signatures import HEURISTIC_TYPE, RULES

SkipReason = Literal["binary", "too_large", "symlink", "long_token", "multiline_limit"]
_TOKEN = re.compile(r"[A-Za-z0-9_+/-]+={0,2}")
#: Plafond de la sortie de ``prepare_text`` : ~2 Mio de caractères, expansion comprise.
#: Il borne la mémoire et le temps face à un fichier adversarial rempli de
#: jetons hors borne. Le budget de fenêtres est calculé à partir de la taille
#: d'origine pour que la sortie totale reste sous ce plafond.
_MAX_CLEANED_CHARS = 2 * 1024 * 1024
#: Budget maximal de fenêtres (une fenêtre + son séparateur ≈ 4097 caractères).
_MAX_LONG_TOKEN_WINDOWS = _MAX_CLEANED_CHARS // (MAX_TOKEN_LENGTH + 1)


_DEDICATED_PATTERNS = tuple(
    rule.pattern for rule in RULES if rule.secret_type != HEURISTIC_TYPE
)


def _has_dedicated_format(text: str) -> bool:
    return any(pattern.search(text) for pattern in _DEDICATED_PATTERNS)


@dataclass(frozen=True)
class ScanSkip:
    file: str
    reason: SkipReason
    line: int | None = None

    def __post_init__(self) -> None:
        validate_relative_path(self.file)
        if self.reason not in {"binary", "too_large", "symlink", "long_token", "multiline_limit"}:
            raise ValueError("motif d'exclusion invalide")
        if self.line is not None and (type(self.line) is not int or self.line < 1):
            raise ValueError("ligne d'exclusion invalide")

    def as_dict(self) -> dict[str, str | int | None]:
        return {"file": self.file, "reason": self.reason, "line": self.line}


def _window_long_token(token: str, max_windows: int) -> tuple[str, int]:
    """Découpe un jeton hors borne en fenêtres chevauchantes analysables.

    Chaque fenêtre reste dans la borne ``MAX_TOKEN_LENGTH``. Le pas est choisi
    pour tenir dans ``max_windows`` : pas de 1 si le jeton est assez court,
    sinon pas élargi. Garantie adaptative : le recouvrement vaut
    ``MAX_TOKEN_LENGTH - pas`` (4079 pour un jeton de 8 Kio, ~336 seulement
    pour un jeton d'1 Mio dans un fichier d'1 Mio) ; une sous-chaîne plus
    longue que ce recouvrement peut ne tenir dans aucune fenêtre, d'où la
    trace ``long_token`` qui rend le rapport incomplet. Les fenêtres sont
    séparées par une espace pour que le moteur les traite comme des jetons
    distincts, sans changer le numéro de ligne.

    Retourne ``(texte, nombre_de_fenêtres_utilisées)``.
    """
    if max_windows <= 0:
        return " " * len(token), 0
    length = len(token)
    # Pas de 1 : une fenêtre par position de départ (0..length-1), donc toute
    # sous-chaîne ≤ MAX_TOKEN_LENGTH est entière dans une fenêtre.
    if length <= max_windows:
        step = 1
    else:
        step = max(1, (length + max_windows - 3) // max(1, max_windows - 1))
    windows: list[str] = []
    start = 0
    while start < length and len(windows) < max_windows:
        end = min(start + MAX_TOKEN_LENGTH, length)
        windows.append(token[start:end])
        start += step
    return " ".join(windows), len(windows)


def prepare_text(text: str, file: str, *, strict: bool, skipped: list[ScanSkip]) -> str:
    """Découpe les jetons hors borne en fenêtres ; conserve les autres candidats.

    Les fenêtres sont séparées par des espaces : les lignes et les numéros de
    ligne sont conservés, et une trace par motif et fichier borne le rapport
    même sur une longue ligne. Les fenêtres multilignes hors borne restent
    visibles sans masquer les signatures analysables sur chacune de leurs
    lignes.

    Un jeton hors borne est découpé en fenêtres chevauchantes de
    :data:`MAX_TOKEN_LENGTH` avant analyse ; l'intérieur n'est donc plus
    blanchi en bloc. La sortie est plafonnée à ~2 Mio de caractères : le pas
    est choisi pour tenir dans ce budget (recouvrement adaptatif
    ``MAX_TOKEN_LENGTH - pas``, voir :func:`_window_long_token`). Le plafond est
    compté en caractères, pas en octets : la sortie encodée en UTF-8 peut le
    dépasser pour un texte multioctets. Au-delà du budget, le jeton est
    blanchi ; le rapport reste marqué incomplet par la trace ``long_token`` et
    un appelant ne doit jamais traiter ``complete is False`` comme propre.
    """
    if strict:
        return text
    long_line: int | None = None
    # Le texte d'origine occupe déjà une partie du plafond : ne réserver que
    # l'espace restant pour les fenêtres, afin que la sortie totale reste
    # bornée à ~2 Mio de caractères.
    window_budget = min(
        _MAX_LONG_TOKEN_WINDOWS,
        max(0, (_MAX_CLEANED_CHARS - len(text)) // (MAX_TOKEN_LENGTH + 1)),
    )

    def replace(match: re.Match[str], *, line_number: int) -> str:
        nonlocal long_line, window_budget
        token = match.group()
        if len(token) <= MAX_TOKEN_LENGTH:
            return token
        if long_line is None:
            long_line = line_number
        if window_budget <= 0:
            # Budget épuisé : le jeton reste non analysé et le rapport est
            # déjà marqué incomplet par la trace ``long_token``.
            return " " * len(token)
        cleaned, used = _window_long_token(token, window_budget)
        window_budget -= used
        return cleaned

    cleaned_lines: list[str] = []
    multiline_line: int | None = None
    previous_size = 0
    for line_number, line in enumerate(text.split("\n"), start=1):
        # La fenêtre multiligne se mesure sur les lignes d'origine, pas sur
        # le texte expansé : sinon une seule ligne à jeton long déclencherait
        # un ``multiline_limit`` trompeur.
        size = len(line.encode("utf-8"))
        cleaned = _TOKEN.sub(partial(replace, line_number=line_number), line)
        if line_number > 1 and previous_size + size > TEXT_WINDOW_BYTES and multiline_line is None:
            multiline_line = line_number - 1
        previous_size = size
        cleaned_lines.append(cleaned)
    try:
        if long_line is not None:
            skipped.append(ScanSkip(file, "long_token", long_line))
        if multiline_line is not None:
            skipped.append(ScanSkip(file, "multiline_limit", multiline_line))
    except ValueError:
        raise ScanError("scan impossible : entrée non analysable") from None
    return "\n".join(cleaned_lines)


def prepare_binary(data: bytes, file: str, *, strict: bool, skipped: list[ScanSkip]) -> str:
    """Texte analysable d'un binaire, ou refus en mode strict (#294).

    Seuls les formats dédiés s'y appliquent (:func:`signatures_only`) ; les chaînes
    où aucun ne se trouve sont donc écartées d'emblée. Archive compressée ou contenu
    simplement indécodable gardent leur trace ``binary`` : le rapport est partiel.
    """
    if strict or not is_plain_binary(data):
        skip_file(file, "binary", strict=strict, skipped=skipped)
    traces: list[ScanSkip] = []
    strings = binary_strings(data, keep=_has_dedicated_format)
    text = prepare_text(strings, file, strict=strict, skipped=traces)
    # Deux chaînes voisines d'un binaire ne forment pas un texte : la limite de
    # jointure entre lignes n'y retire aucune couverture.
    skipped.extend(trace for trace in traces if trace.reason != "multiline_limit")
    return text


def signatures_only(findings: Iterable[Finding]) -> list[Finding]:
    """Findings d'un binaire : formats dédiés (AWS, GitHub, PEM, URL…) seulement.

    L'entropie d'octets compressés et les noms sensibles d'une table de symboles
    ne prouvent rien.
    """
    return [
        finding
        for finding in findings
        if finding.source != "entropy" and finding.type != HEURISTIC_TYPE
    ]


def skip_file(file: str, reason: SkipReason, *, strict: bool, skipped: list[ScanSkip]) -> None:
    if strict:
        raise ScanError("scan impossible : entrée non analysable")
    try:
        skipped.append(ScanSkip(file, reason))
    except ValueError:
        raise ScanError("scan impossible : entrée non analysable") from None
