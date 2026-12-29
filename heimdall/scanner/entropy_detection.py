"""Détection locale des valeurs hex/base64 sans exclusions de contenu (#23)."""

from __future__ import annotations

import math
import re
import time
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import accumulate

from heimdall.scanner.entropy import shannon_entropy
from heimdall.scanner.errors import ScanError
from heimdall.scanner.letter_pairs import common_pair_share
from heimdall.scanner.limits import MAX_TOKEN_LENGTH
from heimdall.scanner.randomness import pair_score
from heimdall.scanner.signatures import SignatureMatch, find_signature_matches
from heimdall.scanner.signatures.prefilter import WordIndex

MIN_TOKEN_LENGTH = 16
SHORT_TOKEN_MIN = 20
SHORT_TOKEN_MAX = 22
#: Début de fenêtre comparé à la précédente (le recouvrement est bien plus long).
_WINDOW_PROBE = 64
#: Reste de jeton trop court pour porter un secret à côté d'une signature.
_AFFIX_MAX = 8
_WORDS = re.compile(r"[_+/=-]*(?:(?:[a-z]{1,16}|[A-Z]{1,16}|[A-Z][a-z]{1,15})(?:[_+/=-]+|\Z))*")
# Jetons de 23 à 39 caractères : `log2(24)` vaut 4,58, un tirage aléatoire reste
# donc presque toujours sous 4,5 bits. Le seuil baisse seulement si le jeton n'a
# pas l'aspect d'un identifiant fait de mots (`xmlSecKeyDataX509`).
_RANDOM_MAX = 39
_RANDOM_ADJUSTMENT = 0.5
_RANDOM_MIN_DIGITS = 2
_RANDOM_MAX_WORDS = 0.5
# Préfixe d'intégrité SRI : la suite est une empreinte publique.
_INTEGRITY = re.compile(r"sha(?:256|384|512)-")
# Année, date ou numéro (`CVE-2021-39182`) : rarissime dans un tirage aléatoire.
_NUMBER = re.compile(r"[0-9]{4}")
_CAMEL_WORD = re.compile(r"[A-Z][a-z]{2,}|[a-z]{3,}|[A-Z]{4,}")
# Clés en minuscules et chiffres (36 symboles) : même biais, plus marqué.
_LOWER_TOKEN = re.compile(r"[a-z0-9]{24,64}")
_LOWER_ADJUSTMENT = 0.8
_LOWER_WORD = re.compile(r"[a-z]{5,}")
_LOWER_DIGITS = (0.1, 0.5)
# Une empreinte hexadécimale précédée d'une ou deux lettres reste une empreinte.
_HEX_AFFIX = 2
# Jetons de 20 à 64 caractères dont les paires de lettres ne sont pas celles de
# mots : seuil abaissé à 3,6 bits (au défaut).
_UNUSUAL_MAX = 64
_UNUSUAL_ADJUSTMENT = 0.9
_UNUSUAL_PAIR_SHARE = 0.6
# Littéral entier (`"…"`, `NOM=…`) : la position écarte déjà les fragments de code,
# le critère peut être plus souple.
_LITERAL_ADJUSTMENT = 1.0
_LITERAL_PAIR_SHARE = 0.7
_LITERAL_MAX_WORDS = 0.6
_LITERAL_BEFORE = "\"'`="
_LITERAL_AFTER = "\"'`"
_WORDY_PAIR_SHARE = 0.75
_CAMEL_COVERAGE = 0.8
# Empreinte SRI complète, à la longueur exacte et seulement dans un champ
# `integrity` : l'étiquette `sha384-` seule ne suffit pas à cacher un secret.
_INTEGRITY_FIELD = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])integrity[\"']?[ \t]{0,4}[:=]?[ \t]{0,4}[\"']?"
    r"(?:sha\d{3}-[A-Za-z0-9+/=]{44,88} )?\Z"
)
_SRI_DIGEST = re.compile(
    r"sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}=="
)
# Score moyen des paires de voisins (`randomness.pair_score`) sous lequel le jeton
# est tenu pour aléatoire ; plus souple pour un littéral entier.
_SCORED_MAX = 64
_RANDOM_SCORE = -0.8
_RANDOM_LITERAL_SCORE = -0.6
_SCORED_THRESHOLD = 3.0
# Au-delà, le seuil a été relevé exprès par la configuration : il est respecté.
_SCORED_CEILING = 4.6
_DIGIT_GROUPS = re.compile(r"[0-9]+")
# En-tête JWT public (`{"alg":…`, `{"typ":…`) ou remplissage par un même caractère.
_NOT_RANDOM = re.compile(r"eyJ(?:hbGci|0eXAi)|.*(.)\1{5}", re.DOTALL)
# Un numéro de quatre chiffres reste possible s'il n'est pas seul.
_NUMBER_GROUPS = 4
_SCAN_ERROR = "scan impossible : entrée non analysable"

# Un caractère sentinelle au-delà du plafond : refus avant calcul d'entropie.
_TOKEN = re.compile(rf"[A-Za-z0-9_+/-]{{1,{MAX_TOKEN_LENGTH + 1}}}={{0,2}}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX_FRAGMENT = re.compile(rf"[0-9a-fA-F]{{16,{MAX_TOKEN_LENGTH}}}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


@dataclass(frozen=True, slots=True)
class EntropyConfig:
    """Seuils en bits/caractère ASCII ; longueur minimale commune, ≥ 16."""

    hex_threshold: float = 3.0
    base64_threshold: float = 4.5
    min_length: int = 20
    short_token_adjustment: float = 0.65

    def __post_init__(self) -> None:
        adjustment = self.short_token_adjustment
        if (
            isinstance(adjustment, bool) or not isinstance(adjustment, (int, float))
            or not math.isfinite(adjustment) or not 0 <= adjustment <= 1
        ):
            raise ValueError("configuration d'entropie invalide")
        for value, maximum in ((self.hex_threshold, 4.0), (self.base64_threshold, 6.0)):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0 < value <= maximum
            ):
                raise ValueError("configuration d'entropie invalide")
        if (
            type(self.min_length) is not int
            or not MIN_TOKEN_LENGTH <= self.min_length <= MAX_TOKEN_LENGTH
        ):
            raise ValueError("configuration d'entropie invalide")


DEFAULT_ENTROPY_CONFIG = EntropyConfig()


def _validate_input(line: str, config: EntropyConfig, deadline: float | None) -> None:
    if not isinstance(line, str) or not isinstance(config, EntropyConfig):
        raise ScanError(_SCAN_ERROR)
    if deadline is None:
        return
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise ScanError(_SCAN_ERROR)
    try:
        finite = math.isfinite(deadline)
    except OverflowError:
        raise ScanError(_SCAN_ERROR) from None
    if not finite:
        raise ScanError(_SCAN_ERROR)


def _tokens(line: str, deadline: float | None) -> Iterator[re.Match[str]]:
    for token in _TOKEN.finditer(line):
        if deadline is not None and time.monotonic() > deadline:
            raise ScanError(_SCAN_ERROR)
        if token.end() - token.start() > MAX_TOKEN_LENGTH:
            raise ScanError(_SCAN_ERROR)
        yield token


def _only_affixes(parts: list[str]) -> bool:
    """Vrai si aucun reste, une fois la signature retirée, ne peut être un secret.

    Un reste acceptable est court, ou fait de mots séparés sans chiffre ni casse
    mélangée (``prefixe_api_``, ``/segment/``).
    """
    return all(
        len(part) < _AFFIX_MAX or _WORDS.fullmatch(part) is not None for part in parts
    )


class _SignatureSpans:
    """Positions des valeurs de signatures sur la ligne analysée (V-18, #289).

    Un candidat entropie n'est un doublon que s'il désigne **le même endroit**
    qu'une signature, jamais parce que les textes se ressemblent : un marqueur
    allowlisté ailleurs sur la ligne masquait sinon un vrai secret.

    L'inclusion est exigée, pas un simple chevauchement : deux fragments qui se
    croisent restent deux candidats. Bornes triées et extrêmes cumulés : chaque
    question coûte O(log n), même sur une ligne très dense.
    """

    __slots__ = ("_max_ends", "_spans", "_starts")

    def __init__(self, signatures: tuple[SignatureMatch, ...]) -> None:
        spans = sorted(span for match in signatures for span in match.spans)
        self._spans = spans
        self._starts = [start for start, _end in spans]
        ends = [end for _start, end in spans]
        self._max_ends = list(accumulate(ends, max))

    def cover(self, start: int, end: int) -> bool:
        """Vrai si une valeur de signature contient tout ``[start, end)``."""
        index = bisect_right(self._starts, start)
        return index > 0 and self._max_ends[index - 1] >= end

    def explains(self, line: str, span: tuple[int, int]) -> bool:
        """Vrai si le jeton n'est qu'une signature entourée d'affixes anodins.

        Contenir une signature ne suffit pas : un marqueur allowlisté collé à
        une valeur aléatoire effacerait sinon tout le jeton (#289). Ce qui
        dépasse des signatures doit être vide, un nom ou du remplissage.
        """
        start, end = span
        first, last = bisect_left(self._starts, start), bisect_left(self._starts, end)
        rest: list[str] = []
        cursor = start
        found = False
        for value_start, value_end in self._spans[first:last]:
            if value_end > end:
                continue
            found = True
            if value_start > cursor:
                rest.append(line[cursor:value_start])
            cursor = max(cursor, value_end)
        rest.append(line[cursor:end])
        return found and _only_affixes(rest)

    def values_within(self, line: str, start: int, end: int) -> frozenset[str]:
        """Valeurs de signatures situées dans ``[start, end)``."""
        first, last = bisect_left(self._starts, start), bisect_left(self._starts, end)
        return frozenset(line[s:e] for s, e in self._spans[first:last] if e <= end)


def _window_copies(
    tokens: list[re.Match[str]], spans: _SignatureSpans
) -> dict[int, frozenset[str]]:
    """Signatures à comparer par texte, par position de fenêtre **recopiée**.

    Le mode tolérant remplace un jeton hors borne par des fenêtres qui se
    chevauchent (``policy.prepare_text``) : un même secret y figure plusieurs
    fois, parfois tronqué, à des positions qui n'existent pas dans le fichier.
    Dans une telle suite, et là seulement, le texte est comparé, avec les seules
    signatures trouvées dans cette suite. Celle-ci commence par une fenêtre
    pleine ; chaque fenêtre suit la précédente d'une espace et la recouvre.
    """
    copies: dict[int, frozenset[str]] = {}
    index = 0
    while index < len(tokens):
        first = index
        index += 1
        if tokens[first].end() - tokens[first].start() != MAX_TOKEN_LENGTH:
            continue
        while (
            index < len(tokens)
            and tokens[index].start() == tokens[index - 1].end() + 1
            and tokens[index].group()[:_WINDOW_PROBE] in tokens[index - 1].group()
        ):
            index += 1
        if index - first > 1:
            line, start, end = tokens[first].string, tokens[first].start(), tokens[index - 1].end()
            values = spans.values_within(line, start, end)
            copies.update((token.start(), values) for token in tokens[first:index])
    return copies


def _word_share(pattern: re.Pattern[str], value: str) -> float:
    return sum(len(word.group()) for word in pattern.finditer(value)) / len(value)


def _is_public_integrity(token: re.Match[str]) -> bool:
    """Vrai pour l'empreinte SRI d'un champ `integrity` (HTML, `package-lock.json`)."""
    if _SRI_DIGEST.fullmatch(token.group()) is None:
        return False
    before = token.string[max(0, token.start() - 128) : token.start()]
    return _INTEGRITY_FIELD.search(before) is not None


def _is_made_of_words(value: str) -> bool:
    """Vrai pour un chemin ou identifiant long : que des mots, presque pas de chiffres.

    Un tirage aléatoire de 40 caractères remplit ces conditions moins d'une fois sur mille.
    """
    digits = sum(char.isdigit() for char in value)
    if digits <= 1 and _word_share(_CAMEL_WORD, value) >= _CAMEL_COVERAGE:
        return True
    return (
        digits <= len(value) // 16
        and common_pair_share(value) >= _WORDY_PAIR_SHARE
    )


def _has_unusual_pairs(value: str) -> bool:
    """Vrai si le jeton mêle chiffres et lettres sans ressembler à des mots."""
    groups = len(_DIGIT_GROUPS.findall(value))
    return (
        SHORT_TOKEN_MIN <= len(value) <= _UNUSUAL_MAX
        and groups >= _RANDOM_MIN_DIGITS
        and "/" not in value
        and _HEX.fullmatch(value, _HEX_AFFIX) is None
        and (groups >= _NUMBER_GROUPS or _NUMBER.search(value) is None)
        and _INTEGRITY.match(value) is None
        and _NOT_RANDOM.match(value) is None
        and common_pair_share(value) <= _UNUSUAL_PAIR_SHARE
    )


def _is_whole_literal(token: re.Match[str]) -> bool:
    """Vrai si le jeton occupe tout un littéral (`"…"`, `NOM=…`)."""
    line = token.string
    return (
        line[max(0, token.start() - 1) : token.start()] in tuple(_LITERAL_BEFORE)
        and (token.end() == len(line) or line[token.end()].isspace()
             or line[token.end()] in _LITERAL_AFTER)
    )


def _has_random_sequence(token: re.Match[str]) -> bool:
    """Vrai si l'enchaînement des caractères est celui d'un tirage aléatoire."""
    value = token.group()
    if not (
        SHORT_TOKEN_MIN <= len(value) <= _SCORED_MAX
        and any(char.isdigit() for char in value)
        and any(char.isalpha() for char in value)
        and _HEX.fullmatch(value, _HEX_AFFIX) is None
        and _INTEGRITY.match(value) is None
        and _NOT_RANDOM.match(value) is None
    ):
        return False
    limit = _RANDOM_LITERAL_SCORE if _is_whole_literal(token) else _RANDOM_SCORE
    return pair_score(value) <= limit


def _is_random_literal(token: re.Match[str]) -> bool:
    """Vrai pour un littéral entier de casse mixte, avec chiffre, sans aspect de mot."""
    value = token.group()
    if not SHORT_TOKEN_MIN <= len(value) <= _UNUSUAL_MAX or not _is_whole_literal(token):
        return False
    return (
        any(char.isdigit() for char in value)
        and any(char.islower() for char in value)
        and any(char.isupper() for char in value)
        and "/" not in value
        and _NUMBER.search(value) is None
        and _INTEGRITY.match(value) is None
        and _NOT_RANDOM.match(value) is None
        and _HEX.fullmatch(value, _HEX_AFFIX) is None
        and common_pair_share(value) <= _LITERAL_PAIR_SHARE
        and _word_share(_CAMEL_WORD, value) < _LITERAL_MAX_WORDS
    )


def _random_adjustment(value: str) -> float:
    """Baisse du seuil base64 pour un jeton court d'aspect aléatoire, sinon 0."""
    if _has_unusual_pairs(value):
        return _UNUSUAL_ADJUSTMENT
    digits = sum(char.isdigit() for char in value)
    if digits < _RANDOM_MIN_DIGITS:
        return 0.0
    if _LOWER_TOKEN.fullmatch(value) is not None:
        low, high = _LOWER_DIGITS
        if (
            low <= digits / len(value) <= high
            and _HEX.fullmatch(value, _HEX_AFFIX) is None
            and _word_share(_LOWER_WORD, value) < _RANDOM_MAX_WORDS
        ):
            return _LOWER_ADJUSTMENT
        return 0.0
    if (
        SHORT_TOKEN_MAX < len(value) <= _RANDOM_MAX
        and any(char.islower() for char in value)
        and any(char.isupper() for char in value)
        and _NUMBER.search(value) is None
        and _INTEGRITY.match(value) is None
        and _word_share(_CAMEL_WORD, value) < _RANDOM_MAX_WORDS
    ):
        return _RANDOM_ADJUSTMENT
    return 0.0


def _hex_matches(
    token: re.Match[str],
    config: EntropyConfig,
    spans: _SignatureSpans,
    copies: frozenset[str],
    deadline: float | None,
) -> Iterator[SignatureMatch]:
    """Cherche les suites hex maximales même dans un jeton d'alphabet mixte.

    Le jeton a déjà passé la borne 4096 ; les affixes non hexadécimaux ne
    doivent pas imposer le seuil base64 à une charge hexadécimale.
    """
    for fragment in _HEX_FRAGMENT.finditer(token.group()):
        if deadline is not None and time.monotonic() > deadline:
            raise ScanError(_SCAN_ERROR)
        value = fragment.group()
        start = token.start() + fragment.start()
        if len(value) < config.min_length or spans.cover(start, start + len(value)):
            continue
        if any(value in known for known in copies):
            continue
        if shannon_entropy(value.encode("ascii")) >= config.hex_threshold:
            yield SignatureMatch(
                "high_entropy_hex",
                "entropy",
                value,
                start,
                source="entropy",
            )


def _prepare_line(  # noqa: PLR0913 - options internes nommées
    line: str,
    config: EntropyConfig,
    preceding_matches: tuple[SignatureMatch, ...],
    deadline: float | None,
    *,
    signature_free: bool = False,
    words: WordIndex | None = None,
) -> tuple[list[re.Match[str]], tuple[SignatureMatch, ...]]:
    """Valide et borne les jetons avant un unique appel aux signatures."""
    _validate_input(line, config, deadline)
    if not isinstance(preceding_matches, tuple) or any(
        not isinstance(match, SignatureMatch) for match in preceding_matches
    ):
        raise ScanError(_SCAN_ERROR)
    if deadline is not None and time.monotonic() > deadline:
        raise ScanError(_SCAN_ERROR)
    # Un seul parcours lexical, avant les signatures/Shannon : refus immédiat
    # d'un jeton trop long, et conservation des seuls candidats assez longs.
    # Une ligne de micro-jetons n'accumule donc pas une liste de matches.
    tokens = [
        token
        for token in _tokens(line, deadline)
        if token.end() - token.start() >= config.min_length
    ]
    if not tokens or signature_free:
        return tokens, ()
    return tokens, find_signature_matches(line, words)


def _entropy_matches(
    tokens: list[re.Match[str]],
    config: EntropyConfig,
    signatures: tuple[SignatureMatch, ...],
    deadline: float | None,
) -> Iterator[SignatureMatch]:
    spans = _SignatureSpans(signatures)
    window_copies = _window_copies(tokens, spans)
    for token in tokens:
        if deadline is not None and time.monotonic() > deadline:
            raise ScanError(_SCAN_ERROR)
        value = token.group()
        found_hex = False
        copies = window_copies.get(token.start(), frozenset())
        for match in _hex_matches(token, config, spans, copies, deadline):
            found_hex = True
            yield match
        if found_hex:
            continue
        if spans.cover(*token.span()) or spans.explains(line=token.string, span=token.span()):
            continue
        if any(
            value in known or (known in value and _only_affixes(value.split(known)))
            for known in copies
        ):
            continue
        hexadecimal = _HEX.fullmatch(value) is not None or _UUID.fullmatch(value) is not None
        if not hexadecimal and (_is_public_integrity(token) or _is_made_of_words(value)):
            continue
        threshold = config.hex_threshold if hexadecimal else config.base64_threshold
        if (
            not hexadecimal and SHORT_TOKEN_MIN <= len(value) <= SHORT_TOKEN_MAX
            and any(char.islower() for char in value) and any(char.isupper() for char in value)
            and any(char.isdigit() for char in value)
        ):
            threshold = max(
                0.0,
                threshold - max(
                    config.short_token_adjustment,
                    _random_adjustment(value) if config.short_token_adjustment > 0 else 0.0,
                ),
            )
        elif not hexadecimal and config.short_token_adjustment > 0:
            threshold = max(0.0, threshold - _random_adjustment(value))
        if not hexadecimal and config.short_token_adjustment > 0 and _is_random_literal(token):
            threshold = min(threshold, max(0.0, config.base64_threshold - _LITERAL_ADJUSTMENT))
        if (
            not hexadecimal and config.short_token_adjustment > 0
            and _SCORED_THRESHOLD < threshold <= _SCORED_CEILING and _has_random_sequence(token)
        ):
            threshold = _SCORED_THRESHOLD
        if shannon_entropy(value.encode("ascii")) >= threshold:
            yield SignatureMatch(
                "high_entropy_hex" if hexadecimal else "high_entropy_base64",
                "entropy",
                value,
                token.start(),
                source="entropy",
            )


def entropy_spans(
    text: str,
    config: EntropyConfig = DEFAULT_ENTROPY_CONFIG,
    *,
    skip: Callable[[re.Match[str]], bool] = lambda _token: False,
) -> Iterator[tuple[int, int]]:
    """Bornes des jetons que le scanner signalerait par entropie seule.

    Sert au masquage : ce que le scanner voit ne doit pas partir en clair. Un
    jeton hors borne est ignoré ici, le masquage a ses propres règles pour lui.
    """
    tokens = [
        token
        for token in _TOKEN.finditer(text)
        if config.min_length <= token.end() - token.start() <= MAX_TOKEN_LENGTH
        and not skip(token)
    ]
    for match in _entropy_matches(tokens, config, (), None):
        yield match.start, match.start + len(match.value)


def find_entropy_matches(
    line: str,
    config: EntropyConfig = DEFAULT_ENTROPY_CONFIG,
    preceding_matches: tuple[SignatureMatch, ...] = (),
    *,
    deadline: float | None = None,
) -> Iterator[SignatureMatch]:
    """Candidats entropie internes ; valeurs brutes à ne pas journaliser."""
    tokens, signatures = _prepare_line(line, config, preceding_matches, deadline)
    yield from _entropy_matches(tokens, config, signatures + preceding_matches, deadline)


def find_line_matches(  # noqa: PLR0913 - options internes nommées
    line: str,
    config: EntropyConfig = DEFAULT_ENTROPY_CONFIG,
    preceding_matches: tuple[SignatureMatch, ...] = (),
    *,
    deadline: float | None = None,
    signature_free: bool = False,
    words: WordIndex | None = None,
) -> Iterator[SignatureMatch]:
    """Entropie puis signatures, calculées une seule fois pour cette ligne.

    ``preceding_matches`` porte les signatures des fenêtres jointes ; leurs
    ``spans`` doivent être exprimés dans les coordonnées de ``line``.
    Surface interne sensible : les moteurs hachent les valeurs immédiatement.
    ``signature_free`` : l'appelant sait déjà qu'aucune signature n'est possible
    ici (:func:`may_have_signature`) ; l'entropie, elle, est toujours calculée.
    ``words`` : mots déjà jugés du même fichier.
    Le préflight borné précède toujours les signatures, même sans candidat
    entropie ; la deadline est revérifiée après les signatures.
    """
    tokens, signatures = _prepare_line(
        line, config, preceding_matches, deadline, signature_free=signature_free, words=words
    )
    if not tokens and not signature_free:
        signatures = find_signature_matches(line, words)
        if deadline is not None and time.monotonic() > deadline:
            raise ScanError(_SCAN_ERROR)
    yield from _entropy_matches(tokens, config, signatures + preceding_matches, deadline)
    yield from signatures


def check_multiline_overflow(
    line: str,
    following: str,
    config: EntropyConfig = DEFAULT_ENTROPY_CONFIG,
    *,
    deadline: float | None = None,
) -> None:
    """Refus conservateur d'une jointure incomplète, tous fournisseurs.

    Un délimiteur d'affectation sur l'une des lignes suffit à refuser :
    distinguer une affectation complète nécessiterait un parseur de langage.
    Sans affectation, un jeton de longueur candidate refuse aussi : un secret
    fragmenté peut avoir moins d'entropie que sa valeur reconstruite.
    """
    _validate_input(line, config, deadline)
    _validate_input(following, config, deadline)
    if deadline is not None and time.monotonic() > deadline:
        raise ScanError(_SCAN_ERROR)
    if any(delimiter in text for text in (line, following) for delimiter in (":", "=")):
        raise ScanError(_SCAN_ERROR)
    for text in (line, following):
        for token in _tokens(text, deadline):
            if token.end() - token.start() >= config.min_length:
                raise ScanError(_SCAN_ERROR)
