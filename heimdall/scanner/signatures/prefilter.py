"""Choix des règles à lancer sur une ligne, avant toute regex (#327).

Lancer 92 regex sur chaque ligne coûtait presque tout le temps d'un scan, alors
qu'une ligne ordinaire n'en concerne aucune. Chaque règle a une **condition
nécessaire** : des fragments sans lesquels sa regex ne peut pas aboutir. Les
chercher avec ``in`` est bien moins cher. La regex reste seule juge du résultat.

Les conditions sont déduites des regex par ``scripts/generate_prefilter.py`` et
rangées dans ``prefilter_table``. L'empreinte de la regex les accompagne : une
règle modifiée ou absente de la table est toujours lancée, jamais oubliée.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from itertools import pairwise
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from heimdall.scanner.signatures.model import Rule

#: Une clause : un des fragments est présent, ou une des conditions est remplie.
Clause = frozenset[str] | tuple["Condition", ...]
#: Une condition : toutes ses clauses sont remplies.
Condition = tuple[Clause, ...]
#: Empreinte de la regex, condition nécessaire, et vrai si la suite du nom est testable.
Entry = tuple[str, Condition, bool]

#: Lettres non ASCII que ``(?i)`` confond avec une lettre ASCII (İ, ı, ſ, K) :
#: ``lower()`` seul ne les ramène pas toutes, et le filtre raterait un secret.
_CASE_VARIANTS: Final[dict[int, str]] = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}
#: Taille des sous-chaînes par lesquelles un fragment est retrouvé dans un mot.
_TRIGRAM: Final[int] = 3
_MAX_SELECTIONS: Final[int] = 4096
_MAX_ANSWERS: Final[int] = 16384

#: Mots déjà vus dans un fichier, et clauses que chacun remplit (un bit par clause).
WordIndex = dict[str, int]
#: Condition compilée : bits exigés, puis alternatives dont une au moins est remplie.
_Compiled = tuple[int, tuple[tuple["_Compiled", ...], ...]]


def regex_digest(regex: str) -> str:
    """Empreinte courte qui lie une condition à la regex dont elle est déduite."""
    return hashlib.blake2b(regex.encode("utf-8"), digest_size=8).hexdigest()


def normalize(line: str) -> str:
    """Texte dans lequel chercher les fragments : minuscules, lettres trompeuses ramenées."""
    return (line if line.isascii() else line.translate(_CASE_VARIANTS)).lower()


#: Suite de caractères de nom. Une clé reconnue par une règle finit toujours au
#: bout d'une telle suite ; aucune liste de noms à tenir à jour ici.
NAME: Final[re.Pattern[str]] = re.compile(r"[\w.\-]+")


def split_after_key(regex: str) -> tuple[str, str] | None:
    """Coupe une regex après son groupe ``key`` : (options globales, suite)."""
    start = regex.find("(?P<key>")
    if start < 0:
        return None
    depth, index, in_class = 0, start, False
    while index < len(regex):
        character = regex[index]
        if character == "\\":
            index += 1
        elif in_class:
            in_class = character != "]"
        elif character == "[":
            in_class = True
            # Un `]` placé en tête d'ensemble y est un caractère ordinaire.
            index += 2 if regex.startswith("^]", index + 1) else regex.startswith("]", index + 1)
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                flags = re.match(r"\(\?[a-z]+\)", regex)
                return (flags[0] if flags else ""), regex[index + 1 :]
        index += 1
    return None


def _is_met(condition: _Compiled, met: int) -> bool:
    """Vrai si les bits ``met`` remplissent toute la condition."""
    required, alternatives = condition
    if met & required != required:
        return False
    for options in alternatives:
        for option in options:
            if _is_met(option, met):
                break
        else:
            return False
    return True


def _pieces(text: str, *, every_size: bool = False) -> set[str]:
    """Trigrammes de ``text`` ; ``every_size`` ajoute ses couples et ses caractères."""
    size = min(_TRIGRAM, len(text))
    pieces = {text[start : start + size] for start in range(len(text) - size + 1)}
    if every_size:
        pieces.update(text)
        pieces.update(map("".join, pairwise(text)))
    return pieces


def _all_bits(condition: _Compiled) -> int:
    """Bits dont dépend la réponse de :func:`_is_met`."""
    bits, alternatives = condition
    for options in alternatives:
        for option in options:
            bits |= _all_bits(option)
    return bits


class Prefilter:
    """Sélection des règles d'un registre fixe, dans l'ordre de ce registre.

    Chaque mot d'une ligne donne un entier : un bit par clause qu'il remplit. Les
    règles partagent les mêmes clauses et un fichier répète les mêmes mots : une
    ligne ordinaire se juge en réunissant des réponses déjà connues.
    """

    __slots__ = ("_clauses", "_grams", "_known", "_names", "_required", "_selections", "_tails")

    def __init__(self, rules: Sequence[Rule], table: dict[str, Entry]) -> None:
        self._clauses: dict[frozenset[str], int] = {}
        # Par règle : bits exigés, puis la condition complète si elle a des alternatives.
        self._required: list[tuple[int, int, _Compiled | None]] = []
        # Règles dont le nom sensible est suivi d'une forme précise (`= "`, `>`...).
        self._names: dict[int, str] = {}
        self._tails: dict[int, re.Pattern[str]] = {}
        for index, rule in enumerate(rules):
            digest, condition, named = table.get(rule.id, ("", (), False))
            if digest != regex_digest(rule.regex):
                condition, named = (), False
            if named:
                self._names[index] = rule.regex
            compiled = self._compile(condition)
            relevant = _all_bits(compiled)
            self._required.append((compiled[0], relevant, compiled if compiled[1] else None))
        self._grams = self._index_fragments()
        # Combinaison de clauses remplies : règles permises. Aucun texte n'y entre.
        self._selections: dict[int, tuple[int, ...]] = {}
        self._known: dict[tuple[int, int], bool] = {}

    def _compile(self, condition: Condition) -> _Compiled:
        required = 0
        alternatives = []
        for clause in condition:
            if isinstance(clause, tuple):
                alternatives.append(tuple(self._compile(option) for option in clause))
                continue
            # Un mot n'a pas d'espace : `"docker "` se cherche comme `"docker"`.
            # Un fragment tout en espaces ne filtre rien, la clause est ignorée.
            parts = frozenset(max(text.split() or [""], key=len) for text in clause)
            if "" not in parts:
                required |= self._clauses.setdefault(parts, 1 << len(self._clauses))
        return required, tuple(alternatives)

    def _index_fragments(self) -> dict[str, tuple[tuple[str, int], ...]]:
        """Range chaque fragment sous sa sous-chaîne la moins partagée."""
        bits: dict[str, int] = {}
        for parts, bit in self._clauses.items():
            for fragment in parts:
                bits[fragment] = bits.get(fragment, 0) | bit
        pieces = {fragment: _pieces(fragment) for fragment in bits}
        shared = Counter(piece for found in pieces.values() for piece in found)
        grams: dict[str, list[tuple[str, int]]] = {}
        for fragment, bit in sorted(bits.items()):
            rarest = min(pieces[fragment], key=lambda piece: (shared[piece], piece))
            grams.setdefault(rarest, []).append((fragment, bit))
        return {piece: tuple(found) for piece, found in grams.items()}

    def _met_by(self, word: str) -> int:
        """Bits des clauses dont un fragment figure dans ``word``."""
        met = 0
        for piece in self._grams.keys() & _pieces(word, every_size=True):
            for fragment, bit in self._grams[piece]:
                if fragment in word:
                    met |= bit
        return met

    def possible(self, text: str, words: WordIndex | None = None) -> tuple[int, ...]:
        """Rangs des règles dont les fragments figurent dans ``text`` (normalisé).

        Une règle possible dans un morceau de ``text`` l'est aussi dans ``text`` :
        la réponse vide d'une paire de lignes vaut donc pour chacune des deux.

        ``words`` garde la réponse de chaque mot déjà vu ; l'appelant le crée par
        fichier, pour qu'aucun mot ne survive au texte dont il vient.
        """
        if words is None:
            words = {}
        met = 0
        for word in text.split():
            found = words.get(word)
            if found is None:
                found = words[word] = self._met_by(word)
            met |= found
        selected = self._selections.get(met)
        if selected is None:
            if len(self._selections) >= _MAX_SELECTIONS:
                self._selections.clear()
            selected = self._selections[met] = tuple(
                index
                for index, (required, relevant, condition) in enumerate(self._required)
                if met & required == required
                and (condition is None or self._answer(index, condition, met & relevant))
            )
        return selected

    def _answer(self, index: int, condition: _Compiled, met: int) -> bool:
        """:func:`_is_met`, dont la réponse est gardée : peu de cas se répètent sans fin."""
        answer = self._known.get((index, met))
        if answer is None:
            if len(self._known) >= _MAX_ANSWERS:
                self._known.clear()
            answer = self._known[index, met] = _is_met(condition, met)
        return answer

    def candidates(self, line: str, words: WordIndex | None = None) -> tuple[int, ...]:
        """Rangs des règles à lancer sur ``line`` : fragments, puis suite du nom.

        La suite du nom dépend de ce qui la borde : cette réponse-ci ne vaut que
        pour la ligne exacte, jamais pour une ligne jointe ou coupée.
        """
        text = normalize(line)
        selected = self.possible(text, words)
        if self._names.keys().isdisjoint(selected):
            return selected
        ends = [match.end() for match in NAME.finditer(text)]
        return tuple(
            index
            for index in selected
            if index not in self._names or self._is_followed(index, line, ends)
        )

    def _is_followed(self, index: int, line: str, ends: list[int]) -> bool:
        """Vrai si un nom est suivi de ce que la règle exige après lui.

        Essayer la regex entière à chaque position de la ligne coûte cent fois
        plus cher que d'essayer sa fin, une fois, au bout de chaque nom.
        """
        tail = self._tails.get(index)
        if tail is None:
            parts = split_after_key(self._names[index])
            tail = self._tails[index] = re.compile("".join(parts or ("", "")))
        return any(tail.match(line, end) for end in ends)
