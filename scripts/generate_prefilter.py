"""Génère ``heimdall/scanner/signatures/prefilter_table.py`` (#327).

Pour chaque règle, l'arbre de sa regex donne les fragments de texte **sans
lesquels elle ne peut pas aboutir** : `akia`, `://`, un guillemet et un nom
sensible... Le moteur les cherche avec ``in`` avant de lancer la regex. Les
déduire, au lieu de les déclarer à la main, évite d'en oublier un et de rater
une fuite. Une partie non comprise de la regex ne donne aucune condition.

    python scripts/generate_prefilter.py          # réécrit la table
    python scripts/generate_prefilter.py --check  # code 1 si elle est périmée

Condition d'une règle : tuple de clauses, toutes nécessaires. Une clause est un
``frozenset`` de fragments (un au moins est présent) ou un tuple de conditions
(une au moins est remplie), pour une alternative de la regex.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from pathlib import Path
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser as sre_parser  # type: ignore[attr-defined]
from typing import Any

from heimdall.scanner.signatures import RULES
from heimdall.scanner.signatures.prefilter import (
    Clause,
    Condition,
    regex_digest,
    split_after_key,
)

TABLE = Path(__file__).resolve().parents[1] / "heimdall/scanner/signatures/prefilter_table.py"
_MAX_STRINGS = 128
_MAX_CHARS = 12
_MAX_OPTIONAL = 16
_ASCII = 128
_NAME_CHARACTER = re.compile(r"[\w.\-]")

#: Textes exacts possibles d'un morceau de regex, ``None`` s'ils ne sont pas énumérables.
Exact = frozenset[str] | None
_EMPTY: frozenset[str] = frozenset({""})


def _minimal(strings: Iterable[str]) -> frozenset[str]:
    """Retire tout fragment qui en contient un autre : le plus court suffit."""
    kept: list[str] = []
    for text in sorted(set(strings), key=lambda item: (len(item), item)):
        if not any(other in text for other in kept):
            kept.append(text)
    return frozenset(kept)


def _flat(clause: Clause) -> frozenset[str]:
    """Fragments dont un au moins est présent si la clause est remplie."""
    if isinstance(clause, frozenset):
        return clause
    return _minimal(text for option in clause for text in best(option))


def _score(strings: frozenset[str]) -> tuple[int, int, list[str]]:
    return min(map(len, strings)), -len(strings), sorted(strings)


def best(condition: Condition) -> frozenset[str]:
    """Clause la plus sélective d'une condition non vide."""
    return max((_flat(clause) for clause in condition), key=_score)


def _order(clause: Clause) -> tuple[bool, tuple[int, int, list[str]]]:
    return isinstance(clause, frozenset), _score(_flat(clause))


def _merge(clauses: Iterable[Clause]) -> Condition:
    """Dédoublonne, retire les clauses impliquées et met la plus sélective d'abord."""
    unique = set(clauses)
    sets = [clause for clause in unique if isinstance(clause, frozenset)]
    kept = [
        clause
        for clause in unique
        if not (isinstance(clause, frozenset) and any(other < clause for other in sets))
    ]
    return tuple(sorted(kept, key=_order, reverse=True))


def _characters(items: Any) -> Exact:
    found: set[str] = set()
    for operator, argument in items:
        if operator is sre.LITERAL:
            codes: Iterable[int] = (argument,)
        elif operator is sre.RANGE and argument[1] < _ASCII:
            codes = range(argument[0], argument[1] + 1)
        else:
            return None  # négation, catégorie Unicode : ensemble non énuméré
        for code in codes:
            if code >= _ASCII:
                return None
            found.add(chr(code).lower())
    return frozenset(found) if len(found) <= _MAX_CHARS else None


def _sequence(nodes: Any) -> tuple[Exact, list[Clause]]:
    current: frozenset[str] = _EMPTY
    exact = True
    clauses: list[Clause] = []
    for node in nodes:
        strings, required = _node(*node)
        clauses.extend(required)
        if strings is not None and len(current) * len(strings) <= _MAX_STRINGS:
            current = frozenset(left + right for left in current for right in strings)
            continue
        exact = False
        if "" not in current:
            clauses.append(_minimal(current))
        current = strings if strings is not None else _EMPTY
    if exact:
        return current, clauses
    if "" not in current:
        clauses.append(_minimal(current))
    return None, clauses


def _required(nodes: Any) -> list[Clause]:
    strings, clauses = _sequence(nodes)
    if strings is not None and "" not in strings:
        clauses = [*clauses, _minimal(strings)]
    return clauses


def _branch(options: Any) -> tuple[Exact, list[Clause]]:
    results = [_sequence(option) for option in options]
    if all(strings is not None and not clauses for strings, clauses in results):
        union = frozenset().union(*(strings or _EMPTY for strings, _ in results))
        if len(union) <= _MAX_STRINGS:
            return union, []
    conditions = tuple(_merge(_required(option)) for option in options)
    if not all(conditions):
        return None, []
    if all(len(item) == 1 and isinstance(item[0], frozenset) for item in conditions):
        return None, [_minimal(text for item in conditions for text in _flat(item[0]))]
    return None, [conditions]


def _repeat(argument: Any) -> tuple[Exact, list[Clause]]:
    low, high, nodes = argument
    strings, clauses = _sequence(nodes)
    if low == 0:
        if high == 1 and strings is not None and len(strings) <= _MAX_OPTIONAL:
            return strings | _EMPTY, []
        return None, []
    if low == high and strings is not None and len(strings) ** low <= _MAX_OPTIONAL:
        result = _EMPTY
        for _ in range(low):
            result = frozenset(left + right for left in result for right in strings)
        return result, clauses
    return None, _required(nodes)


def _node(operator: Any, argument: Any) -> tuple[Exact, list[Clause]]:  # noqa: PLR0911
    if operator is sre.LITERAL:
        return (frozenset({chr(argument).lower()}) if argument < _ASCII else None), []
    if operator is sre.IN:
        return _characters(argument), []
    if operator is sre.SUBPATTERN:
        return _sequence(argument[3])
    if operator is sre.ATOMIC_GROUP:
        return _sequence(argument)
    if operator is sre.BRANCH:
        return _branch(argument[1])
    if operator in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
        return _repeat(argument)
    if operator is sre.ASSERT:
        # Assertion positive : son contenu est dans la ligne, mais n'avance pas.
        return _EMPTY, _required(argument[1])
    if operator in (sre.ASSERT_NOT, sre.AT):
        return _EMPTY, []
    return None, []


def condition_for(regex: str) -> Condition:
    """Clauses nécessaires à toute correspondance de ``regex``, en minuscules."""
    return _merge(_required(sre_parser.parse(regex)))


def _is_outside_names(operator: Any, argument: Any) -> bool:
    """Vrai si cet élément d'un ensemble n'accepte aucun caractère de nom."""
    if operator is sre.LITERAL:
        return _NAME_CHARACTER.match(chr(argument)) is None
    if operator is sre.RANGE:
        return all(
            _NAME_CHARACTER.match(chr(code)) is None
            for code in range(argument[0], argument[1] + 1)
        )
    return operator is sre.CATEGORY and argument is sre.CATEGORY_SPACE


def _starts_outside_names(nodes: Any) -> bool | None:  # noqa: PLR0911
    """Vrai si le premier caractère lu ne peut pas prolonger un nom (`\\w`, `.`, `-`).

    ``None`` si le morceau peut être vide : la réponse dépend de la suite.
    """
    for operator, argument in nodes:
        if operator is sre.ASSERT and argument[0] > 0 and _starts_outside_names(argument[1]):
            return True  # `(?=[({])` : le caractère suivant est imposé sans être lu
        if operator in (sre.ASSERT, sre.ASSERT_NOT, sre.AT):
            continue
        if operator is sre.LITERAL:
            return _NAME_CHARACTER.match(chr(argument)) is None
        if operator is sre.IN:
            return all(_is_outside_names(*item) for item in argument)
        if operator is sre.SUBPATTERN:
            result = _starts_outside_names(argument[3])
        elif operator is sre.BRANCH:
            results = [_starts_outside_names(option) for option in argument[1]]
            if False in results:
                return False
            result = None if None in results else True
        elif operator in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            result = _starts_outside_names(argument[2])
            if result and argument[0] == 0:
                result = None
        else:
            return False
        if result is not None:
            return result
    return None


def is_named(regex: str) -> bool:
    """Vrai si la fin de la regex se teste au bout du nom, sans rien perdre."""
    parts = split_after_key(regex)
    return parts is not None and _starts_outside_names(sre_parser.parse("".join(parts))) is True


def _render_set(strings: frozenset[str]) -> str:
    return "frozenset({" + ", ".join(repr(text) for text in sorted(strings)) + "})"


def _render(condition: Condition, names: dict[frozenset[str], str]) -> str:
    parts = []
    for clause in condition:
        if isinstance(clause, frozenset):
            parts.append(names[clause])
        else:
            options = [_render(option, names) for option in clause]
            parts.append("(" + ", ".join(options) + ",)")
    return "(" + ", ".join(parts) + ",)"


def _sets(condition: Condition) -> Iterable[frozenset[str]]:
    for clause in condition:
        if isinstance(clause, frozenset):
            yield clause
        else:
            for option in clause:
                yield from _sets(option)


def render_table() -> str:
    conditions = {rule.id: condition_for(rule.regex) for rule in RULES}
    unique = sorted(
        {item for condition in conditions.values() for item in _sets(condition)}, key=sorted
    )
    names = {item: f"_{index}" for index, item in enumerate(unique)}
    lines = [
        '"""Fragments obligatoires de chaque règle (#327). Fichier généré : ne pas modifier.',
        "",
        "Régénérer avec ``python scripts/generate_prefilter.py`` après tout changement de règle.",
        '"""',
        "",
        "# ruff: noqa: E501, S105",
        "from __future__ import annotations",
        "",
        "from typing import TYPE_CHECKING, Final",
        "",
        "if TYPE_CHECKING:",
        "    from heimdall.scanner.signatures.prefilter import Entry",
        "",
        *(f"{names[item]} = {_render_set(item)}" for item in unique),
        "",
        "#: Par règle : empreinte de sa regex, condition nécessaire, suite du nom testable.",
        "CONDITIONS: Final[dict[str, Entry]] = {",
    ]
    for rule in RULES:
        condition = conditions[rule.id]
        body = _render(condition, names) if condition else "()"
        digest = regex_digest(rule.regex)
        lines.append(f'    "{rule.id}": ("{digest}", {body}, {is_named(rule.regex)}),')
    return "\n".join([*lines, "}", ""])


def main(argv: list[str]) -> int:
    table = render_table()
    if argv == ["--check"]:
        current = TABLE.read_text(encoding="utf-8") if TABLE.exists() else ""
        if current != table:
            print("table périmée : lancer python scripts/generate_prefilter.py")
            return 1
        return 0
    if argv:
        print("usage : generate_prefilter.py [--check]")
        return 2
    TABLE.write_text(table, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
