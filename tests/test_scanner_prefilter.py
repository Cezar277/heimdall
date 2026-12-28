"""Filtre des règles (#327) : plus rapide, sans jamais écarter une détection."""

from __future__ import annotations

import random
import re
import subprocess
import sys
from pathlib import Path
from re import _constants as sre
from re import _parser as sre_parser

import pytest

from heimdall.scanner import signatures as registry
from heimdall.scanner.detect import Scanner
from heimdall.scanner.errors import ScanError
from heimdall.scanner.signatures import RULES, find_signature_matches, may_have_signature
from heimdall.scanner.signatures.prefilter import (
    NAME,
    Prefilter,
    normalize,
    regex_digest,
    split_after_key,
)
from heimdall.scanner.signatures.prefilter_table import CONDITIONS

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts/generate_prefilter.py"
FILTER = registry._PREFILTER
_CLASSES = {
    sre.CATEGORY_DIGIT: "0123456789",
    sre.CATEGORY_WORD: "aZ_9é",
    sre.CATEGORY_SPACE: " \t",
    sre.CATEGORY_NOT_SPACE: "aZ9!é",
    sre.CATEGORY_NOT_WORD: " -",
    sre.CATEGORY_NOT_DIGIT: "aZ",
}


def _pick(items, rng):
    negated = items[0][0] is sre.NEGATE
    if negated:
        pool = [c for c in "aZ9_-./ :é#!" if not any(_accepts(item, c) for item in items[1:])]
        return rng.choice(pool or ["\u00b7"])
    operator, argument = rng.choice(items)
    if operator is sre.LITERAL:
        return chr(argument)
    if operator is sre.RANGE:
        return chr(rng.randint(*argument))
    return rng.choice(_CLASSES[argument])


def _accepts(item, char):
    operator, argument = item
    if operator is sre.LITERAL:
        return chr(argument).lower() == char.lower()
    if operator is sre.RANGE:
        return any(argument[0] <= ord(c) <= argument[1] for c in (char.lower(), char.upper()))
    if argument is sre.CATEGORY_SPACE:
        return char.isspace()
    if argument is sre.CATEGORY_DIGIT:
        return char.isdigit()
    if argument is sre.CATEGORY_WORD:
        return char.isalnum() or char == "_"
    return False


def _sample(nodes, rng):  # noqa: PLR0912 - un cas par nœud de regex
    """Texte tiré au hasard dans une regex ; les assertions sont ignorées."""
    out = []
    for operator, argument in nodes:
        if operator is sre.LITERAL:
            out.append(chr(argument))
        elif operator is sre.NOT_LITERAL:
            out.append("a" if argument != ord("a") else "b")
        elif operator is sre.ANY:
            out.append("a")
        elif operator is sre.IN:
            out.append(_pick(argument, rng))
        elif operator is sre.SUBPATTERN:
            out.append(_sample(argument[3], rng))
        elif operator is sre.ATOMIC_GROUP:
            out.append(_sample(argument, rng))
        elif operator is sre.BRANCH:
            out.append(_sample(rng.choice(argument[1]), rng))
        elif operator in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
            low, high, inner = argument
            count = rng.randint(low, min(int(high), low + 12))
            out.append("".join(_sample(inner, rng) for _ in range(count)))
    return "".join(out)


def _case(text, rng):
    swap = {"i": "ıİ", "s": "ſ", "k": "\u212a"}
    kind = rng.randrange(4)
    if kind == 1:
        return text.upper()
    if kind == 2:
        return "".join(
            rng.choice(swap.get(char.lower(), char)) if rng.random() < 0.3 else char
            for char in text
        )
    return text


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)
def test_every_text_a_rule_accepts_passes_the_filter(rule):
    """Textes tirés dans la regex même de la règle, casse et variantes comprises."""
    rng = random.Random(rule.id)  # noqa: S311
    index = RULES.index(rule)
    tree = sre_parser.parse(rule.regex)
    found = 0
    for _ in range(400):
        line = _case(_sample(tree, rng), rng)
        if rng.random() < 0.3:
            line = f'x = 1; {line} # {rng.choice(["fin", "token", "PASS ="])}'
        if rule._pattern.search(line) is None:
            continue
        found += 1
        assert index in FILTER.candidates(line)
    line = rule.positive_example
    for text in (line, line.upper(), line.lower(), "\u00e9 " + line, line * 3):
        if rule._pattern.search(text):
            found += 1
            assert index in FILTER.candidates(text)
    assert found


def test_every_positive_example_cut_at_each_position_gives_the_same_matches(monkeypatch):
    lines = []
    for rule in RULES:
        example = rule.positive_example
        lines += [example, example.upper(), example.replace("=", " = "), f"({example})"]
        lines += [example[:cut] for cut in range(4, len(example), 3)]
        lines += [example[cut:] for cut in range(0, len(example) - 4, 3)]
    filtered = [find_signature_matches(line) for line in lines]
    monkeypatch.setattr(registry, "_PREFILTER", Prefilter(RULES, {}))
    assert [find_signature_matches(line) for line in lines] == filtered


def test_table_is_up_to_date_and_covers_every_rule():
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(GENERATOR), "--check"], capture_output=True, text=True, check=False,
        env={"PYTHONPATH": str(ROOT)},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert set(CONDITIONS) == {rule.id for rule in RULES}
    assert all(CONDITIONS[rule.id][0] == regex_digest(rule.regex) for rule in RULES)
    assert all(condition for _digest, condition, _named in CONDITIONS.values())


def test_unknown_or_modified_rule_is_always_run():
    changed = {name: ("0" * 16, *entry[1:]) for name, entry in CONDITIONS.items()}
    for table in ({}, changed):
        assert Prefilter(RULES, table).candidates("rien") == tuple(range(len(RULES)))


def test_normalize_maps_every_letter_python_confuses_with_ascii():
    """Tous les caractères Unicode que ``(?i)`` accepte pour une lettre ASCII."""
    letters = re.compile("(?i)[a-z]")
    for code in range(sys.maxunicode + 1):
        char = chr(code)
        if letters.fullmatch(char):
            normal = normalize(char)
            assert re.fullmatch("[a-z]", normal)
            assert re.fullmatch(normal, char, re.IGNORECASE)
        assert len(normalize(char)) == 1


def test_a_word_reaches_the_end_of_every_accepted_key():
    rng = random.Random(327)  # noqa: S311
    checked = 0
    for rule in RULES:
        if not CONDITIONS[rule.id][2]:
            continue
        assert split_after_key(rule.regex) is not None
        tree = sre_parser.parse(rule.regex)
        for _ in range(400):
            line = _case(_sample(tree, rng), rng)
            for match in rule._pattern.finditer(line):
                checked += 1
                ends = {name.end() for name in NAME.finditer(normalize(line))}
                assert match.end("key") in ends
    assert checked > 100


def test_a_cold_pair_of_lines_is_cold_for_each_line():
    """La réponse d'une paire jointe dispense d'analyser ses deux lignes."""
    rng = random.Random(7)  # noqa: S311
    lines = [rule.positive_example for rule in RULES] + ["", "x = 1", "return value"]
    for _ in range(3000):
        left, right = rng.choice(lines), rng.choice(lines)
        cut = rng.randrange(len(left) + 1)
        for first, second in ((left, right), (left[:cut], left[cut:])):
            if not may_have_signature(first + second):
                assert not find_signature_matches(first)
                assert not find_signature_matches(second)


def test_a_line_whose_value_only_ends_alone_is_still_found_in_a_file(tmp_path):
    """Collée à la suivante, la valeur devient trop longue : seule, elle compte."""
    secret = "Zq7" + "xK9w" * 20
    (tmp_path / "a.env").write_text(f"DB_PASSWORD={secret}\n{'b7' * 150}\n")
    assert any(f.line == 1 for f in Scanner(tmp_path).scan())


def test_word_index_is_reused_without_changing_the_answer():
    words: dict[str, int] = {}
    lines = [rule.positive_example for rule in RULES]
    first = [find_signature_matches(line, words) for line in lines]
    assert words
    assert [find_signature_matches(line, words) for line in lines] == first
    assert [find_signature_matches(line) for line in lines] == first


def test_filter_keeps_no_text_after_the_call():
    find_signature_matches('password = "UniqueMarker9x!"')
    state = repr([getattr(FILTER, name) for name in Prefilter.__slots__])
    assert "uniquemarker9x" not in state.lower()


def test_non_text_line_is_refused_before_the_filter():
    for line in (None, b"password", 3):
        with pytest.raises(ScanError):
            find_signature_matches(line)
