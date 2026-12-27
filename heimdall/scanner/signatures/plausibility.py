"""Second étage des règles heuristiques : écarter ce qui n'est pas un littéral secret.

Les formats dédiés (AWS, GitHub, PEM, URL avec identifiants...) bloquent
directement. Les règles fondées sur un **nom** sensible sont larges ; elles
passent ici. Sont écartés : les noms dont le suffixe décrit autre chose qu'un
secret (``password_hint``), les expressions de code (``cfg.password``), les
annotations de type, les références et les phrases d'interface.

Une valeur écartée ici reste soumise à l'entropie : une vraie clé aléatoire
rangée sous ``token_name`` est toujours signalée.
"""

from __future__ import annotations

import re
from typing import Final

_FLAGS = re.IGNORECASE | re.ASCII
# Dernier mot du nom, séparé (`token_url`) ou collé en casse chameau (`tokenUrl`).
_DESCRIPTIVE_SUFFIX: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<=[_.\- ])|(?<=[a-z0-9])(?=[A-Z]))"
    r"(?i:headers?|labels?|names?|stores?|storage|types?|kind|class|paths?|urls?|uris?|endpoints?"
    r"|msg|messages?|notes?|hints?|counts?|ttl|files?|filename|dir|directory|env|id|field(?:_?id)?"
    r"|input|regex|pattern|polic(?:y|ies)|rules?|algo(?:rithm)?|length|len|min|max|limits?"
    r"|expir(?:y|es|ation|es_?in|es_?at)|placeholder|ref|title|description|format|method|enabled"
    r"|required|errors?|scopes?|issuer|audience|roles?|provider|manager|timeout|size|status|state"
    r"|column|prompt|lifetime|age|usage|help|tooltip|mode|version|strength|visibility)\Z"
)
_GLUED_SUFFIX: Final[re.Pattern[str]] = re.compile(r"(?:manager|izer|ization)\Z", _FLAGS)
# `max_tokens = 4096`, `token_total: 12` : une quantité, pas un code secret.
_QUANTITY_NAME: Final[re.Pattern[str]] = re.compile(
    r"tokens\Z|(?:\A|[_.-])(?:max|min|num|total|nb|n)[_.-]", _FLAGS
)
_QUANTITY: Final[re.Pattern[str]] = re.compile(r"[0-9][0-9_.,]*[a-z%]{0,10}", _FLAGS)
# Mot de passe rangé sous un nom trompeur : signe rare, lettres et chiffres, sans
# espace ni ponctuation d'expression régulière ou de chemin.
_STRONG_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?=[^0-9]*[0-9])(?=[^A-Za-z]*[A-Za-z])(?=[^!$&%#@?*]*[!$&%#@?*])[^\s/()<>{}\[\]^\\|:]{8,64}"
)

_DOTTED: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)+", re.ASCII)
_CODE_ROOT: Final[re.Pattern[str]] = re.compile(
    r"(?:self|this|cls|settings|config|conf|cfg|vars?|locals?|data|env|args|opts|options|params"
    r"|request|req|response|res|module|vault|secrets|ctx|context|props|state|process|os|event"
    r"|user|client|session|credentials?|creds|account)\Z",
    _FLAGS,
)
_SENSITIVE_WORD: Final[re.Pattern[str]] = re.compile(
    r"pass(?:word|wd|phrase)?|pwd|mdp|secret|token|key|cred", re.IGNORECASE
)
_CALL_OR_INDEX: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][\w.:]+[(\[]", re.ASCII)
# Un jeton ou une clé d'API porte des chiffres ; `token = Whitespace` est du code.
_TOKEN_NAME: Final[re.Pattern[str]] = re.compile(r"(?:token|auth|key)\Z", _FLAGS)
_SHORT_IDENTIFIER: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_]{1,24}", re.ASCII)
_CONCATENATED: Final[re.Pattern[str]] = re.compile(r"[ \t]{1,4}[+?][ \t]")
_VARIABLE: Final[re.Pattern[str]] = re.compile(
    r"\$(?:\{[^}]*\}?|\(.*|[A-Za-z_]\w*(?:\[.*)?|\{\{.*)|\$?\{\{.*|%\(\w+\)s|%[A-Za-z_]\w*%"
)
_ANNOTATION_BEFORE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_][ \t]{0,8}\??:[ \t]{0,8}\Z")
_ANNOTATION_AFTER: Final[re.Pattern[str]] = re.compile(
    r"\]{0,3}[ \t]{0,8}(?:=(?!=)|\|[ \t]|\)[ \t]{0,4}(?:->|:|\{|=>))"
)
_TYPE_NAME: Final[re.Pattern[str]] = re.compile(r"&?(?:mut )?[A-Za-z_][\w.:]*", re.ASCII)
_YAML_TAG: Final[re.Pattern[str]] = re.compile(
    r"!(?:vault|secret|env_var|include|reference|Ref|GetAtt|Sub|ImportValue|Join)\b"
)

# Phrase d'interface : plusieurs mots séparés par des espaces, dont un terme de
# consigne ou d'erreur. Un simple mot grammatical ne suffit pas : une phrase de
# passe (`the-quick-brown-fox`, `mon mot de passe prod`) en contient aussi.
_WORD: Final[re.Pattern[str]] = re.compile(r"[^\W\d_]+(?:['’][^\W\d_]+)*")
_INTERFACE_WORDS: Final[frozenset[str]] = frozenset(
    "doit doivent veuillez saisir saisissez entrez choisissez requis requise obligatoire"
    " invalide incorrect incorrecte expiré expirée caractères caractère lettres oublié oubliée"
    " confirmez confirmer réinitialiser"
    " must should required enter please choose invalid incorrect expired cannot least"
    " characters chars letters forgot forgotten confirm reset missing optional docs see"
    " failed match".split()
)
_MIN_SENTENCE_WORDS = 3
# Constante factice (`MOCK_TOKEN_FOR_TESTS_ONLY`) : majuscules, sans aucun chiffre.
_PLACEHOLDER_CONSTANT: Final[re.Pattern[str]] = re.compile(
    r"(?=(?:[A-Z]{1,24}_){0,8}(?:MOCK|FAKE|DUMMY|EXAMPLE|PLACEHOLDER|SAMPLE|TESTS?|YOUR)(?:_|\Z))"
    r"[A-Z]{1,24}(?:_[A-Z]{1,24}){2,8}"
)

_PLAIN_URL: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9+.-]{1,16}://[^\s@?#]{1,512}", _FLAGS)
_ROUTE: Final[re.Pattern[str]] = re.compile(
    r"/(?:[A-Za-z0-9_.{}:-]{1,40}/){0,12}[a-z0-9_.{}-]{0,24}"
)
# Littéral qui sert d'indice (`headers["X-Token"]`) ou d'attribut HTML neutre.
_SUBSCRIPT_BEFORE: Final[re.Pattern[str]] = re.compile(r"[\w)\]]\[[bru]?[\"']\Z", re.IGNORECASE)
_MARKUP_BEFORE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9])(?:id|name|for|class|type|href|autocomplete|htmlFor|aria-[a-z]{1,20})"
    r"[ \t]{0,2}=[ \t]{0,2}\{?[\"']\Z",
    re.IGNORECASE,
)
_IDENTIFIER_VALUE: Final[re.Pattern[str]] = re.compile(
    r"#?(?:[A-Za-z]{1,24}[_-]){0,6}(?:pass(?:word|wd|phrase)|pwd|mdp|secret|token|key)"
    r"(?:[_-][A-Za-z]{1,24}){0,6}[_-]?[0-9]{0,2}",
    _FLAGS,
)
_ASSIGNED_NAME: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.-])(?P<key>[\w.-]{1,60})[\"']?\]?[ \t]{0,8}(?::=|=>|[:=])[ \t]{0,8}"
    r"[bru]?[\"'`]\Z"
)
_WINDOW = 80
_MIN_VALUE = 4


def _is_sentence(value: str) -> bool:
    words = _WORD.findall(value.casefold())
    return (
        len(value.split()) >= _MIN_SENTENCE_WORDS
        and len(words) >= _MIN_SENTENCE_WORDS
        and not _INTERFACE_WORDS.isdisjoint(words)
    )


def _is_reference(value: str) -> bool:
    return value.startswith(("${", "{{", "$(", "<%")) or _VARIABLE.fullmatch(value) is not None


def _is_code(value: str, before: str, after: str) -> bool:
    """Vrai si une valeur **sans guillemets** est une expression, pas un littéral."""
    if _is_reference(value) or _YAML_TAG.match(value) or "</" in value:
        return True
    if _CALL_OR_INDEX.match(value) or value.startswith(("[", "{", "(")):
        return True
    if _SHORT_IDENTIFIER.fullmatch(value) and _CONCATENATED.match(after):
        return True
    if _DOTTED.fullmatch(value):
        parts = re.split(r"\??\.", value)
        return (
            not any(char.isdigit() for char in value)
            or _CODE_ROOT.match(parts[0]) is not None
            or _SENSITIVE_WORD.search(parts[-1]) is not None
        )
    return (
        _TYPE_NAME.fullmatch(value) is not None
        and _ANNOTATION_BEFORE.search(before) is not None
        and _ANNOTATION_AFTER.match(after) is not None
    )


def _is_described(key: str, value: str) -> bool:
    """Vrai si le nom parle d'un libellé, d'un chemin... et que la valeur y ressemble."""
    if _DESCRIPTIVE_SUFFIX.search(key) is None and _GLUED_SUFFIX.search(key) is None:
        return False
    return _STRONG_VALUE.fullmatch(value) is None


def is_named_noise(
    key: str, value: str, line: str, span: tuple[int, int], *, quoted: bool
) -> bool:
    """Vrai si ``nom = valeur`` ne porte manifestement pas de secret."""
    start, end = span
    stripped = value.strip()
    before, after = line[max(0, start - _WINDOW) : start], line[end : end + _WINDOW]
    if not quoted and (
        _is_code(value, before, after)
        or (_TOKEN_NAME.search(key) and _SHORT_IDENTIFIER.fullmatch(value))
    ):
        return True
    if len(stripped) < _MIN_VALUE or stripped.casefold() in {"basic", "bearer"}:
        return True
    last = re.split(r"[.\"']", key)[-1]
    if stripped.casefold() == last.casefold() and re.search(r"pass|pwd|mdp", last, re.I) is None:
        return True
    if (
        _is_reference(stripped)
        or _PLAIN_URL.fullmatch(stripped)
        or _is_sentence(stripped)
        or _PLACEHOLDER_CONSTANT.fullmatch(stripped)
    ):
        return True
    if _QUANTITY_NAME.search(key) and _QUANTITY.fullmatch(stripped):
        return True
    return _is_described(key, stripped)


def is_nearby_noise(value: str, line: str, start: int) -> bool:
    """Même jugement pour une valeur seulement proche d'un mot sensible."""
    before = line[max(0, start - _WINDOW) : start]
    assigned = _ASSIGNED_NAME.search(before)
    if assigned is not None and (
        _is_described(assigned["key"], value) or _PLAIN_URL.fullmatch(value) is not None
    ):
        return True
    return (
        _is_reference(value)
        or _YAML_TAG.match(value) is not None
        or _ROUTE.fullmatch(value) is not None
        or _IDENTIFIER_VALUE.fullmatch(value) is not None
        or _SUBSCRIPT_BEFORE.search(before) is not None
        or _MARKUP_BEFORE.search(before) is not None
        or re.search(r"!(?:vault|secret)[ \t]\Z", before) is not None
    )
