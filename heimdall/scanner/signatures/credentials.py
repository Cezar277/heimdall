"""Identifiants contextualisés, sans dépendance envers le masquage MCP (#230)."""

import re
from typing import Final

from heimdall.scanner.entropy import shannon_entropy
from heimdall.scanner.errors import ScanError
from heimdall.scanner.signatures.model import Rule, RuleMatch, make_rule

_KEY_MATERIAL = r"(?:private|signing|encryption|master|access)[_-]?key"
_PHRASE_NAME_COMPONENT = r"pass(?:phrase)?"
_COMPONENT_PREFIX = r"(?:[A-Za-z0-9_.-]{0,48}[_.-])?"
_NAME = (
    r"[A-Za-z0-9_.-]{0,48}"
    r"(?:password(?!less)|passwd|pwd|secret|token(?!izer)|api[_-]?key"
    r"|auth(?!or(?:s|ity|ities)?(?![A-Za-z0-9])))"
    r"[A-Za-z0-9_.-]{0,48}"
    rf"|{_COMPONENT_PREFIX}(?:{_PHRASE_NAME_COMPONENT}|{_KEY_MATERIAL})"
)
_FILE_KEY: Final[re.Pattern[str]] = re.compile(
    rf"(?:^|[_.-])(?:{_PHRASE_NAME_COMPONENT}|{_KEY_MATERIAL}|credentials?)\Z", re.IGNORECASE
)
_PATH_COMPONENT = r"[A-Za-z0-9_.-][A-Za-z0-9_. -]*"
_FILE_REFERENCE: Final[re.Pattern[str]] = re.compile(
    r"(?:(?:\.\.?|~|\.config|\.ssh)[\\/]|[A-Za-z]:[\\/]"
    r"|/(?:app|etc|home|mnt|opt|root|run|secrets|srv|tmp|usr|var|workspace)/)"
    rf"(?:{_PATH_COMPONENT}[\\/])*{_PATH_COMPONENT}/?"
    r"|\.env(?:\.[A-Za-z0-9_-]+)?"
    rf"|/?(?:{_PATH_COMPONENT}[\\/])*{_PATH_COMPONENT}"
    r"\.(?:env|ini|json|key|pem|pfx|toml|txt|ya?ml)",
    re.IGNORECASE,
)
_FUNCTION_REFERENCE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*\(")
_NON_VALUES: Final[frozenset[str]] = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "undefined",
        "string",
        "str",
        "bytes",
        "int",
        "bool",
        "basic",
        "bearer",
        "your_key_here",
    }
)
MIN_CONTEXT_ENTROPY: Final[float] = 1.5


def _literal_value(value: str, *, quoted: bool) -> bool:
    lowered = value.casefold()
    if lowered == "your_key_here" or value.startswith(("${", "{{", "<", "***")):
        return False
    if not quoted and (
        lowered in _NON_VALUES
        or lowered.startswith(("os.environ", "process.env", "getenv(", "get_password("))
    ):
        return False
    try:
        # La valeur capturée est le littéral entier, ponctuation comprise.
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ScanError("ligne d'analyse non conforme au contrat") from None
    return shannon_entropy(encoded) >= MIN_CONTEXT_ENTROPY


class LiteralRule(Rule):
    """Règle déclarative dont les valeurs doivent être des littéraux plausibles."""

    __slots__ = ()

    def matches(self, line: str) -> tuple[RuleMatch, ...]:
        quoted = not self.id.endswith("_unquoted")
        matches: list[RuleMatch] = []
        for match in super().matches(line):
            value = match.group("value")
            if _FILE_KEY.search(match.group("key")) and (
                _FILE_REFERENCE.fullmatch(value)
                or (not quoted and _FUNCTION_REFERENCE.match(value))
            ):
                continue
            if _literal_value(value, quoted=quoted):
                matches.append(match)
        return tuple(matches)


def _assignment(quote: str, name: str) -> Rule:
    # Classes bornées, séparées par style de citation : aucun backreference
    # ni quantificateur imbriqué, et la ponctuation fait partie de la valeur.
    value = r"[^\s\"'`,;)}\]]{4,256}" if not quote else "[^" + quote + r"\r\n]{4,256}"
    names = _NAME + (rf"|{_COMPONENT_PREFIX}credentials?" if quote else "")
    assignment = (
        rf"""(?i)(?<![A-Za-z0-9_])["']?(?P<key>{names})["']?[ \t]{{0,32}}[:=][ \t]{{0,32}}"""
    )
    pattern = assignment + re.escape(quote) + r"(?P<value>" + value + ")" + re.escape(quote)
    if not quote:
        pattern += r"(?=$|[\s,;)}\]])"
    finding_type = "credential"
    return LiteralRule(
        id=f"credential_{name}",
        description="Nom de clé sensible et valeur littérale, ponctuation comprise.",
        regex=pattern,
        secret_type=finding_type,
        positive_example="DB_PASSWORD=" + quote + "FAKE!only#42" + quote,
        negative_example="DB_PASSWORD=" + quote + "${ENV_VAR}" + quote,
    )


RULES: Final[tuple[Rule, ...]] = (
    make_rule(
        id="url_password",
        description="Mot de passe dans le userinfo d'une URL.",
        regex=(
            r"[A-Za-z][A-Za-z0-9+.-]{0,16}://[^/@:\s\"']{1,64}:"
            r"(?P<value>[^/@\s\"']{1,256})@(?=[A-Za-z0-9]|\[)"
        ),
        finding_type="url_credentials",
        positive="postgres://user:" + "FAKE-only" + "@host/db",
        negative="postgres://host/db",
    ),
    make_rule(
        id="authorization_header",
        description="En-tête Authorization Basic ou Bearer.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])authorization[\"']?[ \t]{0,16}[:=][ \t]{0,16}"
            r"[\"']?(?:Basic|Bearer)[ \t]{1,16}(?P<value>[A-Za-z0-9._~+/=-]{4,512})"
            r"(?![A-Za-z0-9._~+/=-])"
        ),
        finding_type="authorization",
        positive="Authorization: Basic " + "RkFLRTpPTkxZ",
        negative="Authorization: None",
    ),
    _assignment('"', "double_quoted"),
    _assignment("'", "single_quoted"),
    _assignment("", "unquoted"),
)
