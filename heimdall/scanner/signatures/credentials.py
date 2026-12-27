"""Identifiants contextualisés, sans dépendance envers le masquage MCP (#230)."""

import re
from typing import Final

from heimdall.scanner.entropy import shannon_entropy
from heimdall.scanner.errors import ScanError
from heimdall.scanner.signatures.model import Rule, RuleMatch, make_rule

_KEY_MATERIAL = r"(?:private|signing|encryption|master|access)[_-]?key"
_PHRASE = r"pass(?:phrase)?"
_COMPONENT_PREFIX = r"(?:[A-Za-z0-9_.-]{0,48}[_.-])?"
# Préfixes collés sans séparateur (`DBPASS`). Liste fermée : `[a-z]*pass`
# prendrait `bypass`, `compass` ou `trespass` pour des mots de passe.
_GLUED_PREFIX = (
    r"(?:db|database|user|smtp|imap|mail|email|mysql|pg|postgres|sql|mongo|redis|rabbit|ldap"
    r"|ftp|sftp|ssh|ssl|tls|http|proxy|api|app|web|admin|root|sudo|login|svc|service|default"
    r"|key|cert|jwt|vault|my)"
)
# Qualificatif de fin : `DB_PASS_PROD`, `DB_PASS2`. Liste fermée également :
# `pass_rate`, `pass_count` et `private_key_path` ne désignent pas un secret.
_QUALIFIER = (
    r"(?:[_.-]?(?:prod|production|preprod|staging|stage|stg|dev|test|qa|uat|live|local|main"
    r"|primary|secondary|replica|backup|default|root|admin|user|db|old|new|current|previous"
    r"|value|v?[0-9]{1,4})){0,2}"
)
_SECRET_NAME = (
    # `(?-i:...)` : la bosse de `dbPass` compte, `compass` n'en a pas.
    rf"(?:{_COMPONENT_PREFIX}(?:{_GLUED_PREFIX})?(?:{_PHRASE}|mdp)"
    r"|[A-Za-z0-9_.-]{0,48}(?-i:(?<=[a-z0-9])(?<!by)(?:Pass|Mdp))(?:phrase)?"
    rf"|[A-Za-z0-9_.-]{{0,48}}{_KEY_MATERIAL}){_QUALIFIER}"
)
_NAME = (
    r"[A-Za-z0-9_.-]{0,48}"
    r"(?:password(?!less)|passwd|pwd|secret|token(?!izer)|api[_-]?key"
    r"|mot[ _-]?de[ _-]?passe|motdepasse|cle[_-]?(?:api|secrete|privee)|jeton"
    r"|passwort|kennwort|contrase(?:n|ñ)a|(?:code[_-]?pin|pin[_-]?code)"
    r"|auth(?!or(?:s|ity|ities)?(?![A-Za-z0-9])))"
    r"[A-Za-z0-9_.-]{0,48}"
    rf"|{_SECRET_NAME}"
)
_FILE_KEY: Final[re.Pattern[str]] = re.compile(
    rf"(?:{_SECRET_NAME}|{_COMPONENT_PREFIX}credentials?)\Z", re.IGNORECASE
)
# Pré-filtre : tout nom accepté par `_NAME` ou `credentials` contient l'un de ces
# fragments. Une ligne qui n'en a aucun évite les regex contextuelles.
_SENSITIVE_HINT: Final[re.Pattern[str]] = re.compile(
    r"pass|mdp|pwd|secret|token|key|cle|jeton|mot|kennwort|contrase|pin|auth|credential|bindpw|rootpw",
    re.IGNORECASE,
)
# Au moins un chiffre et une lettre dans la valeur.
# Annotation, crochets de tableau, puis `=`, `:=`, `:` ou une parenthèse C++.
_TYPE_HINT = (
    r"[\"']?(?:\[\])?[ \t]{0,8}"
    r"(?::[ \t]{0,4}[A-Za-z_][A-Za-z0-9_.]{0,40}(?:\[[^\]\r\n]{0,40}\])?[ \t]{0,4}(?==))?"
    r"(?::=|=(?![=>~])|:|(?<!ate)(?=[({]))"
)
_WRAPPER = (
    r"[ \t]{0,8}(?:\\\s{0,64}"
    r"|(?:(?:new[ \t]{1,4})?(?:str|bytes|SecretStr|SecretBytes|String(?:::from)?|Buffer\.from"
    r"|(?:base64\.)?b64decode|atob|sha256|\[\]byte|&?str|Some|Optional\.of)"
    r"|Field|field|Column"
    r"[ \t]{0,4})?[(\[{]\s{0,64}"
    r"(?:(?:[^\"'{}()]{0,200}[\s,])?[\"']?(?:default|value)[\"']?[ \t]{0,8}[:=][ \t]{0,8})?"
    r"|(?<=\]=)|(?<=\][ \t]=)[ \t]{0,8})"
)
_MIXED = r"(?=[^\s\"']{0,256}[0-9])(?=[^\s\"']{0,256}[A-Za-z])"
_CORE = (
    r"(?:pass(?:word|wd|phrase|code)|pwd|(?<![a-z])mdp(?![a-z])|secret(?!ary)|token(?!iz)"
    r"|api[_-]?key)"
)
# Valeur mêlant lettres et chiffres. Seule, elle ne distingue pas un mot de passe
# d'un identifiant : `bob:soleil42bleu` a la forme de `branch:fix42login`.
_WEAK_VALUE = (
    r"(?![0-9a-f]{1,64}(?![^\s\"',;:|)]))"
    r"(?=[^\s\"',;:|]{0,64}[0-9])(?=[^\s\"',;:|]{0,64}[A-Za-z])"
    r"[^\s\"'`,;:<>(){}\[\]/\\=|]{8,64}"
)
# Avec un signe que les identifiants n'emploient pas, la forme devient parlante.
_MARKED_VALUE = r"(?![$%^&])(?=[^\s\"',;:|]{1,64}[!$^&%])" + _WEAK_VALUE
_ACCOUNT = (
    r"(?:admin(?:istrat(?:or|eur))?|root|user[0-9]{0,3}|utilisateur|bob|alice|test|guest|demo"
    r"|sa|postgres|mysql|oracle|deploy|ubuntu|operator|service|support|dev)"
)
# Prénoms courants : `bob:soleil42bleu` désigne une personne, `branch:fix42login`
# non. Ceux qui sont aussi des mots de code (`mark`, `rose`, `max`) sont exclus.
_PERSON = (
    r"(?:alice|bob|bobby|carol|dave|david|eve|frank|john|johnny|jane|jack|james|robert|michael"
    r"|mike|william|richard|thomas|tom|charles|charlie|daniel|matthew|anthony|steven|paul|andrew"
    r"|joshua|kevin|brian|george|edward|ronald|timothy|jason|jeffrey|ryan|jacob|nicolas|nicholas"
    r"|eric|jonathan|stephen|larry|justin|scott|brandon|benjamin|samuel|sam|gregory|alexandre"
    r"|alexander|alex|patrick|mary|patricia|jennifer|linda|elizabeth|barbara|susan|jessica|sarah"
    r"|karen|lisa|nancy|betty|sandra|ashley|emily|emma|laura|julia|julie|anna|anne|marie|maria"
    r"|sophie|camille|chloe|lea|manon|ines|louise|jeanne|claire|pauline|marine|celine|nathalie"
    r"|isabelle|sylvie|catherine|martine|jean|pierre|jacques|michel|philippe|alain|bernard"
    r"|christophe|laurent|stephane|olivier|julien|sebastien|guillaume|antoine|mathieu|maxime"
    r"|romain|vincent|lucas|hugo|louis|arthur|nathan|theo|erwan|estelle|quentin|florian|mehdi"
    r"|mohamed|ahmed|karim|fatima|yasmine)"
)
_EMAIL = r"[A-Za-z0-9_.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,4}"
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


def _has_triple_quote(line: str) -> bool:
    return '"""' in line or "'''" in line


class LiteralRule(Rule):
    """Règle déclarative dont les valeurs doivent être des littéraux plausibles."""

    __slots__ = ()

    def matches(self, line: str) -> tuple[RuleMatch, ...]:
        if isinstance(line, str) and (
            _SENSITIVE_HINT.search(line) is None
            or (self.id == "credential_triple_quoted" and not _has_triple_quote(line))
            or (self.id == "credential_backtick" and "`" not in line)
        ):
            return ()
        quoted = not self.id.endswith("_unquoted")
        matches: list[RuleMatch] = []
        for match in super().matches(line):
            value = match.group("value")
            if _FILE_KEY.fullmatch(match.group("key")) and (
                _FILE_REFERENCE.fullmatch(value)
                or (not quoted and _FUNCTION_REFERENCE.match(value))
                # Alias de code : `_DHPrivateKey = DHPrivateKey`.
                or (not quoted and match.group("key").endswith(value))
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
    # Fin de clé indexée (`cfg["db_pass"]`), puis `:`, `=`, `:=`, `=>` ou `%3D`.
    # `==` reste exclu : c'est une comparaison.
    space = "[ \t\u00a0]{0,32}"
    # Annotation de type (`mdp: str = "..."`), puis préfixe de chaîne (`b"..."`).
    # `f"{x}"` reste une référence.
    annotation = r"(?:[ \t]{0,8}:[ \t]{0,8}[A-Za-z_][A-Za-z0-9_.|\[\]]{0,48}(?=[ \t]{0,8}=))?"
    annotation = annotation if quote else ""
    walrus = r"(?![ \t]{0,32}[A-Za-z_][A-Za-z0-9_.]{0,128}\()"
    assignment = (
        rf"""(?i)(?<![A-Za-z0-9_])["']?(?P<key>{names})["']?{"]?" if quote else ""}"""
        # Sans guillemets, `x["token"] = nom` et `(token := lire())` sont du code.
        rf"{annotation}{space}(?:=>|:={'' if quote else walrus}|%3D|:|=){space}"
    )
    if quote:
        # Chaîne triple sur une seule ligne : `"""valeur"""`.
        assignment += (
            rf"(?:[bru]{{1,2}}(?={quote})|(?:f|fr|rf)(?={quote}[^{quote}{{]{{4,256}}{quote}))?"
        )
        assignment += rf"(?:{quote * 2}(?={quote}))?"
    else:
        # Scalaire YAML en bloc : la valeur suit sur la ligne jointe.
        assignment += r"(?:[|>][+-]?[ \t]{1,32})?"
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


def _inline_cli(name: str, command: str, example: str) -> Rule:
    """Mot de passe donné en argument à un outil dont l'option est connue."""
    return make_rule(
        id=f"cli_{name}",
        description=f"Mot de passe en clair dans une commande ({name}).",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_-]){command}[\"']?"
            r"(?P<value>(?![$<{-])[^\s\"'`;&|]{4,128})(?=$|[\s\"'`;|&])"
        ),
        finding_type="credential",
        positive=example + "Sup3rFakeCli99",
        negative=example + "$MOT_DE_PASSE",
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
    # Gabarit JavaScript sans interpolation, littéral shell ou Go brut.
    LiteralRule(
        id="credential_backtick",
        description="Nom de clé sensible et littéral entre accents graves.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?P<key>{_NAME})[\"']?[ \t]{{0,32}}(?::=|=|:)[ \t]{{0,32}}"
            r"`(?P<value>[^`\s$]{4,256})`"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="password = `" + "FAKE!only#42" + "`",
        negative_example="password = `${ENV_VAR}`",
    ),
    make_rule(
        id="mysql_cli_password",
        description="Mot de passe inline passé à mysql/mysqldump/mysqladmin via -p.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_-])mysql(?:dump|admin)?[^\n]{0,200}[ \t]"
            r"[\"']?-p[\"']?(?P<value>[^\s\"'`;&|]{4,128})(?=$|[\s\"'`;|&])"
        ),
        finding_type="credential",
        positive="mysql -u root -p" + "Sup3rFakePass99",
        negative="mysql -u root -p",
    ),
    make_rule(
        id="sql_identified_by",
        description="Mot de passe SQL dans une clause IDENTIFIED BY.",
        regex=(
            r"(?i)\bIDENTIFIED[ \t]{1,8}BY[ \t]{1,8}(?:PASSWORD[ \t]{1,8})?"
            r"['\"](?P<value>[^'\"\r\n]{4,128})['\"]"
        ),
        finding_type="credential",
        positive="CREATE USER 'app'@'localhost' IDENTIFIED BY '" + "Sup3rFakeSql99" + "';",
        negative="SELECT id FROM users;",
    ),
    make_rule(
        id="set_password_call",
        description="Appel setter avec littéral de mot de passe ou clé (setPassword, setApiKey…).",
        regex=(
            r"(?i)\b(?:set_?password|set_?secret|set_?api_?key|set_?token|set_?mot_?de_?passe)"
            r"[ \t]{0,8}\([ \t]{0,8}['\"](?P<value>[^'\"\r\n]{4,128})['\"]"
        ),
        finding_type="credential",
        positive='client.setPassword("' + "Sup3rFakeCall99" + '")',
        negative="client.setPassword(env_var)",
    ),
    # Triple guillemets dont la valeur commence à la ligne suivante.
    LiteralRule(
        id="credential_triple_quoted",
        description="Nom de clé sensible et chaîne à triples guillemets.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?P<key>{_NAME})[ \t]{{0,32}}[:=][ \t]{{0,32}}"
            r"(?:\"{3}|'{3})[ \t]{0,32}(?P<value>[^\"'\r\n]{4,256})(?=$|[\"'])"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example='password = """' + "FAKE!only#42",
        negative_example='password = """${ENV_VAR}',
    ),
    # Comparaison avec un littéral, dans les deux sens. Chiffre et lettre
    # exigés : `if role == "password"` compare un nom, pas un secret.
    LiteralRule(
        id="context_comparison",
        keywords=("==", "!="),
        description="Comparaison d'un nom sensible avec un secret écrit en dur.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?P<key>{_NAME})[ \t]{{0,8}}[=!]==?[ \t]{{0,8}}"
            rf"[\"'](?P<value>{_MIXED}[^\"'\s]{{8,256}})[\"']"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example='if password == "' + "FAKE!only#42" + '"',
        negative_example='if password == "required"',
    ),
    make_rule(
        id="context_reversed_comparison",
        keywords=("==", "!="),
        description="Secret écrit en dur comparé à un nom sensible.",
        regex=(
            rf"(?i)[\"'](?P<value>{_MIXED}[^\"'\s]{{8,256}})[\"'][ \t]{{0,8}}[=!]==?[ \t]{{0,8}}"
            rf"(?:{_NAME})(?![A-Za-z0-9_])"
        ),
        finding_type="credential",
        positive="if '" + "FAKE!only#42" + "' == password",
        negative="if 'required' == password",
    ),
    # Littéral emballé : `password = ("...")`, `SecretStr("...")`, `["..."]`, ou
    # affectation poursuivie à la ligne par une barre oblique inverse.
    LiteralRule(
        id="context_wrapped",
        keywords=('"', "'"),
        description="Nom sensible affecté à un littéral emballé ou reporté à la ligne.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?P<key>{_NAME}){_TYPE_HINT}{_WRAPPER}"
            rf"[rbuf]?[\"'](?P<value>{_MIXED}[^\"'\s]{{8,256}})[\"']"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example='password = SecretStr("' + "FAKE!only#42" + '")',
        negative_example='password = SecretStr("obligatoire")',
    ),
    # Valeur de repli : `os.getenv("X", "...")`, `process.env.X || "..."`.
    LiteralRule(
        id="context_fallback",
        keywords=('"', "'"),
        description="Secret écrit en dur comme valeur par défaut.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?P<key>{_NAME}){_TYPE_HINT}[^\r\n\"'`;#=]{{0,80}}"
            r"(?:(?<=\()\s{1,64})?"
            r"(?:[\"'][^\"'\r\n]{0,64}[\"'][^\r\n\"'`;#]{0,40}){0,2}?"
            r"(?:(?:(?<=[\"'\])A-Za-z0-9_])[ \t]{0,8},\s{0,64}"
            r"(?:(?:default|fallback)[ \t]{0,4}=[ \t]{0,4})?)"
            r"|(?<![A-Za-z0-9_])(?:or|else)[ \t]{1,8}|\?\?[ \t]{0,8}|\|\|[ \t]{0,8}"
            r"|\?:[ \t]{0,8}|[ \t]:[ \t]{1,8})"
            rf"[rbuf]?[\"'](?P<value>{_MIXED}[^\"'\s]{{8,256}})[\"']"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example='password = os.getenv("DB_PASS", "' + "FAKE!only#42" + '")',
        negative_example='password = os.getenv("DB_PASS", "obligatoire")',
    ),
    # `${DB_PASS:-...}` : la valeur de repli du shell et de Compose.
    make_rule(
        id="context_shell_default",
        keywords=("${",),
        description="Secret écrit en dur comme valeur de repli du shell.",
        regex=(
            rf"(?i)(?:(?<![A-Za-z0-9_])(?:{_NAME})[\"']?[ \t]{{0,8}}[:=][ \t]{{0,8}}[\"']?"
            rf"\$\{{[A-Za-z0-9_]{{1,64}}|\$\{{(?:{_NAME})):?[-=]"
            rf"(?P<value>{_MIXED}[^\s\"'`${{}}]{{8,256}})\}}"
        ),
        finding_type="credential",
        positive="PASSWORD=${DB_PASS:-" + "FAKE!only#42" + "}",
        negative="PASSWORD=${DB_PASS:-obligatoire}",
    ),
    # `WITH PASSWORD '...'` en SQL, `set password "..."`, reprise de ligne shell.
    LiteralRule(
        id="context_spaced_literal",
        keywords=('"', "'", "=\\"),
        description="Nom sensible suivi directement d'un littéral.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_\"'])(?P<key>{_NAME})(?:[ \t]{{1,8}}(?=[\"'])|=\\\s{{1,64}})"
            rf"[\"']?(?P<value>{_MIXED}[^\s\"'`$;&|()\\]{{8,256}})(?=$|[\s\"';])"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="ALTER USER bob WITH PASSWORD '" + "FAKE!only#42" + "'",
        negative_example="ALTER USER bob WITH PASSWORD 'obligatoire'",
    ),
    # Arguments en liste : `["--password", "..."]`, `- --password` puis `- ...`.
    make_rule(
        id="cli_listed_option",
        keywords=("pass", "secret", "token", "key"),
        description="Option de mot de passe et valeur dans une liste d'arguments.",
        regex=(
            r"(?i)--?(?:[a-z0-9]{1,16}[_-]){0,3}(?:password|passwd|passphrase|secret|token|api-?key)"
            r"(?:[\"'][ \t]{0,8},\s{0,64}[\"']|[ \t]{0,8}\s{0,64}-[ \t]{1,8}[\"']?)"
            rf"(?P<value>(?!--?[a-z]){_MIXED}[^\s\"'`,;$<{{]{{8,256}})(?=$|[\s\"'])"
        ),
        finding_type="credential",
        positive='args: ["--password", "' + "FAKE!only#42" + '"]',
        negative='args: ["--password", "$MOT_DE_PASSE"]',
    ),
    make_rule(
        id="cli_password_option",
        description="Mot de passe donné à un outil système par une option courte.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_-])(?:useradd[^\n]{0,100}[ \t]-p|usermod[^\n]{0,100}[ \t]-p"
            r"|ssh-keygen[^\n]{0,200}[ \t]-[NP]|(?:zip|unzip|7z)[^\n]{0,100}[ \t]-P"
            r"|psexec[^\n]{0,200}[ \t]-p|net[ \t]{1,4}user[ \t]{1,4}[^\s]{1,64}"
            r"|keytool[^\n]{0,300}[ \t]-(?:store|key)pass|--?passphrase"
            r"|aws[ \t]{1,4}configure[ \t]{1,4}set[ \t]{1,4}\S{0,64}(?:secret|token)\S{0,32}"
            r"|(?:ENV|ARG)[ \t]{1,8}[A-Za-z0-9_]{0,48}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY))"
            rf"[ \t]{{1,8}}[\"']?(?P<value>{_MIXED}[^\s\"'`;|&$<{{=]{{8,128}})(?=$|[\s\"';|&])"
        ),
        finding_type="credential",
        positive="keytool -storepass " + "FAKEonly42",
        negative="keytool -storepass $MOT_DE_PASSE",
    ),
    make_rule(
        id="cli_echo_pipe",
        keywords=("echo", "printf"),
        description="Mot de passe envoyé par echo à une commande d'authentification.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_-])(?:echo|printf)[ \t]{1,8}"
            r"(?:-n[ \t]{1,4}|[\"'][^\s\"']{1,16}[\"'][ \t]{1,4})?"
            r"[\"']?(?:[^\s:\"']{1,64}:)?"
            rf"(?P<value>{_MIXED}[^\s\"'`|$]{{8,128}})[\"']?[ \t]{{0,8}}\|[^\n]{{0,60}}"
            r"(?:base64|login|passwd|--password-stdin|--passphrase-fd|kinit|cryptsetup)"
        ),
        finding_type="credential",
        positive="echo " + "FAKEonly42" + " | docker login",
        negative="echo $MOT_DE_PASSE | docker login",
    ),
    # Connexions dont le mot de passe est le dernier argument positionnel.
    make_rule(
        id="context_connect_call",
        keywords=(
            *("connect", "cred", "auth", "mysqli", "create_", "pdo"),
            *("ldap_bind", "ftp", "sequelize"),
        ),
        description="Mot de passe littéral en argument d'une connexion.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])(?:getConnection|mysqli(?:_connect)?|(?:pg_|ldap_|ftp_)?connect|create_(?:super)?user|PDO"
            r"|ldap_bind|FTP(?:_TLS)?|Sequelize|Credentials::new"
            r"|(?:Http(?:Basic|Digest)Auth|(?:Network|Sql|PS)?Credentials?|PasswordAuthentication)"
            r"|(?:cred(?:ential)?s?|auth)[ \t]{0,4}=[ \t]{0,4})\("
            r"[^\r\n\"'`]{0,80}(?:[\"'][^\"'\r\n]{0,200}[\"'](?:\.\w{1,12}\(\))?[ \t]{0,4},"
            r"[^\r\n\"'`]{0,40}){1,3}"
            rf"[\"'](?P<value>{_MIXED}[^\"'`\s:/]{{8,256}})[\"']"
        ),
        finding_type="credential",
        positive='DriverManager.getConnection(url, "bob", "' + "FAKE!only#42" + '")',
        negative='DriverManager.getConnection(url, "bob", motDePasse)',
    ),
    make_rule(
        id="context_subscript",
        description="Secret affecté à une clé : `config[\"password\"] = ...`.",
        regex=(
            rf"(?i)\[[ \t]{{0,4}}[\"'](?:{_NAME})[\"'][ \t]{{0,4}}\][ \t]{{0,8}}=[ \t]{{0,8}}"
            rf"[rbuf]?[\"'](?P<value>{_MIXED}[^\"'\s]{{8,256}})[\"']"
        ),
        finding_type="credential",
        positive='config[ "password" ] = "' + "FAKE!only#42" + '"',
        negative='config["password"] = "obligatoire"',
        keywords=("[",),
    ),
    make_rule(
        id="context_escaped_json",
        description="Secret dans du JSON échappé, fréquent dans les journaux.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?:{_NAME})\\{{1,4}}[\"'][ \t]{{0,8}}:"
            r"[ \t]{0,8}\\{1,4}[\"']"
            rf"(?P<value>{_MIXED}[^\s\"'\\]{{8,256}})"
        ),
        finding_type="credential",
        positive='{\\"password\\":\\"' + "FAKE!only#42" + '\\"}',
        negative='{\\"password\\":\\"obligatoire\\"}',
        keywords=("\\",),
    ),
    make_rule(
        id="context_here_document",
        description="Secret donné par un here-document ou une here-string.",
        regex=(
            rf"(?i)(?:(?<![A-Za-z0-9_])(?:{_NAME})[ \t]{{0,8}}=?[ \t]{{0,8}}<<[-~<]?[ \t]{{0,4}}"
            r"[\"']?(?-i:[A-Z_]{1,32})[\"']?;?\s{0,64}"
            r"|(?:sudo|passwd|cryptsetup|login|kinit)[^\r\n<]{0,120}<<<[ \t]{0,8}[\"']?)"
            rf"(?P<value>{_MIXED}[^\s\"'`$<>]{{8,256}})"
        ),
        finding_type="credential",
        positive='sudo -S <<< "' + "FAKE!only#42" + '"',
        negative='sudo -S <<< "$MOT_DE_PASSE"',
        keywords=("<<",),
    ),
    make_rule(
        id="context_named_element",
        description="Élément XML dont l'attribut `name` désigne un secret.",
        regex=(
            rf"(?i)(?:name|key|id)=[\"'](?:{_NAME})[\"'][^<>\r\n]{{0,100}}>"
            r"\s{0,64}(?:<value>\s{0,64})?"
            rf"(?P<value>{_MIXED}[^<>\s${{}}]{{8,256}})\s{{0,64}}</"
        ),
        finding_type="credential",
        positive='<property name="password">' + "FAKE!only#42" + "</property>",
        negative='<property name="password">obligatoire</property>',
        keywords=("name=", "key=", "id="),
    ),
    make_rule(
        id="context_yaml_tag",
        description="Secret YAML précédé d'une ancre ou d'un tag.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?:{_NAME})[\"']?:"
            r"[ \t]{1,8}[&!][A-Za-z0-9_!./-]{1,32}[ \t]{1,8}"
            rf"[\"']?(?P<value>{_MIXED}[^\s\"'`,;(){{}}$]{{8,256}})(?=$|[\s\"',])"
        ),
        finding_type="credential",
        positive="password: &motif " + "FAKE!only#42",
        negative="password: &motif obligatoire",
        keywords=(": &", ": !", ":\t"),
    ),
    make_rule(
        id="context_url_without_user",
        description="Mot de passe d'une URL sans nom d'utilisateur (Redis).",
        regex=(
            r"(?i)(?<![A-Za-z0-9])[a-z][a-z0-9+.-]{1,15}://:"
            r"(?P<value>(?=[^\s@]{0,256}[0-9])(?=[^\s@]{0,256}[A-Za-z])[^\s\"'`/@${}<>]{8,256})@"
        ),
        finding_type="credential",
        positive="redis://:" + "FAKE!only#42" + "@cache:6379",
        negative="redis://:motdepasse@cache:6379",
        keywords=("://:",),
    ),
    # Outils et formats qui placent la valeur sans `=` ni nom juste devant elle.
    make_rule(
        id="context_tool_value",
        description="Mot de passe dans une forme propre à un outil ou à un langage.",
        regex=(
            r"(?i)(?:(?<![A-Za-z0-9_])(?:"
            r"ldap(?:search|add|modify|delete|whoami|passwd)[^\r\n]{0,200}[ \t]-w"
            r"|mongo(?:sh|dump|restore|export|import)?[ \t][^\r\n]{0,200}[ \t]-p"
            r"|rootpw[ \t]{1,4}--plaintext|(?:secret|password)[ \t]{1,4}[0-9]"
            r"|case[ \t]{1,4}[\"']?\$\{?\w{0,32}(?:pass|pwd|secret|token)"
            r"\w{0,16}\}?[\"']?[ \t]{1,4}in"
            r"|ConvertTo-SecureString(?:[ \t]{1,4}-String)?)[ \t]{1,8}"
            r"|(?<![A-Za-z0-9_])smbclient[^\r\n]{0,200}[ \t]-U[ \t]{0,4}[^\s%]{1,64}%"
            r"|(?<![A-Za-z0-9_])lftp[^\r\n]{0,200}[ \t]-u[ \t]{0,4}[^\s,]{1,64},"
            r"|(?<![A-Za-z0-9_])(?:credentials|identifiants|creds|auth_basic|basic_auth|sp_addlogin)"
            r"[ \t]{1,4}[\"']?[\w.@-]{1,64}(?:[:/]|[\"'],[ \t]{0,4}[\"'])"
            r"|(?:pass|password|secret|token)=[\"']?\$\(echo[ \t]{1,4}"
            r"|(?<![A-Za-z0-9_])psk[ \t]{0,4}=[ \t]{0,4}"
            r"|(?<![A-Za-z0-9_])set_?var\([\"'][A-Za-z0-9_]{0,48}(?:pass|secret|token|key)"
            r"[A-Za-z0-9_]{0,16}[\"'],[ \t]{0,4}"
            r"|assword[^\r\n\"']{0,16}?[\"']?[\s;{}]{0,16}(?:exp_)?send[ \t]{1,4}(?:--[ \t]{1,4})?"
            r"|(?:password|passwd|secret|token|mdp|mot de passe|api[ _-]?key)"
            r"(?:[*_]{1,3}[ \t]{0,4}:|[ \t]{0,2}:[*_]{1,3}|[ \t]{0,4}<<<|>\s{0,64}<value>)\s{0,8}"
            r"|(?:password|passwd|secret|token|apikey)[ \t]{0,4}"
            r"\{[^{}\"'\r\n]{0,60}\}[ \t]{0,4}=[ \t]{0,4}"
            r"|(?:mdp|mot de passe)[ \t]{1,4}(?:[^\W\d]{3,20}[ \t]{0,4}:[ \t]{0,4})?"
            r"|[\"']--?(?:[a-z]{1,16}-){0,3}(?:password|passwd|secret|token|api-?key)[\"']"
            r"[^\r\n]{0,200}?default[ \t]{0,4}=[ \t]{0,4})"
            rf"[\"'`]?(?P<value>{_MIXED}[^\s\"'`,;(){{}}<>$\\]{{8,256}})(?=$|[\s\"'`,;)<\\])"
        ),
        finding_type="credential",
        positive='ConvertTo-SecureString "' + "FAKE!only#42" + '" -AsPlainText',
        negative='ConvertTo-SecureString "$MotDePasse" -AsPlainText',
        keywords=(
            *("ldap", "mongo", "rootpw", "password", "passwd", "secret", "token", "mdp"),
            *("mot de passe", "smbclient", "lftp", "psk", "setvar", "set_var", "assword", "key"),
            *("securestring", "cred", "identifiants", "auth_basic", "basic_auth", "sp_addlogin"),
            "pass",
        ),
    ),
    make_rule(
        id="context_connection_part",
        description="Mot de passe en fin de chaîne de connexion.",
        regex=(
            r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,32}_){0,4}(?:password|passwd|pwd|(?:api_?|access_?)?(?:key|token))="
            r"(?P<value>"
            r"(?=[^\s\"';]{0,256}[0-9])(?=[^\s\"';]{0,256}[A-Za-z])[^\s\"'`,;(){}<>$&]{8,256})[\"'`]"
        ),
        finding_type="credential",
        positive="connect('user=b password=" + "FAKE!only#42" + "')",
        negative="connect('user=b password=obligatoire')",
        keywords=("password=", "passwd=", "pwd=", "key=", "token="),
    ),
    make_rule(
        id="context_account_table",
        description="Table de comptes : `USERS = {'admin': '...'}`.",
        regex=(
            r"(?i)(?<![a-z])(?:users|accounts|logins|credentials|creds|identifiants|comptes"
            r"|passwords|secrets|tokens|api_?keys)"
            r"[\"']?\s{0,4}(?:=>|[:=])\s{0,4}[\[{(]?\s{0,64}[\"']?"
            r"(?!(?:id|uuid|version|name|email|url|path|image|hash|date)[\"']?\s{0,4}[:=])"
            r"[\w.@-]{1,64}[\"']?\s{0,4}(?:=>|[:=,/])\s{0,4}[\"']?"
            rf"(?P<value>{_MIXED}[^\s\"'`,;(){{}}<>$\[\]]{{8,128}})(?=$|[\s\"',;}}\]])"
        ),
        finding_type="credential",
        positive="USERS = {'admin': '" + "FAKE!only#42" + "'}",
        negative="USERS = {'admin': 'obligatoire'}",
        keywords=(
            *("passwords", "secrets", "tokens", "keys"),
            *("users", "accounts", "logins", "cred", "identifiants", "comptes"),
        ),
    ),
    # Commentaires ou lignes vides entre le nom et la valeur.
    make_rule(
        id="context_commented",
        description="Secret séparé de son nom par un commentaire.",
        regex=(
            rf"(?i)(?<![A-Za-z0-9_])(?:{_NAME})[\"']?[ \t]{{0,8}}"
            r"(?:[:=][ \t]{0,8}[(|>+-]{0,3})?"
            r"[ \t]{0,8}\r?\n(?:[ \t]{0,64}(?:(?:#|//)[^\r\n]{0,200})?\r?\n){1,4}"
            r"[ \t]{0,64}(?:value[\"']?[ \t]{0,8}[:=][ \t]{0,8})?[\"']?"
            rf"(?P<value>{_MIXED}[^\s\"'`,;(){{}}:=]{{8,256}})(?=$|[\s\"',;)])"
        ),
        finding_type="credential",
        positive="password:\n  # note\n  " + "FAKE!only#42",
        negative="password:\n  # note\n  obligatoire",
        keywords=("\n",),
    ),
    make_rule(
        id="context_percent_encoded",
        description="Secret dans du JSON encodé en URL.",
        regex=(
            r"(?i)(?:password|passwd|secret|token|api_?key)%22(?:%20)?%3A(?:%20)?%22"
            rf"(?P<value>{_MIXED}[A-Za-z0-9._~!*+-]{{8,256}})"
        ),
        finding_type="credential",
        positive="password%22%3A%22" + "FAKEonly42",
        negative="password%22%3A%22obligatoire",
        keywords=("%22",),
    ),
    make_rule(
        id="context_jdbc_call",
        description="Mot de passe littéral après une URL et un utilisateur en constantes.",
        regex=(
            r"(?:getConnection|ldap_bind)\([^\"'\r\n,]{1,80},[^\"'\r\n,]{1,64},[ \t]{0,4}"
            rf"[\"'](?P<value>{_MIXED}[^\"'`\s]{{8,256}})[\"']"
        ),
        finding_type="credential",
        positive='DriverManager.getConnection(URL, USER, "' + "FAKE!only#42" + '")',
        negative="DriverManager.getConnection(URL, USER, PASSWORD)",
        keywords=("getconnection", "ldap_bind"),
    ),
    # Valeur AVANT le nom (JSON trié, YAML), puis tableau, flèche ou en-tête.
    make_rule(
        id="context_value_name",
        keywords=("value",),
        description="Couple value/name dont le nom désigne un secret.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])[\"']?value[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"']?"
            rf"(?P<value>{_MIXED}[^\s\"'`,;)}}\]]{{8,256}})[\"']?[ \t]{{0,8}},?\s{{0,64}}"
            rf"[\"']?(?:name|key)[\"']?[ \t]{{0,8}}[:=][ \t]{{0,8}}[\"']?(?:{_SECRET_NAME}"
            r"|[A-Za-z0-9_]{0,48}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY))(?![A-Za-z0-9_])"
        ),
        finding_type="credential",
        positive='{"value":"' + "FAKE!only#42" + '","name":"DB_PASSWORD"}',
        negative='{"value":"FAKE!only#42","name":"LOG_LEVEL"}',
    ),
    make_rule(
        id="context_table_cell",
        keywords=("|", "->", "=>", "→", "x-", "pw"),
        description="Mot de passe dans un tableau, après une flèche ou dans un en-tête.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])(?:"
            r"(?:password|passwd|mot de passe|mdp|secret|token|api[ _-]?key)"
            r"[*`]{0,3}[ \t]{0,16}(?:\||-{1,2}>|=>|→)|pw[ \t]{0,4}[:=]"
            r"|x-(?:api-key|auth-token|access-token|vault-token)[ \t]{0,4}:)[ \t]{0,16}[\"'*`]{0,3}"
            rf"(?P<value>{_MIXED}[^\s\"'`*|,;(){{}}<>\[\]$]{{8,256}})(?=$|[\s\"'`*|,;])"
        ),
        finding_type="credential",
        positive="| mot de passe | " + "FAKE!only#42" + " |",
        negative="| mot de passe | obligatoire |",
    ),
    make_rule(
        id="context_html_password",
        keywords=("password",),
        description="Champ HTML de mot de passe prérempli.",
        regex=(
            r"(?i)type=[\"']?password[\"']?[^<>\r\n]{0,200}[ \t]value=[\"']"
            rf"(?P<value>{_MIXED}[^\"'\s<>]{{8,256}})[\"']"
        ),
        finding_type="credential",
        positive='<input type="password" value="' + "FAKE!only#42" + '">',
        negative='<input type="password" value="">',
    ),
    # Fonctions dont l'argument littéral est un secret, sans nom à côté :
    # `jwt.sign(x, "...")`. Un nom d'algorithme ou un hachage n'en est pas un.
    make_rule(
        id="context_secret_call",
        description="Secret littéral passé à une fonction d'authentification ou de chiffrement.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])(?:jwt\.(?:sign|verify|encode|decode)"
            r"|bcrypt\.(?:compare|hash)(?:_?sync)?|bcrypt\.(?:hashpw|checkpw)|create_?hmac|hmac\.new"
            r"|create_?(?:de)?cipher(?:iv)?|cookie_?parser|fernet|pbkdf2(?:_?sync|_hmac)?"
            r"|scrypt(?:_?sync)?|check_?password(?:_hash)?|generate_password_hash|make_password"
            r"|sign_?with|signed_?string|(?<=\.)load(?=\([^\r\n]{1,300}toCharArray)"
            r"|(?<=wifi\.)begin|(?<![a-z])crypt|password_(?:verify|hash)|log_?in|sign_?in|authenticate|basic_?auth)\("
            r"[^\r\n\"'`]{0,120}(?:[\"'][^\"'\r\n]{0,64}[\"'][^\r\n\"'`]{0,40}){0,2}?b?[\"'`]"
            r"(?!(?:S?CRAM|PBKDF2|HMAC|AES|SHA|RSA|DES|CHACHA|BCRYPT|ARGON2)[-_:0-9]|\$[0-9a])"
            rf"(?P<value>{_MIXED}[^\"'`\s]{{8,256}})[\"'`]"
        ),
        finding_type="credential",
        positive="jwt.sign(donnees, '" + "FAKE!only#42" + "')",
        negative="createCipheriv('aes-256-cbc', cle)",
    ),
    make_rule(
        id="context_prose",
        keywords=(" is", " est", " was", " était", "\tis", "\test"),
        description="Mot de passe donné dans une phrase.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])(?:password|passwd|passphrase|mot de passe|mdp|secret|token"
            r"|api key|cl[eé] api)[ \t]{1,4}"
            r"(?:(?:for|of|de|du|pour)[ \t]{1,4}[^\s:=]{1,40}[ \t]{1,4}){0,2}"
            r"(?:is|est|was|était)[ \t]{0,4}:?[ \t]{0,4}[\"'`]?"
            rf"(?P<value>{_MIXED}[^\s\"'`,;()<>{{}}]{{8,128}})"
        ),
        finding_type="credential",
        positive="Password for bob is " + "FAKE!only#42",
        negative="Password for bob is required",
    ),
    # Fichier de configuration sans `=` : `requirepass valeur`. La ligne ne
    # contient que ces deux mots, ce qui écarte la prose.
    LiteralRule(
        id="context_directive",
        description="Directive de configuration sensible suivie de sa valeur.",
        regex=(
            r"(?im)^[ \t]{0,32}(?P<key>[A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|secret"
            r"|token|api[_-]?key|requirepass|masterauth|bindpw|rootpw|mdp))[ \t]{1,16}"
            rf"(?P<value>{_MIXED}[^\s\"'`,;(){{}}\[\]=<>$]{{8,128}})[ \t]{{0,16}}$"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="requirepass " + "FAKE!only#42",
        negative_example="requirepass foobared",
    ),
    make_rule(
        id="context_pgpass",
        description="Ligne de fichier .pgpass (hôte:port:base:utilisateur:mot de passe).",
        regex=(
            r"(?m)^[A-Za-z0-9_.*-]{1,253}:(?:[0-9]{4,5}|\*):[A-Za-z_*][^:\s]{0,63}:"
            r"[A-Za-z_*][^:\s]{0,63}:(?P<value>[^:\s]{4,128})[ \t]{0,16}$"
        ),
        finding_type="credential",
        positive="localhost:5432:app:bob:" + "FAKE!only#42",
        negative="module.py:1200:5:E501:ligne",
    ),
    make_rule(
        id="context_cookie",
        keywords=("cookie",),
        description="Jeton de session dans un en-tête Cookie.",
        regex=(
            r"(?i)cookie[\"']?[ \t]{0,8}[:=,][ \t]{0,8}[\"']?[^\r\n]{0,400}?"
            r"(?:sess(?:ion)?(?:[_-]?id)?|sid|auth|jwt|token)="
            # Longueur d'abord : elle écarte presque tout sans relire la ligne.
            r"(?P<value>(?=[A-Za-z0-9._~+/%-]{16})(?=[A-Za-z._~+/%-]{0,256}[0-9])"
            r"(?=[0-9._~+/%-]{0,256}[A-Za-z])[A-Za-z0-9._~+/%-]{16,512})"
        ),
        finding_type="credential",
        positive="Set-Cookie: session=" + "FAKEonly42FAKEonly42",
        negative="Set-Cookie: theme=dark",
    ),
    # Nom et valeur dans deux champs voisins (Kubernetes, Compose, ECS).
    LiteralRule(
        id="context_name_value",
        description="Couple name/value dont le nom désigne un secret.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])[\"']?(?:name|key)[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"']?"
            rf"(?P<key>{_NAME})[\"']?[ \t]{{0,8}},?\s{{0,64}}"
            r"[\"']?value[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"']?"
            r"(?P<value>[^\s\"'`,;)}\]]{4,256})(?=$|[\s\"',;)}\]])"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="- name: DB_PASSWORD value: " + "FAKE!only#42",
        negative_example="- name: DB_PASSWORD value: ${ENV_VAR}",
    ),
    # `define('DB_PASS', '...')`, `props.put("db.password", "...")`. Un chiffre
    # est exigé : `set("password", "required")` est un message, pas un secret.
    LiteralRule(
        id="context_call_pair",
        description="Appel qui associe un nom sensible à une valeur littérale.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_])(?:define|put|setx|env|environ|property|set[A-Za-z]{0,24})"
            rf"\([ \t]{{0,8}}[\"'](?P<key>{_NAME})[\"'][ \t]{{0,8}},[ \t]{{0,8}}"
            r"[\"'](?P<value>(?=[^\"'\r\n0-9]{0,256}[0-9])[^\"'\r\n]{4,256})[\"']"
        ),
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="define('DB_PASSWORD', '" + "FAKE!only#42" + "')",
        negative_example="define('DB_PASSWORD', 'required')",
    ),
    LiteralRule(
        id="context_xml_element",
        keywords=("<",),
        description="Élément XML dont le nom désigne un secret.",
        regex=rf"(?i)<(?P<key>{_NAME})>[ \t]{{0,8}}(?P<value>[^<>\s]{{4,256}})[ \t]{{0,8}}(?:</|$)",
        secret_type="credential",  # noqa: S106 # nosec B106 - type de Finding
        positive_example="<password>" + "FAKE!only#42" + "</password>",
        negative_example="<password>${ENV_VAR}</password>",
    ),
    _inline_cli(
        "curl_user",
        r"curl[ \t](?:[^\n]{0,200}?[ \t])?(?:-u|--user)[ \t=]{0,8}[\"']?[^\s:\"'$]{1,64}:",
        "curl -u bob:",
    ),
    _inline_cli(
        "netrc", r"login[ \t]{1,8}[^\s]{1,64}\s{1,8}password[ \t]{1,8}", "login bob password "
    ),
    _inline_cli(
        "setx",
        r"setx[ \t]{1,8}[A-Za-z0-9_]{0,32}"
        r"(?:pass(?:word|wd)?|pwd|secret|token|key|mdp)[ \t]{1,8}",
        "setx DB_PASSWORD ",
    ),
    _inline_cli(
        "openssl",
        r"openssl[ \t][^\n]{0,200}?(?<=[ \t])-k[ \t]{1,8}",
        "openssl enc -k ",
    ),
    _inline_cli("sshpass", r"sshpass[ \t]{1,8}-p[ \t]{0,8}", "sshpass -p "),
    _inline_cli(
        "container_login",
        r"(?:docker|podman|helm|skopeo|buildah)[ \t][^\n]{0,100}?login[ \t][^\n]{0,200}?"
        r"(?<=[ \t])-p[ \t]{1,8}",
        "docker login -u bob -p ",
    ),
    _inline_cli("redis", r"redis-cli[ \t](?:[^\n]{0,200}?[ \t])?-a[ \t]{1,8}", "redis-cli -a "),
    _inline_cli(
        "htpasswd",
        r"htpasswd[ \t]{1,8}-[A-Za-z]{0,8}b[A-Za-z]{0,8}[ \t]{1,8}[^\s-][^\s]{0,200}[ \t]{1,8}"
        r"[^\s]{1,64}[ \t]{1,8}",
        "htpasswd -b fichier bob ",
    ),
    make_rule(
        id="cli_sudo_stdin",
        description="Mot de passe envoyé par echo à sudo -S.",
        regex=(
            r"(?i)(?<![A-Za-z0-9_-])(?:echo|printf)[ \t]{1,8}[\"']?"
            r"(?P<value>(?![$<{-])[^\s\"'`;&|]{4,128})[\"']?[ \t]{0,8}\|[ \t]{0,8}sudo[ \t]"
            r"[^\n]{0,40}?-[A-Za-z]{0,4}S(?![A-Za-z])"
        ),
        finding_type="credential",
        positive="echo '" + "Sup3rFakeSudo99" + "' | sudo -S ls",
        negative="echo $MOT_DE_PASSE | sudo -S ls",
    ),
    make_rule(
        id="context_command_value",
        description="Mot de passe donné par la syntaxe propre à une commande ou un format.",
        regex=(
            r"(?i)(?:(?<![A-Za-z0-9_-])(?:"
            r"(?:setenv|set(?:[ \t]{1,4}-[a-z]{1,3})?|config[ \t]{1,4}set)[ \t]{1,4}"
            rf"[A-Za-z0-9_]{{0,48}}{_CORE}[A-Za-z0-9_]{{0,16}}"
            r"|cargo[ \t]{1,4}login"
            r"|rabbitmqctl[ \t]{1,4}(?:add_user|change_password)[ \t]{1,4}\S{1,64}"
            r"|net[ \t]{1,4}use[^\r\n]{0,200}/user:\S{1,64}|rclone[^\r\n]{0,200}[ \t]pass(?:word)?"
            r"|identified[ \t]{1,4}with[ \t]{1,4}\S{1,64}[ \t]{1,4}(?:by|as)"
            r"|gh[ \t]{1,4}secret[ \t]{1,4}set[^\r\n]{0,100}[ \t](?:--body|-b)"
            r"|--password-command[ \t=]{1,4}[\"']?echo)[ \t=]{1,8}"
            r"|(?<![A-Za-z0-9_-])(?:https?|xh)[ \t]"
            r"(?:[^\r\n]{0,100}[ \t])?-a[ \t]{1,4}[^\s:]{1,64}:"
            rf"|{_CORE}[A-Za-z0-9_]{{0,16}}(?:[ \t]{{0,4}}[?+]=[ \t]{{0,4}}"
            r"|</key>\s{0,64}<string>|[^<>\r\n]{0,40}><!\[CDATA\[)"
            r"|passcode[ \t]{0,4}[:=][ \t]{0,4})"
            rf"[\"']?(?P<value>{_MIXED}[^\s\"'`<>$\[\]]{{8,128}})(?=$|[\s\"';,<\]])"
        ),
        finding_type="credential",
        positive="setenv DB_PASSWORD " + "FAKE!only#42",
        negative="setenv DB_PASSWORD $MOT_DE_PASSE",
        keywords=(
            *("pass", "pwd", "mdp", "secret", "token", "key"),
            *("cargo", "net", "http", "xh ", "rabbitmq"),
        ),
    ),
    make_rule(
        id="context_value_first",
        description="Littéral suivi du mot qui le désigne comme mot de passe.",
        regex=(
            rf"(?i)[\"'](?!#){_MIXED}(?P<value>[^\s\"'`\\\[\]]{{8,256}})(?:\\[nrt]){{0,2}}[\"']"
            r"(?:[^\r\n\"'`;:=>]{1,30}|,[ \t]{0,4}\w{1,16}:[ \t]{0,4}[\"'])"
            r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9]{1,16}_)?"
            r"(?:ConvertTo-SecureString|password|passwd|passphrase|passcode"
            r"|mdp|mot de passe)(?![A-Za-z])"
        ),
        finding_type="credential",
        positive='default = "' + "FAKE!only#42" + '" # db password',
        negative='default = "obligatoire" # db password',
        keywords=("pass", "mdp"),
    ),
    make_rule(
        id="context_sentence_value",
        description="Mot de passe donné dans une phrase.",
        regex=(
            r"(?i)(?:(?<![A-Za-z0-9_])(?:password|pass|mot de passe|mdp|passcode"
            r"|(?:code|cl[eé]|key|mot de passe)[ \t](?:wi-?fi|wpa2?))[ \t]{1,4}"
            r"(?:to|is|est|c'est|was|devient|becomes|->|:)[ \t]{1,4}[\"'`]?"
            r"|(?<![^\s\"'`])(?=[^\s]{8,140}[ \t]{1,4}(?:is|est)"
            r"[ \t]{1,4}(?:the|le|my|mon|your|votre|son)"
            r"[ \t]{1,4}(?:[a-z]{1,16}[ \t]{1,4})?(?:password|mot de passe|mdp|passcode)"
            r"|[^\s]{8,140}[ \t|]{1,4}\((?:password|mot de passe|mdp|pw)\)))"
            rf"{_MIXED}(?P<value>[^\s\"'`,;(){{}}<>]{{8,128}})(?=$|[\s\"'`,;.)])"
        ),
        finding_type="credential",
        positive="Set password to " + "FAKE!only#42",
        negative="Set password to obligatoire",
        keywords=("pass", "mdp", "wifi", "wi-fi", "wpa"),
    ),
    make_rule(
        id="context_short_name",
        description="Mot de passe sous un nom abrégé (`pw`, `psw`, `app_key`).",
        regex=(
            r"(?i)(?<![A-Za-z0-9])_?(?:pw|psw|pswd|app_?key)[\"'\])]{0,3}[ \t]{0,4}"
            r"(?:=>|[!=]=|[:=])"
            rf"[ \t]{{0,4}}[\"']?(?P<value>{_MIXED}[^\s\"'`,;(){{}}<>\[\]$]{{8,128}})"
            r"(?=$|[\s\"',;}\]])"
        ),
        finding_type="credential",
        positive="self._pw = '" + "FAKE!only#42" + "'",
        negative="self._pw = 'obligatoire'",
        keywords=("pw", "psw", "app_key", "appkey"),
    ),
    make_rule(
        id="context_nested_value",
        description="Valeur imbriquée sous un nom sensible (JSON typé, `<name>`/`<value>`).",
        regex=(
            rf"(?i){_CORE}(?:[\"']?[ \t]{{0,4}}[:=][ \t]{{0,4}}[{{\[(]\s{{0,64}}"
            r"[\"'][A-Za-z]{1,16}[\"']"
            r"[ \t]{0,4}:[ \t]{0,4}[\"']|</name>\s{0,64}<value>\s{0,64}"
            r"|[ \t]{0,4}[:=][ \t]{0,4}`"
            r"|[\"'][ \t]{0,4},\s{0,64}[\"']\w{0,24}value[\"'][ \t]{0,4}:[ \t]{0,4}[\"']"
            r"|[\"'][ \t]{0,4},[ \t]{0,4}\\?[\"']\\[\"']"
            r"|:[ \t]{0,4}&'static[ \t]str[ \t]{0,4}=[ \t]{0,4}\")"
            rf"(?P<value>{_MIXED}[^\s\"'`<>]{{8,256}})(?=[\s\"'<`\\])"
        ),
        finding_type="credential",
        positive='{"password": {"S": "' + "FAKE!only#42" + '"}}',
        negative='{"password": {"S": "obligatoire"}}',
        keywords=("pass", "pwd", "mdp", "secret", "token", "key"),
    ),
    make_rule(
        id="cli_user_password",
        description="Commande avec `-u utilisateur` puis `-p mot de passe`.",
        regex=(
            r"(?i)[ \t]--?u(?:ser(?:name)?)?[ \t=]{1,4}[^\s]{1,64}[ \t](?:[^\r\n]{0,100}[ \t])?"
            rf"-p[ \t]{{0,4}}[\"']?(?P<value>{_MIXED}[^\s\"'`$]{{8,128}})(?=$|[\s\"'])"
        ),
        finding_type="credential",
        positive="sqlcmd -S h -U sa -P " + "FAKE!only#42",
        negative="sqlcmd -S h -U sa -P $MOT_DE_PASSE",
        keywords=(" -u", " --u", "\t-u"),
    ),
    make_rule(
        id="context_option_value",
        description="Option longue sensible ou compte `utilisateur:valeur` d'une commande.",
        regex=(
            r"(?i)(?:(?<![A-Za-z0-9_-])--?[a-z0-9.-]{0,40}"
            r"(?:pass(?:word|wd|phrase)?|requirepass|secret|token|api-?key)[ \t=]{1,4}"
            r"|(?<![A-Za-z0-9_-])--user(?:name)?[ \t=]{1,4}[\w.@-]{1,64}:"
            r"|(?<![A-Za-z0-9_])(?:acc[eè]s|login|compte|connexion)"
            r"[ \t]{0,4}:[ \t]{0,4}[\w.@-]{1,64}:"
            r"|(?:wifi|wlan)[ \t][^\r\n]{0,100}[ \t]password[ \t]{1,4}"
            r"|(?<![A-Za-z0-9_-])(?:7z[ar]?[ \t][^\r\n]{0,200}[ \t]-p"
            r"|vault[ \t]{1,4}login[ \t]{1,4}"
            r"|mc[ \t]{1,4}alias[ \t]{1,4}set[ \t]{1,4}\S{1,64}[ \t]{1,4}"
            r"\S{1,200}[ \t]{1,4}\S{1,64}"
            r"[ \t]{1,4}|snmp-server[ \t]{1,4}community[ \t]{1,4}"
            r"|docker[ \t]{1,4}secret[ \t]{1,4}create[^\r\n<]{0,100}<<<[ \t]{0,4}"
            r"|(?:xfreerdp|rdesktop)[^\r\n]{0,200}[ \t][-/]p[: \t]"
            r"|su[ \t][^\r\n<]{0,100}<<<[ \t]{0,4}"
            r"|pre-shared-key[ \t]{1,4}(?:ascii-text[ \t]{1,4})?"
            r"|(?:tacacs|radius)[^\r\n]{0,60}[ \t]key[ \t]{1,4}(?:[0-9][ \t]{1,4})?"
            r"|(?:user|login|compte)[ \t:=]{1,4}[\w.@-]{1,40}[ \t,;]{1,4}pwd[ \t]{1,8})"
            r"|(?:auth|become)_?pass[ \t=]{1,8}"
            r"|(?<![a-z])(?:mdp|pwd|mot de passe|password)[ \t]{1,4}[\w.@-]{1,40}"
            r"[ \t]{0,4}[-=]>[ \t]{0,4}"
            r"|(?:password|mot de passe|mdp|secret|token)[ \t]{0,4}"
            r"\([^()\r\n]{1,30}\)[ \t]{0,4}[:=]"
            r"[ \t]{0,4}"
            r"|--?[a-z0-9.-]{0,40}pass(?:word|wd|phrase)?(?:-file)?[ \t=]{1,4}<\(echo[ \t]{1,4}"
            r"|(?:token|jeton|cl[eé])[ \t]{1,4}d'[^\s:=]{1,20}[ \t]{0,4}[:=][ \t]{0,4}"
            r"|(?<![A-Za-z0-9_])(?:requirepass|masterauth|bindpw|password)[ \t]{1,8}(?=[\"'`])"
            r"|(?:with|avec|par)[ \t]{1,4}(?:le[ \t]{1,4})?(?:password|mot de passe|mdp)[ \t]{1,4})"
            rf"[\"'`]?{_MIXED}(?P<value>[^\s\"'`,;(){{}}<>$\[\]]{{8,128}})(?=$|[\s\"'`,;)}}\]])"
        ),
        finding_type="credential",
        positive="redis-server --requirepass " + "FAKE!only#42",
        negative="redis-server --requirepass $MOT_DE_PASSE",
        keywords=(
            *("pass", "secret", "token", "key", "--user", "acc", "login", "compte", "connexion"),
            *("mdp", "7z", "alias", "snmp", "<<<", "rdp", "rdesktop", "jeton", "clé", "masterauth"),
            *("bindpw", "pre-shared-key", "tacacs", "radius", "pwd"),
        ),
    ),
    make_rule(
        id="context_dsn",
        description="DSN sans schéma : `utilisateur:valeur@tcp(hôte)`.",
        regex=(
            r"[\"'][\w.-]{1,64}:(?P<value>(?=[^\s@]{0,128}[0-9])(?=[^\s@]{0,128}[A-Za-z])"
            r"[^\s\"'`/@${}<>]{8,128})@(?:(?:tcp|unix)\(|\()"
        ),
        finding_type="credential",
        positive='sql.Open("mysql", "root:' + "FAKE!only#42" + '@tcp(h)/d")',
        negative='sql.Open("mysql", "root:motdepasse@tcp(h1)/d")',
        keywords=("@tcp(", "@unix(", "@("),
    ),
    # Forme générale : nom sensible, court connecteur, littéral. Couvre les
    # langages et bibliothèques qui n'ont pas de règle à eux.
    make_rule(
        id="context_near_literal",
        description="Littéral proche d'un nom sensible sur la même ligne.",
        regex=(
            rf"(?i){_CORE}[A-Za-z0-9_-]{{0,24}}[\"'\])]{{0,3}}"
            r"(?:[^\r\n\"'`;]|\"\"|''){1,40}[\"']"
            rf"(?!0123|/[A-Za-z0-9_{{}}:.-]{{1,40}}/|[^\s\"']{{0,200}}\.html){_MIXED}(?P<value>[^\s\"'`\\\[\]]{{8,256}})[\"']"
        ),
        finding_type="credential",
        positive='page.fill("#password", "' + "FAKE!only#42" + '")',
        negative='page.fill("#password", "obligatoire")',
        keywords=("pass", "pwd", "mdp", "secret", "token", "key"),
    ),
    # Comptes sans aucun nom sensible : la valeur doit porter un signe distinctif,
    # sauf après une adresse (`adresse:valeur`, forme des listes de comptes).
    make_rule(
        id="context_bare_account",
        description="Ligne `utilisateur:valeur` sans nom sensible.",
        regex=(
            r"(?m)^[ \t]{0,8}(?:[-*|][ \t]{1,4})?"
            rf"(?:{_EMAIL}:|(?:{_ACCOUNT}|{_EMAIL})(?:[:,;/]|[ \t]{{1,8}}(?:[/|][ \t]{{1,8}})?)"
            r"(?![$%^&])(?=[^\s\"',;:|]{1,64}[!$^&%]))"
            rf"(?P<value>{_WEAK_VALUE})[ \t]*\|?[ \t]*\r?$"
        ),
        finding_type="credential",
        positive="bob@exemple.fr:" + "FAKEonly42x",
        negative="branch:fix42login",
    ),
    make_rule(
        id="context_person_account",
        description="Prénom suivi de `:` et d'une valeur mêlant lettres et chiffres.",
        regex=(
            r"(?m)(?:^[ \t]{0,8}(?:[-*|][ \t]{1,4})?|[\"'])"
            rf"(?i:{_PERSON})(?:[._-]?[0-9]{{1,4}})?:"
            rf"(?P<value>{_WEAK_VALUE})(?=[ \t]*\r?$|[\"'])"
        ),
        finding_type="credential",
        positive="julie:" + "FAKEonly42x",
        negative="branch:fix42login",
        keywords=(":",),
    ),
    make_rule(
        id="context_account_pair",
        description="Compte courant suivi d'une valeur dans un littéral ou un couple.",
        regex=(
            rf"(?i:[\"'](?:{_ACCOUNT}|{_EMAIL}))"
            r"(?::|[\"'][ \t]{0,4}(?:,|=>|:|and|et|with|avec)[ \t]{0,4}b?[\"'])"
            rf"(?P<value>{_MARKED_VALUE})[\"']"
        ),
        finding_type="credential",
        positive="('admin', '" + "FAKE!only42x" + "')",
        negative="('admin', 'route2panel')",
    ),
    make_rule(
        id="context_hashed_literal",
        description="Littéral d'aspect mot de passe passé à une fonction de hachage.",
        regex=(
            r"(?i)(?<![a-z0-9])(?:sha_?(?:1|224|256|384|512)|md5|blake2[bs]|scrypt|bcrypt"
            r"|pbkdf2\w{0,16}|argon2\w{0,4})"
            r"(?:\.(?:new|hash|create|sum|hashpw|digest)|_hex|sum|hex)?(?:Sync)?\([ \t]{0,4}"
            r"(?:(?:\[\]byte|utf8|str2bytes|Buffer\.from)\()?b?[\"']"
            r"(?-i:(?P<value>" + _MARKED_VALUE + r"))[\"']"
        ),
        finding_type="credential",
        positive="hashlib.sha256(b'" + "FAKE!only42x" + "')",
        negative="hashlib.sha256(b'TestFixture2026')",
        keywords=("sha", "md5", "blake2", "crypt", "pbkdf2", "argon2"),
    ),
    make_rule(
        id="context_session_cookie",
        description="Cookie de session écrit en clair.",
        regex=(
            r"(?i)cookies?[\"']?[ \t]{0,4}[:=,(][^\r\n]{0,200}?(?<![a-z])"
            r"(?:(?:php|j|asp\.net_|connect\.)?sess(?:ion)?(?:_?id)?|sid|auth|jwt|remember\w{0,16})"
            r"[\"']?[=:][ \t]{0,4}[\"']?(?-i:(?P<value>" + _WEAK_VALUE + r"))(?=$|[\s\"';,)])"
        ),
        finding_type="credential",
        positive="Cookie: session=" + "FAKEonly42x" + "; a=b",
        negative="Cookie: session=obligatoire; a=b",
        keywords=("cookie",),
    ),
    make_rule(
        id="context_test_case",
        description="Valeur d'un cas de test dont un paramètre est un mot de passe.",
        regex=(
            r"(?i)(?:TestCase|InlineData|CsvSource|DataRow|parametrize)[^\r\n]{0,160}[\"', ]"
            r"(?-i:(?P<value>" + _WEAK_VALUE + r"))[\"']"
            r"(?=[^\r\n]{0,240}(?:password|passwd|pwd(?=[\"',)])|mdp|mot_?de_?passe))"
        ),
        finding_type="credential",
        positive='[TestCase("x1", "'
        + "FAKEonly42x"
        + '")] public void ConnexionRefusee(string compte, string password)',
        negative='[TestCase("x1", "obligatoire")] void Login(string a, string b)',
        keywords=("testcase", "inlinedata", "csvsource", "datarow", "parametrize"),
    ),
)
