"""Secrets séparés de leur nom par des lignes : tableaux, commentaires, blocs.

Partagé par les deux moteurs (arbre et blobs Git) et par le masquage : une
forme reconnue par l'un doit l'être par tous. Pour un export CSV ou un tableau
Markdown, un seul passage suit la colonne dont l'en-tête est sensible.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from typing import Final

from heimdall.scanner.lookalikes import fold
from heimdall.scanner.signatures import SignatureMatch

_NAME: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:[a-z0-9]{1,24}[ _.-]){0,3}(?:password|passwd|passphrase|pass|pwd|mdp|mot ?de ?passe"
    r"|secret|token|(?:api|secret|access|private)[ _-]?key)"
    r"(?:[ _.-](?!hash|date|expir|reset|change|last|hint|salt|type|id\b)[a-z0-9]{1,16})?"
)
#: Présélection bon marché : sans nom sensible en bord de cellule, rien à suivre.
_HINT: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:passw(?:or)?d|passphrase|pass|pwd|mdp|mot ?de ?passe|secret|token|key)"
    r"(?:[ _.-][a-z0-9]{1,16})?[\"']?[ \t]{0,64}(?:[,;\t|\r\n]|$)"
)
_TITLE: Final[re.Pattern[str]] = re.compile(r"[^\W\d][\w .-]{0,63}")
_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?=[^\d]*\d)(?=[^A-Za-z]*[A-Za-z])[^\s${}<>()]{8,256}"
)
#: Noms d'algorithmes, fréquents dans un en-tête (`password,sha256hash`).
_ALGORITHM: Final[re.Pattern[str]] = re.compile(r"(?i)(?:sha|md|base|utf|aes|rsa|hs|bcrypt)[_-]?\d")
_SEPARATORS: Final[str] = ",;\t|"
_MIN_CELLS: Final[int] = 2
#: Lignes examinées sous un nom sensible pour trouver sa valeur.
MAX_SKIPPED_LINES: Final[int] = 5
#: Fin d'une ligne qui attend encore sa valeur.
_WAITING: Final[tuple[str, ...]] = (":", "=", "(", "[", "{", "|", ">", "-", "\\")
#: `if auth_code:` ouvre un bloc de code, il n'attend pas une valeur.
_BLOCK: Final[re.Pattern[str]] = re.compile(
    r"\s{0,200}(?:async|class|def|elif|except|for|if|match|while|with)\b"
)
_DEFAULT_LINE: Final[re.Pattern[str]] = re.compile(
    r"[ \t]{0,64}[\"']?(?:default|value)[\"']?[ \t]{0,8}[:=]"
)


_ACCOUNT_LIST_FILE: Final[re.Pattern[str]] = re.compile(
    r"(?:[a-z0-9]{1,20}[_. -]){0,3}(?:pass(?:word|wd)s?|credentials?|creds|identifiants?|mdps?"
    r"|mots?[_ -]?de[_ -]?passe|logins?|comptes)(?:[_ -][a-z0-9]{1,20}){0,2}"
    r"(?:\.(?:txt|csv|tsv|lst|list|dat|log|bak))?",
    re.IGNORECASE,
)
_MAX_ACCOUNT_LINE: Final[int] = 512
_ACCOUNT_LINE: Final[re.Pattern[str]] = re.compile(
    r"[ \t]{0,8}(?:[-*][ \t]{1,4})?[\w.@+-]{1,64}(?:[ \t]{0,4}[:;,|=/][ \t]{0,4}|[ \t]{1,8})"
    r"(?P<value>(?!//)(?=[^\s]{0,64}[0-9!$&%#])(?=[^\s]{0,64}[A-Za-z])[^\s:;,|<>]{6,64})\s{0,8}"
)


def next_content(line: str, following: Sequence[str]) -> str | None:
    """Ligne à joindre à ``line`` : vides et commentaires sont sautés.

    Après une accolade ouvrante, une ligne ``default =`` ou ``value:`` proche
    est préférée (``variable "db_password" {`` de Terraform).
    """
    near = following[:MAX_SKIPPED_LINES]
    if not near:
        return None
    if line.rstrip().endswith("{"):
        for candidate in near:
            if _DEFAULT_LINE.match(candidate):
                return candidate
    for candidate in near:
        if candidate.strip() and not candidate.lstrip().startswith(("#", "//")):
            # `TOKEN = 8` a déjà sa valeur : la coller à une ligne lointaine
            # fabriquerait un faux secret.
            waiting = _DEFAULT_LINE.match(candidate) or (
                line.rstrip().endswith(_WAITING) and _BLOCK.match(line) is None
            )
            return candidate if waiting else near[0]
    return near[0]


def _cells(line: str, separator: str, quote: str = '"') -> list[tuple[int, int]]:
    """Bornes des cellules, sans espaces ni guillemets ; un `"a,b"` reste entier."""
    balanced = line.count(quote) % 2 == 0
    cuts = [-1]
    quoted = False
    for match in re.finditer(f"[{quote}{re.escape(separator)}]", line):
        if match[0] == quote:
            quoted = balanced and not quoted
        elif not quoted:
            cuts.append(match.start())
    cuts.append(len(line))
    cells = []
    for left, right in zip(cuts, cuts[1:], strict=False):
        start, end = left + 1, right
        while start < end and line[start] in " \t\r\"'`":
            start += 1
        while end > start and line[end - 1] in " \t\r\"'`":
            end -= 1
        cells.append((start, end))
    return cells


_INSERT: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:insert|replace)[ \t]{1,8}into[ \t]{1,8}[^\s(]{1,128}\s{0,8}\(([^()]{1,2000})\)"
)
#: `INSERT INTO users VALUES (...)` : sans colonnes, toute valeur dense compte.
_ACCOUNT_INSERT: Final[re.Pattern[str]] = re.compile(
    r"(?i)insert[ \t]{1,8}into[ \t]{1,8}[\w.`\"]{0,64}?"
    r"(?:users?|accounts?|members?|logins?|credentials?)[`\"]?[ \t]{1,8}values\b"
)
_NOT_PASSWORD: Final[re.Pattern[str]] = re.compile(
    r"[@/]|\.\w{2,4}$|(?i:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})"
)
_TUPLE: Final[re.Pattern[str]] = re.compile(r"\(((?:[^()'\\]|'(?:[^'\\]|\\.){0,1000}'){0,500})\)")


def _insert_columns(line: str) -> tuple[int, list[int]] | None:
    """Fin de la liste de colonnes d'un ``INSERT`` et rang des colonnes sensibles."""
    match = _INSERT.search(line)
    if match is None:
        return None
    names = [name.strip(" \t`\"[]") for name in match[1].split(",")]
    columns = [rank for rank, name in enumerate(names) if _NAME.fullmatch(fold(name))]
    return (match.end(), columns) if columns else None


def _insert_cells(line: str, start: int, columns: list[int]) -> Iterator[tuple[int, int]]:
    """Valeurs sensibles des tuples ``('bob', '<valeur>')`` d'une ligne."""
    for match in _TUPLE.finditer(line, start):
        cells = _cells(match[1], ",", "'")
        for rank in columns:
            if rank < len(cells) and _is_value(match[1][slice(*cells[rank])]):
                yield match.start(1) + cells[rank][0], match.start(1) + cells[rank][1]


#: Table de comptes sur plusieurs lignes : `USERS = {`, `credentials:`.
_ACCOUNTS: Final[re.Pattern[str]] = re.compile(
    r"(?i)[^\w]{0,64}(?:[\w.$]{1,64}[ \t]{1,4}){0,3}[\w$]{0,32}"
    r"(?:users|accounts|logins|credentials|creds|identifiants|comptes"
    r"|passwords|secrets|tokens|api_?keys)"
    r"[\"']?[ \t]{0,4}(?:=>|[:=])[ \t]{0,4}[\[{(]?[ \t]{0,8}"
)
_ACCOUNT: Final[re.Pattern[str]] = re.compile(
    r"[ \t]{1,64}[\"']?"
    r"(?!(?:id|uuid|version|name|email|url|path|image|hash|date)[\"']?[ \t]{0,4}[:=])"
    r"[\w.@-]{1,64}[\"']?[ \t]{0,4}(?:=>|[:=])[ \t]{0,4}[\"']?"
    r"(?P<value>[^\s\"',]{0,256})[\"']?,?[ \t]{0,8}"
)
_VPN_ACCOUNT: Final[str] = "<auth-user-pass>"
_VPN_VALUE_LINE: Final[int] = 2


def _positional_cells(line: str) -> Iterator[tuple[int, int]]:
    """Valeurs denses d'un ``INSERT INTO users VALUES (...)`` sans colonnes."""
    head = _ACCOUNT_INSERT.search(line)
    if head is None:
        return
    for match in _TUPLE.finditer(line, head.end()):
        for start, end in _cells(match[1], ",", "'"):
            if _is_value(match[1][start:end]) and not _NOT_PASSWORD.search(match[1][start:end]):
                yield match.start(1) + start, match.start(1) + end


def _is_value(text: str) -> bool:
    return _VALUE.fullmatch(text) is not None and _ALGORITHM.match(text) is None


def _header(line: str) -> tuple[str, list[int]] | None:
    """Séparateur et colonnes sensibles si la ligne est un en-tête."""
    folded = fold(line)
    if _HINT.search(folded) is None:
        return None
    for separator in _SEPARATORS:
        if separator not in folded:
            continue
        if separator != "|" and folded.rstrip().endswith(separator):
            continue  # `"token", "autre",` : une liste dans du code, pas un en-tête.
        titles = [folded[start:end] for start, end in _cells(folded, separator)]
        filled = [title for title in titles if title]
        if len(filled) < _MIN_CELLS or not all(_TITLE.fullmatch(title) for title in filled):
            continue
        columns = [index for index, title in enumerate(titles) if _NAME.fullmatch(title)]
        if columns:
            return separator, columns
    return None


def _account_cells(lines: Sequence[str]) -> Iterator[tuple[int, int, int]]:
    """Mots de passe d'une table de comptes ou d'un bloc OpenVPN, ligne par ligne."""
    accounts = False
    for index, line in enumerate(lines):
        if index >= _VPN_VALUE_LINE and lines[index - _VPN_VALUE_LINE].strip() == _VPN_ACCOUNT:
            start = len(line) - len(line.lstrip())
            if _is_value(line.strip()):
                yield index, start, start + len(line.strip())
        for start, end in _positional_cells(line):
            yield index, start, end
        account = _ACCOUNT.fullmatch(line) if accounts else None
        accounts = account is not None or _ACCOUNTS.fullmatch(line) is not None
        if account is not None and _is_value(account["value"]):
            yield index, *account.span("value")


def secret_cells(lines: Sequence[str]) -> Iterator[tuple[int, int, int]]:
    """Rend ``(indice de ligne, début, fin)`` de chaque valeur sous un nom sensible.

    Couvre aussi la forme clé-valeur ``password,<valeur>``. Une ligne vide
    termine le tableau.
    """
    yield from _account_cells(lines)
    current: tuple[str, list[int]] | None = None
    inserted: list[int] = []
    for index, line in enumerate(lines):
        if not line.strip():
            current, inserted = None, []
            continue
        insert = _insert_columns(line)
        if insert is not None:
            inserted = insert[1]
        if inserted:
            for start, end in _insert_cells(line, insert[0] if insert else 0, inserted):
                yield index, start, end
            if line.rstrip().endswith(";"):
                inserted = []
            continue
        found = False
        if current is not None:
            cells = _cells(line, current[0])
            for column in current[1]:
                if column < len(cells) and _is_value(line[slice(*cells[column])]):
                    found = True
                    yield index, *cells[column]
        header = None if found else _header(line)
        if header is None:
            continue
        cells = [cell for cell in _cells(line, header[0]) if cell[0] < cell[1]]
        if (
            len(cells) == _MIN_CELLS
            and _NAME.fullmatch(fold(line[slice(*cells[0])]))
            and _is_value(line[slice(*cells[1])])
        ):
            yield index, *cells[1]
        else:
            current = header


def is_account_list(path: str) -> bool:
    """Vrai si le nom du fichier annonce une liste de comptes (``passwords.txt``)."""
    return _ACCOUNT_LIST_FILE.fullmatch(path.replace("\\", "/").rsplit("/", 1)[-1]) is not None


def _listed_accounts(lines: Sequence[str], path: str) -> Iterator[tuple[int, int, int]]:
    """Valeurs des lignes `compte:valeur` d'un fichier qui s'annonce comme tel.

    Rien dans la ligne ne distingue `bob:soleil42bleu` de `branch:fix42login` ;
    le nom du fichier, si.
    """
    if not is_account_list(path):
        return
    for row, line in enumerate(lines):
        match = _ACCOUNT_LINE.fullmatch(line[:_MAX_ACCOUNT_LINE])
        if match is not None:
            yield row, match.start("value"), match.end("value")


def column_matches(lines: Sequence[str], path: str = "") -> dict[int, list[SignatureMatch]]:
    """Candidats des colonnes sensibles, rangés par indice de ligne."""
    found: dict[int, list[SignatureMatch]] = {}
    cells = dict.fromkeys((*secret_cells(lines), *_listed_accounts(lines, path)))
    for row, start, end in cells:
        value = lines[row][start:end]
        found.setdefault(row, []).append(
            SignatureMatch("credential", "table_column", value, start, spans=((start, end),))
        )
    return found
