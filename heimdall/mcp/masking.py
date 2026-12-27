"""Masquage des valeurs candidates AVANT sérialisation (contrat #16).

Obligation ``masking_before_serialization`` : tous les champs texte lus par
le LLM sont masqués par le programme **avant** l'appel à ``json.dumps``.
Masquer après sérialisation laisserait la valeur dans un buffer ou dans
une trace.

Le scanner déterministe (#22) est livré ; le masquage reste volontairement
conservateur et indépendant. Le LLM juge sur la forme (type, longueur, contexte),
jamais sur la valeur : une valeur masquée en trop ne coûte rien, une valeur
oubliée coûte un secret relu par le LLM et potentiellement recopié dans son
historique de conversation Ollama.
"""

import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from heimdall.scanner.entropy_detection import entropy_spans
from heimdall.scanner.lookalikes import drop_invisible, fold
from heimdall.scanner.signatures import RULES as _SCANNER_RULES
from heimdall.scanner.signatures.model import Rule as _ScannerRule
from heimdall.scanner.tabular import secret_cells

# Marqueur de masquage. Le compte ``redactions`` des contrats est le nombre
# de valeurs remplacées, jamais le nombre de lignes touchées.
REDACTION_MARKER: Final[str] = "<REDACTED:"

#: Après un retour à la ligne, `cle:` est un enfant YAML, pas une valeur : le
#: prendre pour celle de `data:` cachait `data:\n  password: ...` au masquage.
_NOT_A_CHILD_KEY: Final[str] = r"(?![\"']?[A-Za-z_][A-Za-z0-9_.\-]{0,63}[\"']?[ \t]{0,8}:(?:\s|$))"
#: De même sur une ligne : `{password: ...}` et `a = password = ...`.
_NOT_A_NESTED_KEY: Final[str] = (
    r"(?!\{[ \t]{0,4}[\"']?[A-Za-z_][A-Za-z0-9_.\-]{0,63}[\"']?[ \t]{0,8}[:=]"
    r"|[A-Za-z_][A-Za-z0-9_.\-]{0,63}[ \t]{1,8}=[^=])"
)

# clé = "valeur"  /  clé: 'valeur'  (Python, PHP, JSON, YAML, .env)
#
# PAS de borne haute : `{4,}` et non `{4,20000}`. La borne ne protégeait de
# rien (aucun quantificateur imbriqué, et le groupe de valeur s'arrête au
# premier guillemet non échappé — donc aucun backtracking catastrophique)
# mais elle COUPAIT le match : sur `SECRET="` + 50000 caractères + `"`, la
# valeur ne matchait plus, aucun filet ne la rattrapait à basse entropie,
# puis `_masked_line` tronquait à 2000 caractères et le préfixe `SECRET="aaa…`
# repartait **en clair** vers le LLM — vérifié par exécution. La valeur reste
# bornée par sa ligne (1 Mo au plus, `MAX_FILE_BYTES`), et `_looks_like_secret`
# décide toujours si elle est un secret. Coût mesuré : linéaire, sans
# backtracking (voir `MaskingPerformanceTests`).
#
# Les guillemets autour de la CLÉ sont optionnels : `{"password": "…"}` et
# `'api_key': '…'` (JSON, YAML, dict Python) ne matchent plus seulement la
# forme `password = "…"`. Le séparateur `=>` couvre PHP/Ruby.
#
# Deux motifs distincts pour la VALEUR, au lieu d'une classe qui excluait les
# deux types de guillemets : une chaîne entre guillemets doubles peut contenir
# une apostrophe (`password = "it's-secret-123"`) et inversement
# (`password = 'say "hi"'`). Un seul motif ne pouvait pas exprimer les deux
# sans couper la valeur au premier guillemet interne.
#
# Le préfixe `(?<![A-Za-z])` évite de relancer le motif à chaque caractère
# d'une longue valeur (`password = ` + 120 Ko : ~0,45 s → ~0,05 s mesuré).
# Un nom de clé ne peut pas commencer au milieu d'une suite de lettres ; les
# formes utiles (`123password`, `_password`, `.password`) restent couvertes
# car le caractère qui les précède n'est pas une lettre.
_QUOTED_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    rf"\s*(?:=>|[:=])(?:[ \t]*|\s*{_NOT_A_CHILD_KEY})"
    r'"(?P<value>(?:[^"\\\n]|\\.){4,})"'
)

# Même règle pour une valeur entre guillemets simples, qui peut donc contenir
# des guillemets doubles (`'say "hi"'`). L'apostrophe interne échappée reste
# couverte par `\\.` ; une apostrophe non échappée termine la chaîne, comme
# le veut la syntaxe.
_SINGLE_QUOTED_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    rf"\s*(?:=>|[:=])(?:[ \t]*|\s*{_NOT_A_CHILD_KEY})"
    r"'(?P<value>(?:[^'\\\n]|\\.){4,})'"
)

# clé = valeur  (shell, export KEY=..., YAML sans guillemets, TOML)
#
# PAS de borne haute : `{6,}` et non `{6,4096}`. La borne ne protégeait de
# rien (aucun quantificateur imbriqué, et rien ne suit le groupe de valeur —
# donc aucun backtracking possible) mais elle COUPAIT le match : sur
# `SECRET=` + 5000 caractères, les 4096 premiers étaient masqués et les
# 904 derniers repartaient **en clair** après le marqueur, vérifié par
# exécution — une fuite déguisée en masquage. La classe de valeur exclut
# l'espace, les quotes et la ponctuation : une affectation reste donc
# bornée par son segment, jamais par le fichier entier. Coût mesuré sur
# 1 Mo de valeur dense : linéaire, pas de backtracking (voir
# `MaskingPerformanceTests`).
_UNQUOTED_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    rf"\s*(?:=>|[:=])(?:[ \t]*|\s*{_NOT_A_CHILD_KEY}){_NOT_A_NESTED_KEY}"
    r"(?P<value>[^\s\"'`,;)}\]]{6,})"
)

# clé = valeur COURTE (1 à 5 caractères) sous un nom ÉVOCATEUR :
# `SECRET=abc12`, `PASSWORD=1234`, `TOKEN=x1` — un code court, un PIN, un mot
# de passe par défaut. La borne de 6 de `_UNQUOTED_ASSIGNMENT` les laissait
# partir en clair vers le LLM et son historique alors que le nom dit déjà
# « secret ».
#
# Règle SÉPARÉE, et non une borne abaissée dans `_UNQUOTED_ASSIGNMENT` : le
# premier match d'un motif gagne, donc une valeur courte matche TÔT dans la
# ligne (`max_bytes: int` dans une signature) et consommerait la suite du
# texte — le masquage long perdrait alors ses cibles (`DEFAULT_MAX_BYTES`
# n'était plus vu). Deux motifs, deux fenêtres, aucun ombrage : c'est
# vérifié par test (`test_short_rule_does_not_shadow_the_long_one`).
#
# Guillemets d'encadrement OPTIONNELS mais symétriques : `TOKEN="x1"` (2 car.)
# ne matchait aucune règle — `_QUOTED_ASSIGNMENT` exige `{4,}` et les règles
# courtes excluent les quotes — alors que `TOKEN=x1` était masqué. Le groupe
# `value` reste l'intérieur nu (le jugement par
# `_short_evocative_looks_secret` et le marqueur `len=` sont inchangés) ;
# sans guillemet fermant, le motif échoue au lieu de consommer (pas de
# match partiel qui masquerait du code).
_EVOCATIVE_SHORT_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    rf"\s*(?:=>|[:=])(?:[ \t]*|\s*{_NOT_A_CHILD_KEY}){_NOT_A_NESTED_KEY}"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"'`,;)}\]]{1,5})"
    r"(?P=quote)"
)

# Valeur NON QUOTÉE à nom évocateur, avec espaces et ponctuation :
# `password = my secret pass phrase 42`, `password=abc,defghijk99`,
# `DB_PASSWORD: p@ss;word1234`. Les règles précédentes s'arrêtaient au premier
# espace ou à la première virgule/point-virgule, donc la queue de la valeur
# partait en clair. Cette règle prend le reste de la ligne jusqu'à un
# commentaire précédé d'espace (` #`) ou la fin de ligne.
#
# Elle est SÉPARÉE et placée après les règles citées : une valeur entre
# guillemets doit être jugée par la règle citée (intérieur exact, apostrophe
# interne supportée), pas avalée jusqu'à la fin de ligne. Le filtre
# `_evocative_unquoted_looks_secret` refuse en plus les annotations de type et
# les appels de fonction (`api_key: str`, `password = get_password()`) pour ne
# pas noyer le tri sous les faux positifs.
_EVOCATIVE_UNQUOTED_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    r"\s*(?:=>|[:=])\s*"
    r"(?P<value>[^\n]+?)(?=[ \t]+#|\n|$)"
)

# Valeur quotée NON REFERMÉE : `password="hunter2!hunter` (ligne de diff
# tronquée, coquille, multiligne). Les règles citées exigent le guillemet
# fermant, et la règle non quotée refuse explicitement les valeurs commençant
# par un guillemet : le secret partait en clair (revue). Le guillemet ouvrant
# est exclu du span, la valeur va jusqu'à la fin de ligne ou au commentaire
# ` #`, et le jugement reste `_looks_like_secret`. Si un guillemet fermant
# non échappé est trouvé, `_unclosed_quoted_spans` rend la main aux règles
# citées (pas de double masquage).
_UNCLOSED_QUOTED_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    r"\s*(?:=>|[:=])\s*"
    r"(?P<quote>[\"'])(?P<value>[^\n]*?)(?=[ \t]+#|\n|$)"
)

# Valeur sur la ligne suivante : bloc YAML (`passwd: |`), triples guillemets,
# ou élément suivant d'une liste (`"password",\\n"valeur"`).
_YAML_BLOCK_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?m)^(?P<indent>[ \t]{0,64})(?:-[ \t]{1,8})?[\"']?"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?"
    r"[ \t]{0,8}:[ \t]{0,8}[|>][+\-0-9]{0,2}[ \t]{0,8}\r?\n"
    r"(?P<value>(?:(?P=indent)[ \t]+[^\n]*(?:\n|\Z)|[ \t]*\r?\n)+)"
)
_TRIPLE_QUOTED_VALUE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])[\"']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})[\"']?[ \t]{0,8}[:=][ \t]{0,8}"
    r"(?P<quote>\"{3}|'{3})"
)
_LISTED_SECRET: Final[re.Pattern[str]] = re.compile(
    r"(?P<keyquote>[\"'])(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})(?P=keyquote)[ \t]{0,8},"
    r"[ \t]{0,8}(?:\r?\n[ \t]{0,64})?(?P<quote>[\"'])(?P<value>[^\"'\n]{4,256})(?P=quote)"
)
# Appel ou couple d'identifiants : `login('bob', 'valeur')`,
# `credentials = ('bob', 'valeur')`. Seul le second littéral est masqué.
_CREDENTIAL_PAIR: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:log_?in|sign_?in|authenticate|basic_?auth|auth|credentials?|creds)"
    r"[ \t]{0,8}=?[ \t]{0,8}\([ \t]{0,8}[\"'][^\"'\n]{1,64}[\"'][ \t]{0,8},[ \t]{0,8}"
    r"(?P<quote>[\"'])(?P<value>[^\"'\n]{4,256})(?P=quote)"
)
# Suite d'un littéral concaténé : `password = "abc" + "def"`.
_LITERAL_CONTINUATION: Final[re.Pattern[str]] = re.compile(
    r"[\"'][ \t]{0,8}[+.]?[ \t]{0,8}(?:\\?\r?\n[ \t]{0,64})?[+.]?[ \t]{0,8}"
    r"(?P<quote>[\"'])(?P<value>[^\"'\n]{1,4096})(?=(?P=quote))"
)
# « mot de passe : valeur », écrit avec des espaces dans une note.
_SPACED_FRENCH_NAME: Final[re.Pattern[str]] = re.compile(
    r"(?i)mot de passe[ \t]{0,8}[:=][ \t]{0,8}[\"'`]?(?P<value>[^\s\"'`]{4,256})"
)
_PERCENT_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z])(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})%3[Dd](?P<value>[^\s\"'`&;%]{4,})"
)

# Balise XML sensible : `<password>…</password>`, `<api_key>…</api_key>`.
# Le nom de la balise est jugé par `_SECRET_KEY` (voir `_iter_matches`), la
# valeur masquée est l'intérieur seulement. `[^<]` accepte les sauts de ligne :
# un XML indenté (`<password>\n  secret\n</password>`) laissait sinon la
# valeur en clair (revue). Les espaces de bord sont retirés du span pour
# préserver l'indentation ; un `<` brut dans la valeur sans `>` fermant
# (`<password>P@ss<wo1234</password>`) est couvert, tandis qu'une vraie balise
# imbriquée (`<…>`) reste hors périmètre et n'est pas masquée par cette règle.
_XML_SENSITIVE_ELEMENT: Final[re.Pattern[str]] = re.compile(
    r"<(?P<tag>[A-Za-z_][A-Za-z0-9_.:\-]{0,63})(?:\s[^<>]*)?>"
    r"(?P<value>(?:[^<]|<(?![^<>]*>)){1,})"
    r"</(?P=tag)\s*>",
    re.IGNORECASE,
)

# Préfixe de define(...) en PHP : nom nu ou entouré de guillemets symétriques.
# La lecture de la valeur démarre après ce préfixe, sans y revenir.
_DEFINE_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(
    r"(?i)define\s*\(\s*(?P<keyquote>[\"']?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,63})"
    r"(?P=keyquote)\s*,\s*"
)
_DEFINE_QUOTED_VALUE: Final[dict[str, re.Pattern[str]]] = {
    "'": re.compile(r"(?P<value>(?:[^'\\\n]|\\.)*)'"),
    '"': re.compile(r'(?P<value>(?:[^"\\\n]|\\.)*)"'),
}
_DEFINE_CLOSE: Final[re.Pattern[str]] = re.compile(r"\s*\)")
_DEFINE_EXPRESSION_TOKEN: Final[re.Pattern[str]] = re.compile(
    r"(?P<comment>/\*(?:[^*]|\*(?!/))*(?:\*/|\Z)|(?://|\#(?!\[))[^\n]*)"
    r"""|\\[^\n]|'(?:[^'\\\n]|\\.)*'?|"(?:[^"\\\n]|\\.)*"?"""
    r"""|[^\s\\'"./#()\[\]{},]+|[\n\S]"""
)
_DEFINE_CONTINUATION: Final[re.Pattern[str]] = re.compile(r"[^\S\n]*[.,)]")
_DEFINE_BOOLEAN_ARGUMENT: Final[re.Pattern[str]] = re.compile(r",\s*(?:true|false)", re.I)
_DEFINE_CLOSERS: Final[dict[str, str]] = {"(": ")", "[": "]", "{": "}"}

# `.netrc` et directives espace-séparées : `machine github.com login bob
# password S3cretP4ss`, `api_key …`, `secret …`, `token …`. Le nom n'est pas
# suivi de `:`/`=`, donc aucune règle d'affectation ne le voyait. Insensible
# à la casse (`Password`, `API_KEY`), valeur citée (fermée ou non) ou nue
# couverte. Le jeton doit être en début de ligne ou précédé d'un espace : dans
# `<password lang="en">`, le nom est collé à `<` et l'attribut `lang=` ne
# doit pas être pris pour la valeur (revue) ; `(?<!\S)` couvre aussi
# `<ns:password>` et `data-password`.
_NETRC_PASSWORD: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?<!\S)(?P<key>password|passwd|pwd|secret|tokens?(?!izer\b)|api[-_.]?key"
    r"|mot[-_.]?de[-_.]?passe|motdepasse|mdp|cle[-_.]?api|jeton)"
    r"[ \t]+(?![ \t=:])"
    r"(?:"
    r"(?P<quote>[\"'`])(?P<quoted>(?:[^\\\n]|\\.)*?)(?P=quote)"
    r"|[\"'`](?P<unclosed>[^\n]*?)(?=[ \t]+#|\n|$)"
    r"|(?P<value>[^\s\"'`(){}\[\]][^\s\"']*)(?=\s|$)"
    r")"
)

# Option CLI `--password <val>` / `--password=<val>` / `--api-key=…`.
# La valeur peut être citée (`--password "my secret"`).
_CLI_SECRET_OPTION: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w-])--(?P<key>[A-Za-z][A-Za-z0-9_-]{0,63})"
    r"(?:[ \t]*=[ \t]*|[ \t]+(?![ \t=]))"
    r"(?:(?P<quote>[\"'])(?P<quoted>(?:[^\\\n]|\\.)*?)(?P=quote)"
    r"|(?P<value>[^\s\"']+))"
)

# Option CLI à valeur quotée non refermée : `--password "hunter2!hunter`.
# La branche citée ci-dessus exige le guillemet fermant ; sans cette règle,
# la valeur partait en clair. Même filtrage de fermeture que
# `_UNCLOSED_QUOTED_VALUE`.
_CLI_UNCLOSED_QUOTED_OPTION: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w-])--(?P<key>[A-Za-z][A-Za-z0-9_-]{0,63})"
    r"(?:[ \t]*=[ \t]*|[ \t]+(?![ \t=]))"
    r"(?P<quote>[\"'])(?P<value>[^\n]*?)(?=[ \t]+#|\n|$)"
)

# `curl -u admin:Sup3rS3cret` : identifiants passés en argument CLI, hors URL.
# La forme `-u "user:pass"` (guillemets shell autour du couple) et
# `-u user:"pass"` (mot de passe seul cité) sont usuelles dès qu'un caractère
# spécial est présent ; seuls `user:pass` nus étaient vus (revue).
_CLI_USER_PASSWORD: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w-])-u[ \t]+(?![ \t])"
    r"(?:"
    # Guillemets shell autour du couple user:pass, refermés.
    r"(?P<wholequote>[\"'])[^\s:\"']{1,64}:"
    r"(?P<wholevalue>(?:[^\\\n]|\\.)*?)(?P=wholequote)"
    # Même forme, guillemet non refermé (ligne tronquée).
    r"|[\"'][^\s:\"']{1,64}:(?P<wholeunclosed>[^\n]*?)(?=[ \t]+#|\n|$)"
    # Utilisateur nu, mot de passe cité (fermé puis non refermé).
    r"|[^\s:\"']{1,64}:"
    r"(?P<valuequote>[\"'])(?P<quoted>(?:[^\\\n]|\\.)*?)(?P=valuequote)"
    r"|[^\s:\"']{1,64}:[\"'](?P<pwunclosed>[^\n]*?)(?=[ \t]+#|\n|$)"
    # Utilisateur nu, mot de passe nu.
    r"|[^\s:\"']{1,64}:(?P<value>[^\s\"']{1,})"
    r")"
)

# Authorization: Bearer <jeton>
_AUTH_HEADER: Final[re.Pattern[str]] = re.compile(
    r"(?P<key>Authorization)"
    r"\s*[:=]\s*"
    r"(?P<type>[Bb]earer|[Bb]asic|[Tt]oken|[Dd]igest|[Nn]egotiate|"
    r"[Aa]WS4-HMAC-SHA256|[Mm]AC|[Hh]OBA)"
    r"\s+(?P<value>[^\s\"']{6,})"
)

# schéma://utilisateur:motdepasse@hôte
_URL_CREDENTIALS: Final[re.Pattern[str]] = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]{1,16}://)"
    r"(?P<user>[^/@:\s]{1,64})"
    r":"
    r"(?P<value>[^/@\s]{4,256})"
    r"@"
)

# schéma://<jeton>@hôte — jeton d'accès dans le userinfo SANS mot de passe,
# forme standard d'une remote git ou d'un en-tête CI. `_URL_CREDENTIALS`
# exige `utilisateur:motdepasse@`, donc ce jeton-là n'était vu par AUCUNE
# règle : court et sans préfixe connu, il partait en clair (les filets `bare`
# ne rattrapent qu'au-delà de 32 caractères denses ou d'un préfixe connu).
# On masque donc tout userinfo qui A L'AIR d'être un jeton — voir
# `_url_userinfo_looks_secret`.
_URL_USERINFO: Final[re.Pattern[str]] = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]{1,16}://)(?P<value>[^/@\s]{1,256})@"
)

# RFC 7468 §3 : les tirets ne font pas partie de labelchar. Un tiret isolé
# sépare deux groupes, ce qui distingue le label des cinq tirets de fermeture.
# Les espaces multiples restent acceptés par tolérance.
_PEM_LABEL_CHAR: Final[str] = r"[\x21-\x2c\x2e-\x7e]"
_PEM_BOUNDARY: Final[re.Pattern[str]] = re.compile(
    rf"-----(?P<kind>BEGIN|END) +"
    rf"(?P<label>(?:{_PEM_LABEL_CHAR}+(?:(?: +|-){_PEM_LABEL_CHAR}+)*)?)-----"
)
_PEM_METADATA: Final[re.Pattern[str]] = re.compile(
    r"(?:Proc-Type|DEK-Info|Version|Comment|Charset|MessageID|Hash):", re.IGNORECASE
)
# Citation, commentaire et ponctuation autour d'une ligne de clé recopiée.
# `/` et `+` appartiennent à l'alphabet base64 : ils ne sont pas retirés.
_PEM_DECORATION: Final[str] = " \t#>*\"'`|;,()[]-"
_STRICT_BASE64: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+/=]+")

# Jeton nu à préfixe connu : tableau JSON, secret collé seul, copier-coller
# sans affectation. Sans `clé =` devant lui, aucune des règles ci-dessus ne
# le voyait : il sortait en clair (fuite vers l'historique Ollama).
# La queue minimale (8) attrape les vrais jetons (plusieurs dizaines de
# caractères) en ignorant les bouts de factices trop courts pour être
# exploitables. Insensible à la casse : les formes canoniques sont en casse
# fixe (`AKIA`, `ghp_`) mais un secret recopié à la main peut varier.
# Pas de garde à gauche volontairement : un secret *collé* à du remplissage
# (`aaa<jeton>bbb`, évasion par collage) doit être attrapé ; un rattrapage
# au milieu d'un identifiant n'est qu'un faux positif bénin (un marqueur
# au lieu du texte, le tri n'en souffre pas).
_BARE_PREFIXES: Final[tuple[str, ...]] = (
    r"akia",
    r"asia",
    r"sk_live_",
    r"sk_test_",
    r"pk_live_",
    r"pk_test_",
    r"rk_live_",
    r"rk_test_",
    r"ghp_",
    r"gho_",
    r"ghu_",
    r"ghs_",
    r"ghr_",
    r"github_pat_",
    r"glpat-",
    r"xoxb-",
    r"xoxp-",
    r"xoxa-",
    r"shpat_",
    r"whsec_",
    r"npm_",
    r"dop_v1_",
    r"AIza",
    r"ya29\.",
    r"sk-ant-",
    r"sk-proj-",
    r"sk-svcacct-",
    r"hf_",
    r"pypi-",
    r"SG\.",
    r"xapp-",
    r"xwfp-",
    r"xoxe\.",
    r"xoxr-",
    r"xoxs-",
    r"acca",
    r"abia",
)
# Regex factorisée par préfixe initial (trie) pour un balayage linéaire rapide
# en C sur de longues lignes (64 Kio+) tout en couvrant exactement `_BARE_PREFIXES`.
_BARE_KNOWN_TOKEN: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"a(?:kia|sia|cca|bia|iza)|"
    r"d(?:op_v1_)|"
    r"g(?:h[pousr]_|ithub_pat_|lpat-)|"
    r"h(?:f_)|"
    r"n(?:pm_)|"
    r"p(?:k_(?:live|test)_|ypi-)|"
    r"r(?:k_(?:live|test)_)|"
    r"s(?:k_(?:live|test)_|k-(?:ant|proj|svcacct)-|hpat_|g\.)|"
    r"w(?:hsec_)|"
    r"x(?:ox[abprs]-|oxe\.|app-|wfp-)|"
    r"y(?:a29\.)"
    r")[A-Za-z0-9_\-+=/]{8,256}",
    re.IGNORECASE,
)

# Jeton nu sans aucun indice (ni nom, ni préfixe) : il faut exiger plus
# (32 caractères denses) pour ne pas masquer le code ordinaire. La barre
# oblique fait partie de l'alphabet base64. Les chemins et URL identifiés
# gardent le comportement du motif historique, sans barre oblique.
MIN_BARE_DENSE_LENGTH: Final[int] = 32
MIN_BARE_DENSE_BITS: Final[float] = 3.9
_BARE_DENSE_TOKEN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_~+.=/\-])[A-Za-z0-9_~+.=/]{32,512}(?![A-Za-z0-9_~+.=/\-])"
)
_BARE_DENSE_LEGACY_TOKEN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_~+.=-])[A-Za-z0-9_~+.=]{32,512}(?![A-Za-z0-9_~+.=-])"
)
_DENSE_PATH: Final[re.Pattern[str]] = re.compile(
    r"(?:\.\.?/|/(?:bin|dev|etc|home|lib|lib64|media|mnt|opt|proc|root|run|"
    r"sbin|srv|sys|tmp|users|usr|var|workspace)/)(?:[A-Za-z0-9._]+/)+[A-Za-z0-9._]+/?"
    r"|/?(?:[A-Za-z0-9._]+/)+[A-Za-z0-9_]+\.[A-Za-z0-9_]{1,8}",
    re.IGNORECASE | re.ASCII,
)

# Reste d'URL sans userinfo, paramètre, chiffre ni casse mélangée : aucun
# segment ne peut être un jeton. Tout le reste garde le jugement habituel.
_PLAIN_URL_REST: Final[re.Pattern[str]] = re.compile(
    r"//[a-z]{1,20}(?:[.\-][a-z]{1,20}){1,6}(?:/[a-z]{1,20}(?:[._\-][a-z]{1,20}){0,6}){0,12}/?[.)]?"
)

# Une valeur qui n'est qu'une référence d'environnement n'est pas un secret.
_ENV_REFERENCE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\$\{[^}\s]{1,128}\}|\$[A-Za-z_][A-Za-z0-9_]{0,63}|%[A-Za-z0-9_]{1,64}%|"
    r"os\.(?:environ|getenv)|environ\[[^\]]{1,64}\]|getenv\([^)]{1,64}\)|"
    r"<[^>\n]{1,64}>|\{\{[^}\n]{1,64}\}\})$"
)

# Nom de variable évocateur : le masquage est presque toujours légitime.
#
# `token(?!izer\b)` n'épargne QUE le faux positif `tokenizer`/`TOKENIZER` :
# `token(?![a-z])`, essayé d'abord, excluait aussi `tokens`/`TOKENS` — un
# secret sous une clé au pluriel repartait en clair (régression fail-closed).
# De même `auth(?!or(?:s|ities|ity)?\b)` épargne `author`, `authors`,
# `authority`/`authorities` sans toucher `authorization`, `authentication`
# ni `auth_token`.
_SECRET_KEY: Final[re.Pattern[str]] = re.compile(
    r"(?i)(passwd|password|pwd|secret|token(?!izer\b)|api[-_.]?key|access[-_.]?key|"
    r"private[-_.]?key|credential|authorization|auth(?!or(?:s|ities|ity)?\b)|salt|"
    r"signature|licen[cs]e|bearer|session|cert|webhook|connection[-_.]?string|"
    r"mot[-_.]?de[-_.]?passe|motdepasse|(?:^|[-_.])mdp(?=$|[-_.])|"
    r"cle[-_.]?(?:api|secrete|privee)|jeton|"
    r"passwort|kennwort|contrase(?:n|ñ)a|code[-_.]?pin|pin[-_.]?code)"
)

# Noms GÉNÉRIQUES de second rang : un nom qui se TERMINE par `key`/`pass`/
# `passphrase`, sans qualificatif (`KEY=`, `PASS=`, `AWS_KEY=`, `DB_PASS=`).
# Ils manquaient, et la valeur partait en clair : `KEY=hunter2`,
# `PASS=abc12345`, `AWS_KEY="hunter2"` — vérifié par exécution. Un `key`
# ou `pass` seul est FAIBLE (d'où le second rang, et non l'ajout direct à
# `_SECRET_KEY` : `key = "production"` et `key: "name"` sont du JSON/YAML
# ordinaire, pas des secrets).
#
# Ancrage par FIN : `key$` attrape `AWS_KEY` et `MYKEY` là où `\bkey\b` les
# manquerait (`_` et les majuscules sont des caractères de mot), et laisse
# `keyboard`, `keyword`, `monkey`, `bypass`, `compass` — qui ne se terminent
# pas par ces mots. Volontairement limité à ces trois radicaux : `seed`,
# `nonce` et `pin` ont été essayés puis retirés, ils sont trop fréquents
# hors secret (`cnonce = md5(…)`, `best_key = max(…, key=…)`) pour un gain
# de couverture réel — le bruit se mesure, il ne se devine pas.
_GENERIC_SECRET_KEY: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:key|pass|passphrase)"
    r"(?:[-_.]?(?:prod|production|preprod|staging|dev|test|qa|uat|live|old|new|backup|v?[0-9]{1,4}))?\Z"
)

# Littéraux de langage : jamais un secret, et roadblocks du bruit de la
# règle des valeurs COURTES (`session = None`, `auth = None`, `cert = null`
# — du code ordinaire, pas un secret). Volontairement N'UTILISÉ QUE PAR
# `_short_evocative_looks_secret` : l'appliquer aussi aux règles longues
# changerait leur comportement (mesuré : 10 lignes tierces cesseraient d'être
# masquées), alors qu'aucune n'est demandée par le correctif. Portée
# minimale, effet mesuré.
_CODE_LITERAL: Final[re.Pattern[str]] = re.compile(
    r"(?i)\A(?:none|null|nil|nan|true|false|undefined|self|this|object|void)\Z"
)

# Préfixes de jetons connus (liste courte, maintenue avec le scanner #22).
#
# **DÉRIVÉS** de `_BARE_PREFIXES` : le vocabulaire qui masque un jeton nu et
# celui qui sait dire de quel fournisseur il s'agit ne peuvent plus diverger.
# La liste était recopiée à la main, et `pk_test_` en manquait — le jeton
# était bien masqué, mais typé `generic_secret` : pas de fuite, un tri
# dégradé et un test d'invariant (`prefix_vocabulary_is_fully_mapped`) qui
# passait parce qu'il ne parcourait que la liste de typage. Un préfixe
# ajouté au masquage est donc maintenant connu partout, sans double saisie.
# Normalisation : minuscules (le motif nu est `IGNORECASE`) et échappements
# regex retirés (`ya29\.` → `ya29.`), comme le fait `_secret_type` qui
# compare toujours `value.lower()`.
_KNOWN_PREFIXES: Final[tuple[str, ...]] = tuple(
    prefix.lower().replace("\\", "") for prefix in _BARE_PREFIXES
)


@dataclass(frozen=True)
class _Match:
    """Valeur à masquer : l'intervalle à remplacer et son type."""

    start: int
    end: int
    secret_type: str
    length: int


def shannon_entropy(value: str) -> float:
    """Entropie de Shannon en bits par caractère (même mesure que le #22)."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = float(len(value))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _secret_type(key: str | None, value: str) -> str:
    """Catégorie annoncée dans le marqueur (``SecretType`` du contrat)."""
    lowered = (key or "").lower()
    token = value.lower()
    if token.startswith(_KNOWN_PREFIXES):
        # Invariant : chaque préfixe du vocabulaire est mappé ci-dessous
        # (prouvé par test_prefix_vocabulary_is_fully_mapped). La sortie de
        # boucle sans retour est donc inatteignable ; le repli générique
        # reste par sécurité si le vocabulaire bouge sans la table.
        for prefixes, secret_type in (  # pragma: no branch
            (("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "github"),
            (("glpat-",), "gitlab"),
            (("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-", "xwfp-", "xoxe."), "slack"),
            (("sk_live_", "sk_test_", "pk_live_", "pk_test_", "rk_live_", "rk_test_"), "stripe"),
            (("shpat_", "whsec_"), "webhook_secret"),
            (("npm_", "dop_v1_", "hf_", "pypi-"), "package_token"),
            (("aiza", "ya29."), "google_api_key"),
            (("akia", "asia", "acca", "abia"), "aws"),
            (("sk-proj-", "sk-svcacct-"), "openai"),
            (("sk-ant-",), "anthropic"),
            (("sg.",), "sendgrid"),
        ):
            if token.startswith(prefixes):
                return secret_type
    if token.startswith("-----begin") or ("private" in lowered and "key" in lowered):
        return "private_key"
    if "aws" in lowered:
        return "aws"
    if "ssh" in lowered:
        return "ssh_key"
    if "openai" in lowered:
        return "openai"
    return "generic_secret"


# Seuils d'entropie (bits par caractère) et de longueur : sans indice dans
# le nom de la variable, une valeur courte ou prévisible n'est pas un secret.
# Le scanner #22 utilise la même mesure sur les octets ; le masquage garde ses
# seuils conservateurs car il couvre aussi les champs non produits par lui.
# Borne assumée et documentée (ADR-003 §7) : une valeur courte (moins de 16
# caractères) à nom neutre (`MY_DATA="motdepasse12"`) N'EST PAS masquée.
# L'alternative — masquer toute valeur affectée dès 8 caractères —
# noierait le tri sous les faux positifs (`name="production"`,
# `host="database-01"` : indiscernables par entropie) et apprendrait au LLM
# à ignorer les marqueurs (fatigue d'alerte). La détection de précision
# appartient au scanner déterministe (#22) mesuré en #21 ; ce module reste
# un filet large, jamais un détecteur.
MIN_ENTROPY_LENGTH: Final[int] = 16
MIN_ENTROPY_BITS: Final[float] = 3.5


_AUTH_SCHEMES: Final[frozenset[str]] = frozenset(
    {"bearer", "basic", "token", "digest", "negotiate", "aws4-hmac-sha256", "mac", "hoba"}
)

# Seuils du userinfo d'URL : ce qu'il faut pour distinguer un jeton d'accès
# d'un simple nom d'utilisateur. Mesurés sur un corpus (secrets ≥ 3,09 bits
# par caractère — `monmotdepasse`, `tok1234567890`, `dXNlcjpwYXNz…` — contre
# identités ≤ 2,91 — `utilisateur`, `robotaccount` — plus `alice` et
# `deploy`, trop courtes de toute façon) : 3,0 bits sépare les deux groupes
# sans faux positif mesuré. Le préfixe connu court-circuite le seuil : un
# `ghp_…` est un jeton même tronqué.
MIN_URL_USERINFO_LENGTH: Final[int] = 8
MIN_URL_USERINFO_BITS: Final[float] = 3.0

# Longueur minimale de la valeur dans la règle courte : sous 2 caractères,
# ce n'est pas un credential mais une constante (`token = 0`).
MIN_SHORT_VALUE_LENGTH: Final[int] = 2

# Valeur non quotée évocatrice : sous 6 caractères, la règle longue ou la
# règle courte s'en charge ; au-delà, plusieurs mots peuvent être une phrase
# de passe (`correct horse battery staple`).
MIN_EVOCATIVE_UNQUOTED_LENGTH: Final[int] = 6
MIN_PASSPHRASE_WORDS: Final[int] = 2


def _generic_name_carries_a_secret(key: str, value: str) -> bool:
    """`KEY=`, `PASS=`, `AWS_KEY=` : la valeur vaut-elle un credential ?

    Second rang assumé : le nom est faible (`key`, `pass` sont aussi les
    champs d'un JSON ou d'un YAML ordinaire), donc la valeur doit encore
    y ressembler — au moins un chiffre (`hunter2`, `abc12345`, `ab12`) ou
    un préfixe de jeton connu. Mesuré sur 1,29 million de lignes de corpus
    : `key = "production"` et `key: "name"` restent lisibles, tandis que
    `KEY=hunter2`, `PASS=abc12345`, `AWS_KEY="hunter2"` et `MYKEY=ab12`
    passent au marqueur.
    """
    if _GENERIC_SECRET_KEY.search(key) is None:
        return False
    if value.lower().startswith(_KNOWN_PREFIXES):
        return True
    return any(character.isdigit() for character in value)


def _looks_like_secret(key: str | None, value: str) -> bool:
    """Décide si une valeur doit être masquée (conservateur en cas de doute)."""
    if not value or _ENV_REFERENCE.match(value):
        return False
    if key is not None and key.lower() == "authorization" and value.lower() in _AUTH_SCHEMES:
        return False
    if value.lower().startswith(_KNOWN_PREFIXES):
        return True
    if key is not None:
        if _SECRET_KEY.search(key):
            return True
        if _generic_name_carries_a_secret(key, value):
            return True
    # Sans indice de nom, il faut une valeur longue et dense : c'est la même
    # mesure d'entropie que le scanner #22, appliquée ici pour ne rien laisser passer.
    return len(value) >= MIN_ENTROPY_LENGTH and shannon_entropy(value) >= MIN_ENTROPY_BITS


def _url_userinfo_looks_secret(value: str) -> bool:
    """Un userinfo d'URL est-il un jeton plutôt qu'un nom d'utilisateur ?"""
    if value.lower().startswith(_KNOWN_PREFIXES):
        return True
    return len(value) >= MIN_URL_USERINFO_LENGTH and shannon_entropy(value) >= MIN_URL_USERINFO_BITS


def _url_credential_spans(match: re.Match[str]) -> list[_Match]:
    """Spans d'une URL `user:password@` : mot de passe toujours, user si jeton.

    Sans le second span, un secret en position user (`https://<jeton>:pwd@h`,
    contenu scanné piégé) partait en clair : `_URL_USERINFO` (userinfo seul)
    était ensuite écarté par `_overlaps`, la règle mot-de-passe ayant gagné
    la fusion. Le `user` seul (`alice`, `admin`) reste lisible : c'est lui
    qui sert au tri, et le seuil est le même que pour l'userinfo seul.
    """
    spans = [_span_match(match, "value", "url_password")]
    if _url_userinfo_looks_secret(match.group("user")):
        spans.append(_span_match(match, "user", "url_userinfo"))
    return spans


def _short_evocative_looks_secret(key: str, value: str) -> bool:
    """Valeur de 1 à 5 caractères sous un nom évocateur : secret ou code ?

    Deux filtres, dans cet ordre :

    1. `_CODE_LITERAL` : `session = None`, `auth = None`, `cert = null` — du
       code ordinaire, jamais un secret.
    2. **au moins un chiffre** et **au moins deux caractères** dans la
       valeur : un credential court est alphanumérique (`1234`, `abc12`,
       `x1`), alors qu'un mot de 1 à 5 lettres — ou une constante
       numérique d'un caractère (`token = 0`, `AUTHTYPE_SERVER = 0`) — est du
       vocabulaire de code. Mesuré sur 1,29 million de lignes de corpus
       (dépôt Heimdall + bibliothèques tierces) : 0 faux positif dans le
       dépôt lui-même, et 0 ligne précédemment masquée n'est démasquée par
       ce correctif.
    """
    if len(value) < MIN_SHORT_VALUE_LENGTH or _CODE_LITERAL.match(value):
        return False
    if not any(character.isdigit() for character in value):
        return False
    return _SECRET_KEY.search(key) is not None or _generic_name_carries_a_secret(key, value)


def _unquoted_name_is_evocative(key: str, value: str) -> bool:
    """Le nom suffit-il à lui seul, ou faut-il un indice dans la valeur ?"""
    if _SECRET_KEY.search(key):
        return True
    if _generic_name_carries_a_secret(key, value):
        return True
    return _GENERIC_SECRET_KEY.search(key) is not None and (
        len(value.split()) >= MIN_PASSPHRASE_WORDS or any(character in value for character in ",;")
    )


def _unquoted_value_has_credential_signal(value: str) -> bool:
    """Au moins un signal qui distingue un secret d'un mot de code."""
    if value.lower().startswith(_KNOWN_PREFIXES):
        return True
    if any(character.isdigit() for character in value):
        return True
    if any(character in value for character in ",;"):
        return True
    return len(value.split()) >= MIN_PASSPHRASE_WORDS


def _evocative_unquoted_looks_secret(key: str, value: str) -> bool:
    """Valeur non quotée à nom évocateur : jusqu'où masquer ?

    Le motif prend le reste de la ligne (espaces, `,`, `;` inclus), mais tout
    l'espace n'est pas un secret : une annotation de type (`api_key: str`), un
    appel de fonction (`password = get_password()`) ou un littéral
    (`session = None`) doivent rester lisibles. On exige donc, en plus d'un
    nom évocateur, un signal de credential : préfixe connu, chiffre, virgule
    ou point-virgule, plusieurs mots (phrase de passe) — et on refuse la
    ponctuation de code (`()[]{}`, `->`). Le commentaire éventuel n'est pas
    inclus dans la valeur masquée (le motif s'arrête avant ` #`), mais une
    valeur qui contient un `#` collé est masquée jusqu'au bout : une valeur
    en trop ne coûte rien, une queue de secret coûte une fuite.
    """
    candidate = value.strip()
    if not candidate:
        return False
    significant = candidate.split("#", 1)[0].rstrip()
    if len(significant) < MIN_EVOCATIVE_UNQUOTED_LENGTH or significant[0] in "\"'":
        return False
    if _ENV_REFERENCE.match(significant) or _CODE_LITERAL.match(significant):
        return False
    if not _unquoted_name_is_evocative(key, significant):
        return False
    if any(character in significant for character in "()[]{}") or "->" in significant:
        return False
    return _unquoted_value_has_credential_signal(significant)


def _evocative_unquoted_span(match: re.Match[str]) -> _Match:
    """Span du reste de ligne, espaces de fin exclus."""
    value = match.group("value").rstrip()
    start = match.start("value")
    return _Match(start, start + len(value), _secret_type(match.group("key"), value), len(value))


def _unclosed_quoted_spans(match: re.Match[str]) -> list[_Match]:
    """Valeur après guillemet ouvrant, si la ligne ne referme pas la citation.

    Un guillemet fermant non échappé est cherché dans la valeur (les `\\"`
    comptent comme échappés). S'il existe, les règles citées s'en chargent et
    cette règle de rattrapage ne produit aucun span : pas de double masquage
    ni de commentaire avalé. Sinon, un nom évocateur suffit à masquer jusqu'à
    la fin de la valeur, commentaire ` #` exclu.
    """
    value = match.group("value")
    quote = match.group("quote")
    index = 0
    while index < len(value):
        character = value[index]
        if character == "\\":
            index += 2
            continue
        if character == quote:
            return []
        index += 1
    value = value.rstrip()
    if not value or not _looks_like_secret(match.group("key"), value):
        return []
    start = match.start("value")
    return [_Match(start, start + len(value), _secret_type(match.group("key"), value), len(value))]


def _xml_sensitive_spans(match: re.Match[str]) -> list[_Match]:
    """`<password>…</password>` : seule la valeur intérieure est masquée.

    Les espaces et sauts de ligne de bord sont hors span : un XML indenté
    garde sa mise en forme, seul le secret est remplacé. Le contenu interne
    (y compris multiligne) est masqué d'un bloc.
    """
    key = match.group("tag")
    raw = match.group("value")
    value = raw.strip()
    if not value or not _looks_like_secret(key, value):
        return []
    start = match.start("value") + len(raw) - len(raw.lstrip())
    return [_Match(start, start + len(value), _secret_type(key, value), len(value))]


def _trimmed_span(text: str, start: int, end: int, key: str) -> list[_Match]:
    """Intervalle sans ses espaces de bord, si le nom désigne un secret."""
    raw = text[start:end]
    value = raw.strip()
    if not value or _SECRET_KEY.search(key) is None and not _looks_like_secret(key, value):
        return []
    start += len(raw) - len(raw.lstrip())
    return [_Match(start, start + len(value), _secret_type(key, value), len(value))]


def _multiline_spans(text: str) -> list[_Match]:
    """Valeurs portées par les lignes qui suivent un nom sensible."""
    spans: list[_Match] = []
    if "|" in text or ">" in text:
        for match in _YAML_BLOCK_VALUE.finditer(text):
            spans.extend(_trimmed_span(text, *match.span("value"), match.group("key")))
    for quote in ('"""', "'''"):
        position = 0
        while (opening := text.find(quote, position)) != -1:
            closing = text.find(quote, opening + 3)
            end = len(text) if closing == -1 else closing
            line_start = text.rfind("\n", max(0, opening - 256), opening) + 1
            prefix = _TRIPLE_QUOTED_VALUE.search(text, max(line_start, opening - 256), opening + 3)
            if prefix is not None and prefix.end() == opening + 3:
                spans.extend(_trimmed_span(text, opening + 3, end, prefix.group("key")))
            position = end + 3
    return spans


def _listed_spans(text: str) -> list[_Match]:
    """Nom et valeur séparés par une virgule, couples d'identifiants, `%3D`."""
    spans = [
        _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
        for match in _LISTED_SECRET.finditer(text)
        if _SECRET_KEY.search(match.group("key"))
        and _SECRET_KEY.search(match.group("value")) is None
        and any(character.isdigit() for character in match.group("value"))
    ]
    spans.extend(
        _span_match(match, "value", _secret_type("password", match.group("value")))
        for match in _CREDENTIAL_PAIR.finditer(text)
        if _looks_like_secret("password", match.group("value"))
    )
    spans.extend(
        _span_match(match, "value", _secret_type("password", match.group("value")))
        for match in _SPACED_FRENCH_NAME.finditer(text)
        if _looks_like_secret("password", match.group("value"))
    )
    if "%3" in text:
        spans.extend(
            _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
            for match in _PERCENT_ASSIGNMENT.finditer(text)
            if _looks_like_secret(match.group("key"), match.group("value"))
        )
    return spans


def _continuation_spans(text: str, quoted: list[_Match]) -> list[_Match]:
    """Littéraux concaténés à une valeur déjà jugée secrète."""
    spans: list[_Match] = []
    covered = 0
    for item in sorted(quoted, key=lambda match: match.start):
        position = item.end
        while position >= covered:
            following = _LITERAL_CONTINUATION.match(text, position)
            if following is None:
                break
            spans.append(_span_match(following, "value", item.secret_type))
            position = covered = following.end("value")
    return spans


def _is_plain_url(key: str, value: str) -> bool:
    """`https://exemple.com/docs/page` : rien d'autre que des mots ordinaires."""
    return key.lower() in {"http", "https"} and _PLAIN_URL_REST.fullmatch(value) is not None


def _define_expression_end(text: str, start: int, limit: int) -> int:
    """Fin de l'appel en tenant compte des délimiteurs de son expression."""
    closers: list[str] = []
    continues = False
    for token in _DEFINE_EXPRESSION_TOKEN.finditer(text, start, limit):
        pos = token.start()
        char = text[pos]
        if token.start("comment") != -1:
            continue
        if char == "\n":
            # Un commentaire de ligne peut précéder un fragment concaténé.
            if not (closers or continues or _DEFINE_CONTINUATION.match(text, pos + 1, limit)):
                return pos
            continue
        # Le lexer consomme les chaînes, échappements et commentaires
        # comme des jetons opaques. Seuls les délimiteurs isolés comptent.
        if char in _DEFINE_CLOSERS:
            closers.append(_DEFINE_CLOSERS[char])
        elif closers and char == closers[-1]:
            closers.pop()
        elif not closers and char == ")":
            return pos
        elif char in ")]}":
            newline = text.find("\n", pos, limit)
            return limit if newline == -1 else newline
        continues = char in ".,"
    return limit


def _define_quoted_span(
    text: str, start: int, quoted: re.Pattern[str], key: str, limit: int
) -> tuple[int, int, int]:
    # Le guillemet ouvrant d'un autre appel serait une borne pour ce motif.
    match = quoted.match(text, start + 1)
    if match is None:
        # Une valeur tronquée à nom sensible reste à protéger.
        newline = text.find("\n", start + 1, limit)
        end = limit if newline == -1 else newline
        return start + 1, end, end

    literal_start, literal_end = match.span("value")
    limit = max(limit, match.end())
    close = _DEFINE_CLOSE.match(text, match.end(), limit)
    if close is not None:
        return literal_start, literal_end, close.end()

    # Une concaténation ou un argument supplémentaire peut contenir
    # d'autres valeurs sensibles. Lire le suffixe une seule fois.
    scanned = _define_expression_end(text, match.end(), limit)
    suffix = text[match.end() : scanned].rstrip()
    if not suffix or (
        _DEFINE_BOOLEAN_ARGUMENT.fullmatch(suffix) and _looks_like_secret(key, match.group("value"))
    ):
        return literal_start, literal_end, scanned
    return start, match.end() + len(suffix), scanned


def _define_spans(text: str) -> list[_Match]:
    """Repère les valeurs sans relire un suffixe à chaque préfixe."""
    if "(" not in text:
        return []
    spans: list[_Match] = []
    scanned = protected_end = -1
    prefixes = list(_DEFINE_ASSIGNMENT.finditer(text))
    for index, prefix in enumerate(prefixes):
        start = prefix.end()
        if start == len(text):
            break
        key = prefix.group("key")
        # Le prochain préfixe est une borne de lecture uniquement s'il est
        # déjà dans la zone analysée. Il ne borne jamais le masquage.
        limit = len(text)
        explicit = _SECRET_KEY.search(key) is not None
        if (start < protected_end or not explicit) and index + 1 < len(prefixes):
            following = prefixes[index + 1].start()
            if following < scanned:
                limit = following
        limited = limit < len(text)
        quoted = _DEFINE_QUOTED_VALUE.get(text[start])
        if quoted is not None:
            start, end, checked = _define_quoted_span(text, start, quoted, key, limit)
        else:
            end = checked = _define_expression_end(text, start, limit)
        scanned = max(scanned, checked)
        conservative = limited and checked >= limit
        if conservative:
            # La lecture bornée n'a pas établi une fin d'expression.
            # Protéger la zone déjà lue sans réévaluer chaque suffixe.
            start = max(prefix.end(), protected_end)
            end = scanned
        elif quoted is None:
            closed = checked < limit and text[checked] == ")"
            if not (closed or explicit):
                continue
            end = start + len(text[start:end].rstrip())
        if end <= protected_end:
            continue
        value = text[start:end]
        if conservative or _looks_like_secret(key, value):
            spans.append(_Match(start, end, _secret_type(key, value), len(value)))
            protected_end = end
    return spans


def _netrc_spans(match: re.Match[str]) -> list[_Match]:
    """`.netrc` et directives espace-séparées : seule la valeur est masquée."""
    if match.group("quoted") is not None:
        group = "quoted"
    elif match.group("unclosed") is not None:
        group = "unclosed"
    else:
        group = "value"
    key = match.group("key")
    value = match.group(group)
    if group == "value" and key.lower() not in {"password", "passwd", "pwd"}:
        line_start = match.string.rfind("\n", 0, match.start("key")) + 1
        at_line_start = not match.string[line_start : match.start("key")].strip()
        has_signal = value.lower().startswith(_KNOWN_PREFIXES) or any(
            character.isdigit() or character == "*" for character in value
        )
        if not at_line_start and not has_signal:
            return []
    if _CODE_LITERAL.match(value) or not _looks_like_secret(key, value):
        return []
    return [_span_match(match, group, _secret_type(key, value))]


def _cli_secret_option_spans(match: re.Match[str]) -> list[_Match]:
    """`--password <val>` : valeur citée ou nue, jamais le nom de l'option."""
    group = "quoted" if match.group("quoted") is not None else "value"
    value = match.group(group)
    key = match.group("key")
    if not _looks_like_secret(key, value):
        return []
    return [_span_match(match, group, _secret_type(key, value))]


def _cli_user_password_spans(match: re.Match[str]) -> list[_Match]:
    """`-u user:pass` : le mot de passe seul, l'utilisateur reste lisible."""
    if match.group("wholevalue") is not None:
        group = "wholevalue"
    elif match.group("wholeunclosed") is not None:
        group = "wholeunclosed"
    elif match.group("quoted") is not None:
        group = "quoted"
    elif match.group("pwunclosed") is not None:
        group = "pwunclosed"
    else:
        group = "value"
    value = match.group(group)
    if not _looks_like_secret("password", value):
        return []
    return [_span_match(match, group, _secret_type("password", value))]


_SCANNER_LABEL_BY_TYPE: Final[dict[str, str]] = {
    "aws": "aws",
    "stripe": "stripe",
    "slack": "slack",
    "pat": "github",
    "pem": "private_key",
    "url_credentials": "url_password",
}
_DEFAULT_MASK_LABEL: Final[str] = "generic_secret"  # noqa: S105  # nosec B105 - étiquette de catégorie

#: Règles du scanner exécutées comme source unique de vérité avant envoi LLM.
#: Les règles contextuelles génériques (`credential_*`) et `pem_*` sont déjà
#: couvertes par les règles multilignes dédiées du masquage ; `url_password`
#: et `authorization_header` sont déjà gérées avec plus de spécificité ci-dessus.
_MASKING_SCANNER_RULES: Final[tuple[_ScannerRule, ...]] = tuple(
    rule
    for rule in _SCANNER_RULES
    if not rule.id.startswith(("credential_", "pem_", "url_", "authorization_"))
)

#: Pré-filtre C compilé sensible à la casse (table de premier octet en C) pour
#: éviter de parcourir les N regex du registre sur un texte dense sans ancre.
_SCANNER_FAST_ANCHOR: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"A(?:KIA|SIA|BIA|CCA|Iza)|"
    r"S(?:G\.)|"
    r"d(?:op_v1_)|"
    r"e(?:yJ)|"
    r"g(?:h[pousr]_|ithub_pat_|lpat-)|"
    r"h(?:f_|ooks\.slack\.com)|"
    r"n(?:pm_)|"
    r"p(?:ypi-|rivate_key)|"
    r"r(?:k_(?:live|test)_)|"
    r"s(?:k_(?:live|test)_|k-)|"
    r"w(?:hsec_)|"
    r"x(?:ox[abprs]-|oxe\.|app-|wfp-)|"
    r"y(?:a29\.)"
    r")"
)
#: Pré-filtre insensible à la casse déclenché uniquement si `=` ou `:` est présent,
#: ou si une forme CLI/SQL/setter connue apparaît.
_SCANNER_ASSIGN_ANCHOR: Final[re.Pattern[str]] = re.compile(
    r"(?:aws_secret|secret_access_key|accountkey=|sharedaccesskey=|sharedaccesssignature=)",
    re.IGNORECASE,
)
_SCANNER_CONTEXT_ANCHOR: Final[re.Pattern[str]] = re.compile(
    r"(?:mysql|sshpass|curl|setx|openssl|define|value[\"']?[ \t]{0,8}[:=]|"
    r"jwt\.|bcrypt|hmac|cipher|fernet|pbkdf2|scrypt|_password|password_|sign_?in|authenticate|"
    r"basic_?auth|(?:mot de passe|cl[eé] api)[ \t]|[=!]=|cookie|requirepass|masterauth|"
    r"(?:password|passwd|passphrase|secret|token|mdp|key)[ \t]{1,16}\S|"
    r"^[^:\s]{1,253}:(?:[0-9]{4,5}|\*):|login|redis-cli|htpasswd|sudo|identified[ \t]+by|"
    r"set_?(?:password|secret|api_?key|token|mot_?de_?passe)|"
    r"connect|cred|%22|ldap|mongo|rootpw|bindpw|securestring|smbclient|lftp|psk[ \t]{0,4}=|"
    r"set_?var|assword|create_(?:super)?user|pdo\(|insert[ \t]+into|"
    r"useradd|usermod|ssh-keygen|zip|7z|psexec|net[ \t]+use|keytool|"
    r"passphrase|aws[ \t]|passwd|kinit|cryptsetup|--password|"
    r"(?<![a-z])pw[\"'\])]{0,3}[ \t]{0,4}[!:=]|"
    r"mot de passe|passcode|wi-?fi|wpa|psw|(?<![a-z])pswd|case[ \t]|"
    r"sp_addlogin|auth_basic|"
    r"sign_?with|signedstring|tochararray|ftp|sequelize|rdesktop|xfreerdp|base64|"
    r"acc[eè]s|compte|connexion|--user|getconnection|@(?:tcp|unix)?\(|alias|snmp|<<<|"
    r"\((?:mdp|pw)\)|users|accounts|logins|identifiants|comptes|cargo|rabbitmq|rclone|"
    r"identified|setenv|xh[ \t]|https?[ \t]|[ \t]--?u(?:ser(?:name)?)?[ \t=]|"
    r"(?:pass|pwd|secret|token|key|mdp)[^\r\n]{0,60}[\"'?>`]|[\"'][^\r\n]{1,40}(?:pass|mdp)|"
    r"(?:pass|pwd|secret|token|key|mdp|jeton|auth|cle)[A-Za-z0-9_.-]{0,48}[\"'\\\[\]*]{0,4}"
    r"[ \t]{0,8}[:=({\n><]|<<<|://:)",
    re.IGNORECASE | re.MULTILINE,
)


_DIGIT: Final[re.Pattern[str]] = re.compile(r"[0-9]")
#: Les autres règles exigent un chiffre dans la valeur : sans chiffre, inutile
#: de les parcourir.
_RULES_WITHOUT_DIGIT: Final[tuple[_ScannerRule, ...]] = tuple(
    rule for rule in _MASKING_SCANNER_RULES if "{0,256}[0-9])" not in rule.regex
)

#: Forme sans laquelle la règle ne peut pas aboutir : bien moins coûteuse à
#: chercher que le nom sensible, qu'il faut essayer à chaque position.
_RULE_SHAPES: Final[dict[str, re.Pattern[str]]] = {
    "context_connect_call": re.compile(r",[^\r\n\"'`]{0,40}[\"'][^\"'`\s:/]{8,256}[\"']"),
    "context_commented": re.compile(r"\n[ \t]{0,64}(?:#|//|\r?\n)"),
    "context_wrapped": re.compile(r"[(\[{\\=:]\s{0,64}[A-Za-z]?[\"'][^\"'\s]{8}"),
    "context_fallback": re.compile(
        r"(?:[,=?|:]|[oO][rR]|[eE][lL][sS][eE])\s{0,64}[A-Za-z]?[\"'][^\"'\s]{8}"
    ),
    "context_spaced_literal": re.compile(r"[A-Za-z0-9_-][ \t]{1,8}[\"'][^\"'\s]{8}|=\\\s"),
}


def _scanner_signature_matches(text: str) -> list[_Match]:
    """Réutilise directement le registre de signatures du scanner (O(n), 1 passe)."""
    if not text:
        return []
    has_prefix = _SCANNER_FAST_ANCHOR.search(text) is not None
    has_assign = (
        not has_prefix
        and ("=" in text or ":" in text)
        and _SCANNER_ASSIGN_ANCHOR.search(text) is not None
    )
    has_context = (
        not has_prefix
        and not has_assign
        and _SCANNER_CONTEXT_ANCHOR.search(text) is not None
    )
    if not has_prefix and not has_assign and not has_context:
        return []
    lowered: str | None = None
    found: list[_Match] = []
    rules = _MASKING_SCANNER_RULES if _DIGIT.search(text) else _RULES_WITHOUT_DIGIT
    for rule in rules:
        if rule.keywords:
            if lowered is None:
                lowered = text.casefold()
            if not any(kw in lowered for kw in rule.keywords):
                continue
        shape = _RULE_SHAPES.get(rule.id)
        if shape is not None and shape.search(text) is None:
            continue
        for match in rule.pattern.finditer(text):
            val = match.group("value")
            if not val:
                continue
            start, end = match.span("value")
            mask_type = _secret_type(rule.id, val)
            if mask_type == _DEFAULT_MASK_LABEL:
                mask_type = _SCANNER_LABEL_BY_TYPE.get(rule.secret_type, _DEFAULT_MASK_LABEL)
            found.append(_Match(start, end, mask_type, end - start))
    return found


def _table_matches(text: str) -> list[_Match]:
    """Valeurs d'une colonne dont l'en-tête désigne un secret (CSV, tableau)."""
    lines = text.split("\n")
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line) + 1)
    return [
        _Match(offsets[row] + start, offsets[row] + end, _DEFAULT_MASK_LABEL, end - start)
        for row, start, end in secret_cells(lines)
    ]


def _bare_known_matches(text: str) -> list[_Match]:
    """Jetons nus à préfixe connu, où qu'ils apparaissent."""
    return [
        _Match(match.start(), match.end(), _secret_type(None, match.group(0)), len(match.group(0)))
        for match in _BARE_KNOWN_TOKEN.finditer(text)
    ]


def _is_pem_candidate(content: str) -> bool:
    """Ligne qui peut porter un fragment de clé, citation ou commentaire compris."""
    value = content.replace("\\r", "").replace("\\n", "").strip(_PEM_DECORATION)
    if value.startswith("//"):
        value = value[2:].strip(_PEM_DECORATION)
    if value.endswith(("' +", '" +')):
        value = value[:-3].rstrip(_PEM_DECORATION)
    return bool(value) and (
        _STRICT_BASE64.fullmatch(value) is not None or _PEM_METADATA.match(value) is not None
    )


def _pem_body_spans(body: str, start: int, *, complete: bool) -> list[_Match]:
    """Lignes d'un bloc de clé ; bloc tronqué : toutes les lignes candidates.

    Quand une balise manque, rien ne dit où la clé commence ou finit : une
    ligne de texte au milieu ne rend pas les autres fragments anodins (#275).
    Un mot isolé masqué en trop ne coûte rien.
    """
    spans: list[_Match] = []
    for line in body.split("\n"):
        content = line.rstrip("\r")
        if content.strip() and (complete or _is_pem_candidate(content)):
            length = len(content)
            spans.append(_Match(start, start + length, "private_key", length))
        start += len(line) + 1
    return spans


def _is_private_pem_label(label: str) -> bool:
    normalized = " ".join(label.upper().replace("-", " ").split())
    return f" {normalized}".endswith((" PRIVATE KEY", " PRIVATE KEY BLOCK"))


def has_private_pem_header(text: str) -> bool:
    """Reconnaît une balise de clé privée, ouvrante ou fermante, même orpheline."""
    return any(
        _is_private_pem_label(marker.group("label"))
        for marker in _PEM_BOUNDARY.finditer(text)
    )


def _pem_spans(text: str) -> list[_Match]:
    """Masque les lignes de clé privée, même si une balise manque."""
    if "-----" not in text:
        return []
    spans: list[_Match] = []
    start = 0
    opened = False
    previous_marker_end = 0
    line_start = 0
    metadata_line = False
    for boundary in _PEM_BOUNDARY.finditer(text):
        newline = text.rfind("\n", previous_marker_end, boundary.start())
        if newline >= 0 or previous_marker_end == 0:
            line_start = newline + 1
            metadata_line = (
                _PEM_METADATA.match(text[line_start : boundary.start()].lstrip()) is not None
            )
        previous_marker_end = boundary.end()
        if opened and line_start >= start and metadata_line:
            continue
        private = _is_private_pem_label(boundary.group("label"))
        ends_key = private and boundary.group("kind") == "END"
        if opened or ends_key:
            spans.extend(
                _pem_body_spans(
                    text[start : boundary.start()],
                    start,
                    complete=opened,
                )
            )
        if opened or private:
            spans.append(
                _Match(boundary.start(), boundary.end(), "private_key", len(boundary.group()))
            )
        if private:
            opened = not ends_key
        start = boundary.end()
    if opened:
        spans.extend(_pem_body_spans(text[start:], start, complete=False))
    return spans


_BARE_UUID: Final[re.Pattern[str]] = re.compile(
    r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
)
_BASE64_SEGMENT: Final[re.Pattern[str]] = re.compile(
    r"(?=[^a-z]*[a-z])(?=[^A-Z]*[A-Z])(?=[^0-9]*[0-9])[A-Za-z0-9+]{5,31}={0,2}"
)


def _bare_dense_matches(text: str) -> list[_Match]:
    """Ajoute les jetons avec barre oblique en conservant le filet historique."""
    slash_tokens: list[_Match] = []
    candidates = _BARE_DENSE_TOKEN.finditer(text) if "/" in text else ()
    for candidate in candidates:
        value = candidate.group()
        if "/" not in value:
            continue
        path_like = _DENSE_PATH.fullmatch(value) is not None or (
            value.startswith("//") and candidate.start() > 0 and text[candidate.start() - 1] == ":"
        )
        if not path_like and shannon_entropy(value) >= MIN_BARE_DENSE_BITS:
            slash_tokens.append(
                _Match(candidate.start(), candidate.end(), "generic_secret", len(value))
            )

    # Un segment déjà détectable doit le rester même si le candidat élargi
    # ressemble à un chemin ou dépasse la borne de longueur.
    found = slash_tokens.copy()
    index = 0
    for match in _BARE_DENSE_LEGACY_TOKEN.finditer(text):
        while index < len(slash_tokens) and slash_tokens[index].end <= match.start():
            index += 1
        if index < len(slash_tokens) and slash_tokens[index].start < match.end():
            continue
        token = match.group()
        if shannon_entropy(token) >= MIN_BARE_DENSE_BITS:
            found.append(_Match(match.start(), match.end(), "generic_secret", len(token)))
    # Même jugement que le scanner pour les jetons plus courts ; un chemin ou une
    # URL, que le scanner peut signaler, reste lisible.
    found.extend(
        _Match(start, end, "generic_secret", end - start)
        for start, end in entropy_spans(text, skip=_stays_readable)
    )
    return found


def _stays_readable(token: re.Match[str]) -> bool:
    """Vrai pour un UUID nu ou un jeton à barre oblique sans aspect de base64 court."""
    value = token.group()
    if "/" not in value:
        return _BARE_UUID.fullmatch(value) is not None
    if len(value) >= MIN_BARE_DENSE_LENGTH or token.string[token.start() - 1 : token.start()] in (
        *(":", ".", "~", "@", "$"),
    ):
        return True
    # Un chemin est fait de mots ; un base64 mêle chiffres et casse dans un segment.
    return not any(_BASE64_SEGMENT.fullmatch(part) for part in value.split("/"))


def _span_match(match: re.Match[str], group: str, secret_type: str) -> _Match:
    """Construit un masquage sur le groupe nommé d'un match de règle."""
    return _Match(match.start(group), match.end(group), secret_type, len(match.group(group)))


class _MaskCoverage:
    """Arbre de Fenwick des fins maximales, indexé par début d'intervalle."""

    def __init__(self, groups: list[list[_Match]]) -> None:
        positions = sorted(
            {point for group in groups for item in group for point in (item.start, item.end)}
        )
        self._indices = {pos: index for index, pos in enumerate(positions, start=1)}
        self._max_ends = [0] * (len(positions) + 1)

    def overlaps(self, candidate: _Match) -> bool:
        # Seuls les masques commençant strictement avant la fin comptent.
        index = self._indices[candidate.end] - 1
        while index:
            if self._max_ends[index] > candidate.start:
                return True
            index -= index & -index
        return False

    def add(self, match: _Match) -> None:
        index = self._indices[match.start]
        while index < len(self._max_ends):
            self._max_ends[index] = max(self._max_ends[index], match.end)
            index += index & -index


def _uncovered_define_spans(defines: list[_Match], kept: list[_Match]) -> list[_Match]:
    """Conserve les masques prioritaires et complète leur couverture."""
    earlier = sorted(kept, key=lambda match: match.start)
    remaining: list[_Match] = []
    index = covered_end = 0
    for candidate in defines:
        start = max(candidate.start, covered_end)
        end = candidate.end
        if start >= end:
            continue
        while index < len(earlier):
            mask = earlier[index]
            if mask.start >= end:
                break
            if start < mask.start:
                remaining.append(
                    _Match(start, mask.start, candidate.secret_type, mask.start - start)
                )
            start = max(start, mask.end)
            if start >= end:
                break
            index += 1
        if start < end:
            remaining.append(_Match(start, end, candidate.secret_type, end - start))
        covered_end = end
    return remaining


def _iter_matches(text: str) -> list[_Match]:
    """Collecte les valeurs à masquer, sans se recouvrir.

    Fusion par **spécificité** : quand deux règles se recouvrent, la plus
    précise gagne (`postgres://u:p@h` → seul le mot de passe part, l'hôte
    reste lisible pour le tri), pas simplement la plus à gauche. À
    spécificité égale (impossible entre règles distinctes : leurs motifs
    ne commencent jamais au même point sauf inclusion, tranchée par
    l'ordre), l'ordre positionnel est conservé en sortie pour la
    reconstruction du texte. Les spans de define complètent les intervalles
    déjà masqués sans écarter les fragments sensibles qui restent découverts.
    """
    defines = _define_spans(text)
    # Ces délimiteurs sont obligatoires dans les motifs correspondants.
    has_url = "://" in text
    has_long_option = "--" in text
    quoted = [
        _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
        for pattern in (_QUOTED_ASSIGNMENT, _SINGLE_QUOTED_ASSIGNMENT)
        for match in pattern.finditer(text)
        if _looks_like_secret(match.group("key"), match.group("value"))
    ]
    groups: list[list[_Match]] = [
        _pem_spans(text),
        _multiline_spans(text),
        [
            _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
            for match in _AUTH_HEADER.finditer(text)
            if _looks_like_secret(match.group("key"), match.group("value"))
        ],
        [
            span
            for match in (_URL_CREDENTIALS.finditer(text) if has_url else ())
            for span in _url_credential_spans(match)
        ],
        [
            _span_match(match, "value", "url_userinfo")
            for match in (_URL_USERINFO.finditer(text) if has_url else ())
            if _url_userinfo_looks_secret(match.group("value"))
        ],
        quoted,
        _continuation_spans(text, quoted),
        _listed_spans(text),
        [
            span
            for match in _UNCLOSED_QUOTED_VALUE.finditer(text)
            for span in _unclosed_quoted_spans(match)
        ],
        [
            span
            for match in _XML_SENSITIVE_ELEMENT.finditer(text)
            for span in _xml_sensitive_spans(match)
        ],
        defines,
        [
            span
            for match in (_CLI_SECRET_OPTION.finditer(text) if has_long_option else ())
            for span in _cli_secret_option_spans(match)
        ],
        [
            span
            for match in (_CLI_UNCLOSED_QUOTED_OPTION.finditer(text) if has_long_option else ())
            for span in _unclosed_quoted_spans(match)
        ],
        [
            span
            for match in (_CLI_USER_PASSWORD.finditer(text) if "-u" in text else ())
            for span in _cli_user_password_spans(match)
        ],
        [
            _evocative_unquoted_span(match)
            for match in _EVOCATIVE_UNQUOTED_VALUE.finditer(text)
            if _evocative_unquoted_looks_secret(match.group("key"), match.group("value"))
        ],
        [span for match in _NETRC_PASSWORD.finditer(text) for span in _netrc_spans(match)],
        [
            _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
            for match in _UNQUOTED_ASSIGNMENT.finditer(text)
            if _looks_like_secret(match.group("key"), match.group("value"))
            and not _is_plain_url(match.group("key"), match.group("value"))
        ],
        [
            _span_match(match, "value", _secret_type(match.group("key"), match.group("value")))
            for match in _EVOCATIVE_SHORT_VALUE.finditer(text)
            if _short_evocative_looks_secret(match.group("key"), match.group("value"))
        ],
        _bare_known_matches(text),
        _scanner_signature_matches(text),
        _table_matches(text),
        _bare_dense_matches(text),
    ]
    coverage = _MaskCoverage(groups)
    kept: list[_Match] = []
    for group in groups:
        candidates = (
            _uncovered_define_spans(defines, kept) if group is defines and defines else group
        )
        for candidate in candidates:
            if coverage.overlaps(candidate):
                continue
            kept.append(candidate)
            coverage.add(candidate)
    kept.sort(key=lambda item: item.start)
    return kept


def _render_masked(text: str, matches: list[_Match], *, preserve_newlines: bool) -> str:
    """Remplace les intervalles retenus par leur marqueur."""
    pieces: list[str] = []
    cursor = 0
    for item in matches:
        pieces.append(text[cursor : item.start])
        pieces.append(f"{REDACTION_MARKER}{item.secret_type}:len={item.length}>")
        if preserve_newlines:
            newline_count = text[item.start : item.end].count("\n")
            if newline_count:
                pieces.append("\n" * newline_count)
        cursor = item.end
    pieces.append(text[cursor:])
    return "".join(pieces)


def mask_text(text: str) -> tuple[str, int]:
    """Remplace les valeurs candidates par ``<REDACTED:type:len=N>``.

    Renvoie le texte masqué et le **nombre de valeurs remplacées**
    (compteur ``redactions`` du contrat). Une ligne sans secret repart
    inchangée avec un compteur nul : le schéma ne peut pas exiger de
    marqueur sur chaque ligne, la plupart n'en portent légitimement aucun.
    """
    text, _ = drop_invisible(text)
    # Repérage sur la copie sans sosies, de même longueur ; rendu sur l'original.
    matches = _iter_matches(fold(text))
    if not matches:
        return text, 0
    return _render_masked(text, matches, preserve_newlines=False), len(matches)


def mask_lines(lines: Sequence[str]) -> list[str]:
    """Masque des lignes jointes (motifs multilignes) en gardant leur nombre."""
    if not lines:
        return []
    joined, _ = drop_invisible("\n".join(lines))
    matches = _iter_matches(fold(joined))
    if not matches:
        return joined.split("\n")
    return _render_masked(joined, matches, preserve_newlines=True).split("\n")
