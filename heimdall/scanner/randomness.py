"""Vraisemblance d'un tirage aléatoire, d'après l'enchaînement des caractères.

L'entropie d'un jeton court ne sépare pas une clé d'un identifiant : à 24
caractères, les deux ont presque le même nombre de symboles distincts. L'ordre,
lui, les sépare. Chaque paire de voisins reçoit un score, positif si elle est
fréquente dans des identifiants, chemins et mots, négatif si elle ne l'est pas ;
un tirage uniforme obtient une moyenne nettement négative.

Table apprise sur 4 millions de lignes de code et de documentation installées,
puis figée ici : aucun fichier ni réseau à l'exécution, résultat déterministe.
"""

from __future__ import annotations

from typing import Final

# Une ligne par première lettre, une colonne par seconde (casse ignorée). `a` vaut
# -4 bits (paire presque absente), `i` 0, `q` +4 (paire très courante).
_LETTER_PAIRS: Final[tuple[str, ...]] = (
    "aikibdjahahkjlajalkngeddea",
    "ldgeldeajhangclfdkhdlifaid",
    "kcfelabkhakjicngaigmhaabda",
    "lgfioefbmbchfcleaiifiebbda",
    "ifkkfhgdcaaijldhdmmkahdiea",
    "kcegkjdeoaajfamdakhijbbafa",
    "gcfepcfikaajhjgfaljiiabaaa",
    "naddncealabefamhahflfaaafa",
    "hjkihgiaaaajinmgaikkdfafaf",
    "jagbpaaahagaablibamfkaeaaa",
    "jgggpehdmaaiehffadjghbfbca",
    "ldehnebanackealeabiiicaafa",
    "ohdgncbajaajieklbcheiaabda",
    "kdkllhlaiafedgjeaclnghaaaa",
    "fgjiaffaedgjknijamhhkfhcaa",
    "mbffmabhiddldakkamgkjaaaha",
    "faednaaabaamgdccadcgpaakaa",
    "lcigneialafehfldahjjggaaia",
    "haiemfbikaghebjiedkoibeaha",
    "lbgdndejmacffbkgalihgacbia",
    "hiihjfgaiaakklbkamllaaadaa",
    "nfeapeccnaaajjgbabicacaaaa",
    "lahejdeinaaeckmmakjfaabbaa",
    "ibkfkcadiafemabladgoaaahha",
    "fgijhfgagaakjkgnagmlcdfccd",
    "lbabpaaajaahldiaaijcdaaagi",
)
_ZERO: Final[int] = ord("i")
_FIRST: Final[int] = ord("a")
_MIN_LENGTH: Final[int] = 2
_DIGIT: Final[int] = 2  # classes 0 et 1 : lettres
# Passage d'une classe à l'autre : minuscule, majuscule, chiffre, autre signe.
_CLASS_PAIRS: Final[tuple[tuple[float, ...], ...]] = (
    (1.1, -3.7, -5.0, 1.9),
    (-1.3, 0.8, -4.4, 1.9),
    (-1.6, -1.0, 1.5, 2.9),
    (0.7, -0.8, -1.1, -0.3),
)


def _character_class(char: str) -> int:
    if "a" <= char <= "z":
        return 0
    if "A" <= char <= "Z":
        return 1
    return _DIGIT if "0" <= char <= "9" else _DIGIT + 1


def pair_score(value: str) -> float:
    """Score moyen par paire ; très négatif pour un tirage aléatoire.

    Un caractère hors ASCII compte comme un signe, jamais comme une lettre.
    """
    if len(value) < _MIN_LENGTH:
        return 0.0
    classes = [_character_class(char) for char in value]
    total = 0.0
    for first, second in zip(classes, classes[1:], strict=False):
        total += _CLASS_PAIRS[first][second]
    for index in range(len(value) - 1):
        if classes[index] < _DIGIT and classes[index + 1] < _DIGIT:
            row = _LETTER_PAIRS[ord(value[index].lower()) - _FIRST]
            total += (ord(row[ord(value[index + 1].lower()) - _FIRST]) - _ZERO) / 2
    return total / (len(value) - 1)
