"""Dessins de la bannière : cor Gjallarhorn, lettres et runes en pixels.

Grilles de basse entropie, sans base64 ni hexadécimal long : aucun faux positif
du scanner.
"""

from __future__ import annotations

from typing import Final

Rgb = tuple[int, int, int]

#: Palette RGB fidèle au Gjallarhorn (ardoise bleutée, or/bronze, turquoise).
RGB_PALETTE: Final[dict[str, Rgb]] = {
    "a": (42, 46, 62),
    "b": (62, 66, 88),
    "c": (86, 88, 112),
    "d": (114, 110, 126),
    "e": (140, 124, 108),
    "f": (122, 88, 34),
    "g": (164, 118, 38),
    "h": (200, 148, 44),
    "i": (228, 176, 54),
    "j": (246, 202, 78),
    "k": (255, 228, 126),
    "t": (62, 208, 198),
}

#: Grille 36×40 (20 lignes terminal) — Gjallarhorn complet.
FULL_PIXELS: Final[tuple[str, ...]] = (
    "                           kkkkkkkkk",
    "                        kkkkkjijjiik",
    "                      kkkkkijhhghhhe",
    "                     kkhhhihiihgghge",
    "                    khikeejjhhhgghg ",
    "                   ihkkedcgiihhhhge ",
    "                  jikeddddbfgghhhe  ",
    "                 jkkedddcbbaafggg   ",
    "               fikkddcccbaaaabfff   ",
    "               ejkhddcbbbaabaaaaa   ",
    "               ekhhfcbbbaaaaaaaa    ",
    "               ecehgfbaaaaaaaaaa    ",
    "               eddcfgfaaabbbbbba    ",
    "               eddcbaaaac     e     ",
    "               ecdbbaaac            ",
    "              keedcbaab             ",
    "              kedccbaab             ",
    "               ccccbba              ",
    "               ebcccbb              ",
    "               ecccdcbc             ",
    "               eccdcbbc             ",
    "                ebcbbbc             ",
    "                ecccccc             ",
    "                ecbcccb             ",
    "                 dbcbcbc            ",
    "                 ebcccbb            ",
    "                 ebbbcb             ",
    "                 ecccbb             ",
    "                 ecccab             ",
    "                 ebcbbf             ",
    "                 edcbff             ",
    "                 ecafff             ",
    " ee             kdbaffb             ",
    "afge            dbafga              ",
    " affe          dcfgeaa              ",
    "  afgjk       efgecaa               ",
    "   bfetjik keeccbaa                 ",
    "    fftegtetidbaaa                  ",
    "      fbfedcffbaaa                  ",
    "        ffaaabaa                    ",
)

#: Grille 18×20 (10 lignes terminal) — véritable Gjallarhorn miniature en S.
MINI_PIXELS: Final[tuple[str, ...]] = (
    "            kkkkkj",
    "           kiihggh",
    "         kiieihhge",
    "        kjedcbfgg ",
    "        keccbaaf  ",
    "       eegbaaaaa  ",
    "       edbfabbbb  ",
    "       edbab      ",
    "       ecba       ",
    "       eccb       ",
    "        ccbc      ",
    "        dccb      ",
    "        dbcb      ",
    "         bbb      ",
    "         cbf      ",
    "        ecff      ",
    "fg      dbf       ",
    "afe    eefa       ",
    "  ftiktdta        ",
    "   bfbfaa         ",
)

#: Lettres (7 pixels de haut) et leur rune, de même largeur pour la métamorphose.
_H = ("X  X", "X  X", "X  X", "XXXX", "X  X", "X  X", "X  X")
_E = ("XXX", "X  ", "X  ", "XX ", "X  ", "X  ", "XXX")
_I = ("X",) * 7
_M = ("X   X", "XX XX", "X X X", "X X X", "X   X", "X   X", "X   X")
_D = ("XXX ", "X  X", "X  X", "X  X", "X  X", "X  X", "XXX ")
_A = (" XX ", "X  X", "X  X", "XXXX", "X  X", "X  X", "X  X")
_L = ("X  ", "X  ", "X  ", "X  ", "X  ", "X  ", "XXX")
_HAGALAZ = ("X  X", "X  X", "XX X", "X XX", "X  X", "X  X", "X  X")
_EHWAZ = ("X X", "XXX", "XXX", "X X", "X X", "X X", "X X")
_MANNAZ = ("X   X", "XX XX", "X X X", "XX XX", "X   X", "X   X", "X   X")
_DAGAZ = ("X  X", "X  X", "XXXX", " XX ", "XXXX", "X  X", "X  X")
_ANSUZ = ("XX  ", "X X ", "XX X", "X X ", "X  X", "X   ", "X   ")
_LAGUZ = ("XX ", "X X", "X  ", "X  ", "X  ", "X  ", "X  ")

LETTERS: Final[tuple[tuple[str, ...], ...]] = (_H, _E, _I, _M, _D, _A, _L, _L)
RUNES: Final[tuple[tuple[str, ...], ...]] = (
    _HAGALAZ,
    _EHWAZ,
    _I,
    _MANNAZ,
    _DAGAZ,
    _ANSUZ,
    _LAGUZ,
    _LAGUZ,
)
GLYPH_HEIGHT: Final[int] = 7
TITLE_WIDTH: Final[int] = sum(len(glyph[0]) + 1 for glyph in LETTERS) - 1
