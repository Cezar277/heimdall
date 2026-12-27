"""Lettres sosies et caractères invisibles dans les noms sensibles.

``pаssword`` avec un « а » cyrillique, ou ``pass<U+200B>word``, se lit comme
``password`` mais échappe à une regex latine. L'analyse se fait donc sur une
copie normalisée ; la valeur rendue vient toujours du texte d'origine.
"""

from __future__ import annotations

import re
from typing import Final

_LOOKALIKES: Final[dict[int, int]] = str.maketrans(
    "аеорсухіјѕһԁкмтвАВЕКМНОРСТУХІЈЅαοερικυνωΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",  # noqa: RUF001
    "aeopcyxijshdkmtbABEKMHOPCTYXIJSaoepikuvwABEZHIKMNOPTYX",
) | {code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)}
# Espaces Unicode : JavaScript les accepte entre un nom, `=` et sa valeur.
_LOOKALIKES.update(
    dict.fromkeys([0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000], 0x20)
)
_INVISIBLE: Final[re.Pattern[str]] = re.compile("[\u200b-\u200d\u2060\ufeff\u00ad]")


def fold(text: str) -> str:
    """Remplace chaque sosie par sa lettre latine, à longueur constante."""
    return text if text.isascii() else text.translate(_LOOKALIKES)


def drop_invisible(text: str) -> tuple[str, list[int] | None]:
    """Retire les invisibles ; rend aussi la position d'origine de chaque caractère.

    ``None`` si rien n'a été retiré. La liste a un élément de plus que le
    texte, pour convertir aussi une borne de fin.
    """
    if text.isascii() or _INVISIBLE.search(text) is None:
        return text, None
    positions = [i for i, char in enumerate(text) if _INVISIBLE.match(char) is None]
    return "".join(text[i] for i in positions), [*positions, len(text)]
