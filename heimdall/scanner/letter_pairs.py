"""Paires de lettres courantes en français et en anglais.

Un identifiant est fait de mots : presque toutes ses paires de lettres figurent
ici. Un tirage uniforme n'en atteint qu'environ la moitié. Ce critère sépare les
deux là où l'entropie seule échoue, sur les jetons courts.
"""

from __future__ import annotations

import re
from typing import Final

COMMON_PAIRS: Final[frozenset[str]] = frozenset(
    """
    ab ac ad af ag ah ai ak al am an ap ar as at au av aw ax ay ba be bi bj bl bo br bs bt
    bu by ca cc ce cf ch ci ck cl cm co cp cr cs ct cu da db dd de dg di dl dm do dr ds du
    dy ea eb ec ed ee ef eg eh ei ek el em en eo ep eq er es et eu ev ew ex ey fa fe ff fi
    fl fo fr fs ft fu ga ge gg gh gi gl gn go gr gs gt gu gy ha hc he hi hm hn ho hr hs ht
    hu hw hy ia ib ic id ie if ig ii ik il im in io ip ir is it iu iv ix iz ja je jo js ju
    ka ke ki km kn ks kt la ld le lf li lk ll lm lo lp ls lt lu lv ly ma mb me mi ml mm mo
    mp ms mu my na nc nd ne nf ng ni nk nl nm nn no nr ns nt nu nv ny oa ob oc od oe of og
    oh oi ok ol om on oo op or os ot ou ov ow ox oy pa pe ph pi pl pm po pp pr ps pt pu qu
    ra rb rc rd re rf rg rh ri rk rl rm rn ro rp rr rs rt ru rv rw rx ry sa sc se sf sg sh
    si sk sl sm so sp ss st su sw sy ta tc te th ti tl tm to tr ts tt tu tw tx ty ua ub uc
    ud ue uf ug ui ul um un up ur us ut va ve vi vm vo wa we wh wi wl wn wo wr ws xa xc xe
    xi xm xp xt ya yb yc ye yi yl ym yo yp ys yt za ze
    """.split()
)
_LETTERS: Final[re.Pattern[str]] = re.compile(r"[a-z]{2,}")


def common_pair_share(value: str) -> float:
    """Part des paires de lettres voisines qui sont courantes (0 sans paire)."""
    total = common = 0
    for run in _LETTERS.findall(value.lower()):
        total += len(run) - 1
        common += sum(run[index : index + 2] in COMMON_PAIRS for index in range(len(run) - 1))
    return common / total if total else 0.0
