"""Famille Stripe et Slack (#56).

Les préfixes sont ceux publiés par les fournisseurs. Les charges sont bornées
(16 à 247 caractères pour Stripe, 10 à 250 pour Slack) : une regex ne doit
jamais parcourir un contenu arbitraire sans limite supérieure.

**Couplage des bornes (invariant structurel).** La forme rotative ``xoxe.``
*porte* le jeton qu'elle enveloppe : sa charge doit donc couvrir le jeton
interne **en entier**, préfixe compris. Les deux bornes ne sont pas écrites
à la main l'une à côté de l'autre : elles sont **dérivées** des mêmes
constantes (``SLACK_PAYLOAD_MAX`` → borne du jeton interne →
``ROTATING_PAYLOAD_MAX``). Une borne qui évolue entraîne donc l'autre, et
l'invariant « la forme rotative couvre tout jeton detectable seul » ne peut
pas être rompu par une retouche locale. Il est de plus **vérifié au
chargement** du module (``_verifier_couplage``) : un registre incohérent
refuse d'être importé plutôt que de rendre un secret invisible.

**Neutralisation du jeton interne.** Les règles ``slack_token`` et
``slack_app_token`` reconnaissent le jeton contenu dans une forme rotative ;
le registre agrégateur (``signatures.find_signature_matches``) écarte ensuite
ce doublon **uniquement lorsqu'une forme rotative a réellement été reconnue**
et que le jeton interne occupe exactement sa charge. La neutralisation teste
donc la longueur et la frontière avale de la forme rotative, pas seulement
l'ancrage du préfixe ``xoxe.`` : un préfixe suivi d'une charge hors bornes ne
peut pas faire disparaître un jeton interne par avance.
"""

from __future__ import annotations

import re
from typing import Final

from heimdall.scanner.signatures.model import Rule, make_rule

_STRIPE_SECRET_KEY = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
_SLACK_BOT_TOKEN = "xoxb-" + "123456789012-123456789012-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
_SLACK_APP_TOKEN = "xapp-1-A0123456789-1234567890123-" + "a1b2c3d4e5f6" * 4
_SLACK_ROTATING_TOKEN = "xoxe.xapp-1-A0123456789-1234567890123-" + "a1b2c3d4e5f6"
_SLACK_WEBHOOK_URL = (
    "https://hooks.slack.com/services/"
    + "T0123456789/"
    + "B0123456789/"
    + "AbCdEfGhIjKlMnOpQrStUvWx"
)

# --- Bornes Slack : une seule source de vérité ------------------------------

#: Charge minimale d'un jeton Slack, **après** son préfixe publié.
SLACK_PAYLOAD_MIN: Final[int] = 10
#: Charge maximale d'un jeton Slack, **après** son préfixe publié.
SLACK_PAYLOAD_MAX: Final[int] = 250
#: Longueur du plus long préfixe Slack publié : ``xoxb-``, ``xoxa-``, ``xoxp-``,
#: ``xoxr-``, ``xoxs-``, ``xapp-``, ``xwfp-`` (5 caractères).
SLACK_PREFIX_MAX: Final[int] = 5
#: Longueur **totale** d'un jeton Slack detectable seul (préfixe + charge).
SLACK_TOKEN_MIN: Final[int] = SLACK_PREFIX_MAX + SLACK_PAYLOAD_MIN
SLACK_TOKEN_MAX: Final[int] = SLACK_PREFIX_MAX + SLACK_PAYLOAD_MAX

#: Préfixe rotatif publié : ``xoxe.``.
_ROTATING_PREFIX: Final[str] = "xoxe."
#: Longueur du préfixe rotatif.
ROTATING_PREFIX_LEN: Final[int] = len(_ROTATING_PREFIX)
#: Préfixe rotatif **échappé** pour la regex (le point est un littéral).
ROTATING_PREFIX_PATTERN: Final[str] = re.escape(_ROTATING_PREFIX)
#: Charge de la forme rotative : elle porte le jeton **entier** qu'elle
#: enveloppe (préfixe interne compris), donc sa borne est *dérivée* de celle du
#: jeton interne — jamais écrite en dur à côté.
ROTATING_PAYLOAD_MIN: Final[int] = SLACK_PAYLOAD_MIN
ROTATING_PAYLOAD_MAX: Final[int] = SLACK_TOKEN_MAX

#: Identifiant de la règle rotative et des règles « jeton interne » qu'elle
#: neutralise. Le registre agrégateur s'en sert pour n'émettre qu'un Finding
#: par secret rotatif, **après** avoir constaté que la forme rotative complète
#: est reconnue (longueur et frontière avale comprises).
ROTATING_RULE_ID: Final[str] = "slack_rotating_token"
ROTATING_INNER_RULE_IDS: Final[frozenset[str]] = frozenset({"slack_token", "slack_app_token"})


def _verifier_couplage() -> None:
    """Garde fail-closed : la forme rotative couvre le jeton interne.

    Si la forme rotative (`xoxe.`) ne pouvait pas porter un jeton que les
    règles « seul » reconnaissent, un jeton préfixé serait signalé deux fois
    (rotatif tronqué + jeton interne) ou, si la neutralisation était trop
    large, pas du tout. L'invariant garantit la couverture complète : il est
    vérifié au chargement du module — un registre incohérent refuse d'être
    importé (fail-closed).
    """
    if ROTATING_PAYLOAD_MIN > SLACK_TOKEN_MIN or ROTATING_PAYLOAD_MAX < SLACK_TOKEN_MAX:
        raise ValueError(
            "bornes Slack incohérentes : la forme rotative ne couvre pas le jeton interne"
        )


_verifier_couplage()

RULES: Final[tuple[Rule, ...]] = (
    make_rule(
        id="stripe_secret_key",
        description="Clé secrète ou restreinte Stripe (sk/rk + live/test + charge).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_"
            r"[A-Za-z0-9]{16,247}(?![A-Za-z0-9_]))"
        ),
        finding_type="stripe",
        keywords=(),
        positive=f'STRIPE_SECRET_KEY = "{_STRIPE_SECRET_KEY}"',
        negative='STRIPE_SECRET_KEY = "sk_live_short"',
    ),
    make_rule(
        id="slack_token",
        description="Jeton Slack bot/utilisateur historique (xoxb-, xoxa-, xoxp-, xoxr-, xoxs-).",
        # Le registre agrégateur neutralise le jeton interne d'une forme
        # rotative **reconnue** : le même secret ne doit pas être signalé deux
        # fois (deux empreintes, donc deux entrées Vault à révoquer pour un
        # seul secret). Un préfixe bourré (`xxoxe.xoxb-…`) ne correspond pas à
        # la forme rotative : le jeton interne reste alors un vrai secret et
        # doit être signalé. La neutralisation teste la forme rotative
        # complète (longueur et frontière avale), pas seulement l'ancrage de
        # `xoxe.` (voir `signatures.find_signature_matches`).
        regex=(
            rf"(?P<value>(?<![A-Za-z0-9-])"
            rf"xox[abprs]-[A-Za-z0-9-]{{{SLACK_PAYLOAD_MIN},{SLACK_PAYLOAD_MAX}}}"
            rf"(?![A-Za-z0-9-]))"
        ),
        finding_type="slack",
        keywords=(),
        positive=f'SLACK_TOKEN = "{_SLACK_BOT_TOKEN}"',
        negative='SLACK_TOKEN = "xoxb-short"',
    ),
    make_rule(
        id="slack_app_token",
        description=(
            "Jeton app-level Slack (xapp-) ou workflow (xwfp-). "
            "Un jeton déjà couvert par le préfixe rotatif `xoxe.` n'est pas "
            "signalé une seconde fois : c'est le même secret, pas deux."
        ),
        # Même neutralisation que `slack_token`, appliquée par le registre
        # agrégateur seulement si la forme rotative complète est reconnue. Un
        # bourrage du préfixe (`xxoxe.xapp-…`) ne fait pas disparaître le
        # secret. L'exemple négatif ne peut plus être la forme rotative
        # elle-même : la règle « seul » la reconnaît, c'est le registre qui
        # écarte ce doublon.
        regex=(
            rf"(?P<value>(?<![A-Za-z0-9-])"
            rf"(?:xapp|xwfp)-[A-Za-z0-9-]{{{SLACK_PAYLOAD_MIN},{SLACK_PAYLOAD_MAX}}}"
            rf"(?![A-Za-z0-9-]))"
        ),
        finding_type="slack",
        keywords=(),
        positive=f'SLACK_APP_TOKEN = "{_SLACK_APP_TOKEN}"',
        negative='SLACK_APP_TOKEN = "xapp-short"',
    ),
    make_rule(
        id="slack_rotating_token",
        description="Jeton app-level rotatif Slack (préfixe xoxe.).",
        # Le lookbehind reste `(?<![A-Za-z0-9-])` : le point est un séparateur
        # légitime (`foo.xoxe.…`, un jeton collé à un préfixe de domaine ou
        # à une concaténation). Élargir la classe au point ferait perdre un
        # vrai secret après un `.` : c'est un faux négatif, pas un faux
        # positif — le motif reste ancré sur le préfixe publié `xoxe.`.
        #
        # La charge est bornée à `ROTATING_PAYLOAD_MAX` = longueur totale
        # d'un jeton detectable seul (préfixe interne compris) : la forme
        # rotative porte donc *toujours* les jetons que les règles « seul »
        # reconnaissent. Un jeton detectable seul (charge ≤
        # `SLACK_PAYLOAD_MAX`) reste donc detectable une fois préfixé — le
        # préfixe ne peut pas faire disparaître le secret en portant la
        # charge au-delà de la borne de la forme rotative. C'est cette règle
        # qui neutralise le jeton interne, jamais l'inverse.
        regex=(
            rf"(?P<value>(?<![A-Za-z0-9-]){ROTATING_PREFIX_PATTERN}"
            rf"[A-Za-z0-9-]{{{ROTATING_PAYLOAD_MIN},{ROTATING_PAYLOAD_MAX}}}"
            rf"(?![A-Za-z0-9-]))"
        ),
        finding_type="slack",
        keywords=(),
        positive=f'SLACK_ROTATING_TOKEN = "{_SLACK_ROTATING_TOKEN}"',
        negative='SLACK_ROTATING_TOKEN = "xoxe.short"',
    ),
    make_rule(
        id="slack_webhook_url",
        description="URL de webhook entrant Slack (motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>https://hooks\.slack\.com/"
            r"(?:services|workflows|triggers)/"
            r"[A-Za-z0-9+/]{8,64}/[A-Za-z0-9+/]{8,64}/[A-Za-z0-9]{16,64}"
            r"(?![A-Za-z0-9]))"
        ),
        finding_type="slack",
        keywords=("hooks.slack.com",),
        positive=f'SLACK_WEBHOOK = "{_SLACK_WEBHOOK_URL}"',
        negative='SLACK_WEBHOOK = "https://hooks.slack.com/services/short"',
    ),
)

__all__ = [
    "ROTATING_INNER_RULE_IDS",
    "ROTATING_PAYLOAD_MAX",
    "ROTATING_PAYLOAD_MIN",
    "ROTATING_PREFIX_LEN",
    "ROTATING_RULE_ID",
    "RULES",
    "SLACK_PAYLOAD_MAX",
    "SLACK_PAYLOAD_MIN",
    "SLACK_PREFIX_MAX",
    "SLACK_TOKEN_MAX",
    "SLACK_TOKEN_MIN",
]
