"""Préfixes et formats de jetons de services (#230, extension Gitleaks MIT).

Certains motifs (OpenAI, Anthropic, SendGrid, Hugging Face, PyPI) sont
inspirés du catalogue public de Gitleaks (licence MIT,
https://github.com/gitleaks/gitleaks). Toutes les valeurs d'exemple sont
manifestement synthétiques, construites à l'exécution et jamais émises.
"""

import re
from typing import Final

from heimdall.scanner.signatures.model import Rule, make_rule

PREFIXES: Final[tuple[tuple[str, str], ...]] = (
    ("gitlab", "glpat-"),
    ("google_api", "AIza"),
    ("google_oauth", "ya29."),
    ("npm", "npm_"),
    ("stripe_webhook", "whsec_"),
    ("digitalocean", "dop_v1_"),
    ("shopify", "shpat_"),
)


def _rule(name: str, prefix: str) -> Rule:
    minimum = 16 if prefix == "npm_" else 8
    return make_rule(
        id=f"service_{name}",
        description=(
            f"Jeton de service à préfixe {prefix}, charge bornée de {minimum} à 256 caractères."
        ),
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])"
            + re.escape(prefix)
            # `npm_package_config_port` : variable d'environnement, pas un jeton.
            + (r"(?![a-z]+(?:_[a-z]+)*(?![A-Za-z0-9_+/=-]))" if prefix == "npm_" else "")
            + r"[A-Za-z0-9_+/=-]{"
            + str(minimum)
            + r",256}(?![A-Za-z0-9_+/=-]))"
        ),
        finding_type="service_token",
        positive=prefix + "A" * 32,
        negative=prefix + "short",
    )


_OPENAI_SYNTHETIC = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
_ANTHROPIC_SYNTHETIC = "sk-ant-api03-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
_SENDGRID_SYNTHETIC = (
    "SG." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"
)
_HF_SYNTHETIC = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
_PYPI_SYNTHETIC = "pypi-AgEIcHlwaS5vcmc" + "CJ" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

_EXTENDED_RULES: Final[tuple[Rule, ...]] = (
    make_rule(
        id="service_anthropic",
        description="Clé API Anthropic (sk-ant-..., motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])sk-ant-(?:api03-|admin01-)?"
            r"[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-]))"
        ),
        finding_type="service_token",
        positive=f'ANTHROPIC_API_KEY = "{_ANTHROPIC_SYNTHETIC}"',
        negative='ANTHROPIC_API_KEY = "sk-ant-short"',
    ),
    make_rule(
        id="service_openai",
        description="Clé API OpenAI (sk-, sk-proj-, sk-svcacct-, motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])sk-(?!ant-)"
            r"(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-]))"
        ),
        finding_type="service_token",
        positive=f'OPENAI_API_KEY = "{_OPENAI_SYNTHETIC}"',
        negative='OPENAI_API_KEY = "sk-short"',
    ),
    make_rule(
        id="service_sendgrid",
        description="Clé API SendGrid (SG.<id>.<secret>, motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,64}"
            r"\.[A-Za-z0-9_-]{20,128}(?![A-Za-z0-9_-]))"
        ),
        finding_type="service_token",
        positive=f'SENDGRID_API_KEY = "{_SENDGRID_SYNTHETIC}"',
        negative='SENDGRID_API_KEY = "SG.short.key"',
    ),
    make_rule(
        id="service_huggingface",
        description="Jeton Hugging Face (hf_..., motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,256}(?![A-Za-z0-9]))"
        ),
        finding_type="service_token",
        positive=f'HF_TOKEN = "{_HF_SYNTHETIC}"',
        negative='HF_TOKEN = "hf_short"',
    ),
    make_rule(
        id="service_pypi",
        description="Jeton d'API PyPI (pypi-..., motif inspiré de Gitleaks MIT).",
        regex=(
            r"(?P<value>(?<![A-Za-z0-9_])pypi-[A-Za-z0-9_-]{32,256}(?![A-Za-z0-9_-]))"
        ),
        finding_type="service_token",
        positive=f'TWINE_PASSWORD = "{_PYPI_SYNTHETIC}"',
        negative='TWINE_PASSWORD = "pypi-short"',
    ),
)

RULES: Final[tuple[Rule, ...]] = (
    *(_rule(name, prefix) for name, prefix in PREFIXES),
    *_EXTENDED_RULES,
)
