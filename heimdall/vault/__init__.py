"""Vault Heimdall — persistance chiffrée et client TLS.

Implémentation serveur : ticket #25 (contrat OpenAPI #15 : ``openapi.yaml``).

RÈGLE D'ARCHITECTURE (ticket #17, piège à éviter) : **toute** la crypto
(chiffrement au repos, dérivation Argon2, génération et hachage des clés API)
vit dans ``heimdall.vault.crypto``. Aucun autre module du dépôt ne doit
importer ``cryptography`` ou ``argon2`` — vérifié par
``tests/test_crypto_confinement.py``.
"""

import importlib
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from heimdall.vault.client import VaultClient
    from heimdall.vault.database import db_session, get_connection, init_db
    from heimdall.vault.transitions import (
        ALLOWED_TRANSITIONS,
        FORBIDDEN_TRANSITION_REASONS,
        INITIAL_STATE,
        LIFECYCLE_STATES,
        TERMINAL_STATES,
        InvalidTransitionError,
        LifecycleTransitionError,
        SecretLifecycleState,
        UnknownStateError,
        canonicalize_state,
        is_transition_allowed,
        is_valid_state,
        validate_transition,
    )

#: Noms chargés à la demande : un scan n'a besoin ni du client TLS, ni de la base (#328).
_EXPORTS: Final[dict[str, tuple[str, ...]]] = {
    "heimdall.vault.client": (
        "VaultClient",
    ),
    "heimdall.vault.database": (
        "db_session",
        "get_connection",
        "init_db",
    ),
    "heimdall.vault.transitions": (
        "ALLOWED_TRANSITIONS",
        "FORBIDDEN_TRANSITION_REASONS",
        "INITIAL_STATE",
        "LIFECYCLE_STATES",
        "TERMINAL_STATES",
        "InvalidTransitionError",
        "LifecycleTransitionError",
        "SecretLifecycleState",
        "UnknownStateError",
        "canonicalize_state",
        "is_transition_allowed",
        "is_valid_state",
        "validate_transition",
    ),
}
_MODULES: Final[dict[str, str]] = {
    name: module for module, names in _EXPORTS.items() for name in names
}


def __getattr__(name: str) -> Any:
    """Import à la demande des noms publics (PEP 562)."""
    module = _MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(importlib.import_module(module), name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_MODULES))


__all__ = [
    "ALLOWED_TRANSITIONS",
    "FORBIDDEN_TRANSITION_REASONS",
    "INITIAL_STATE",
    "InvalidTransitionError",
    "LIFECYCLE_STATES",
    "LifecycleTransitionError",
    "SecretLifecycleState",
    "TERMINAL_STATES",
    "UnknownStateError",
    "VaultClient",
    "canonicalize_state",
    "db_session",
    "get_connection",
    "init_db",
    "is_transition_allowed",
    "is_valid_state",
    "validate_transition",
]
