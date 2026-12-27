#!/usr/bin/env python3
"""Régénère ``requirements.lock`` de façon reproductible (Python >= 3.11).

Heimdall exige Python >= 3.11 (Python 3.10 étant EOL depuis octobre 2026) :
plus aucun pin conditionnel vulnérable pour filelock n'est nécessaire.
``filelock==4.7.0`` et ``rpds-py==2026.9.1`` sont utilisés directement.

À lancer avec un interpréteur Python >= 3.11 qui porte pip-tools ::

    python scripts/regen_lock.py
"""

from __future__ import annotations

import subprocess  # nosec B404
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCK = REPO_ROOT / "requirements.lock"

HEADER = """# requirements.lock — dépendances et outils vérifiés par hashes SHA-256.
# Ticket #20 : `pip` et `setuptools` sont inclus via `--allow-unsafe` pour
# verrouiller aussi le bootstrap et le backend editable (sans build isolation).
# Installer :
#   python3 -m venv .venv
#   .venv/bin/pip install --require-hashes -r requirements.lock
#   .venv/bin/pip install -e . --no-deps --no-build-isolation
# Régénérer sous Python >= 3.11 :
#   python scripts/regen_lock.py
"""


def _run_pip_compile() -> None:
    # Chemins *relatifs* + cwd=racine : pip-compile les recopie tels quels dans
    # ses commentaires ``# via heimdall (pyproject.toml)``, ce qui garde le lock
    # identique quel que soit le répertoire de travail (worktree, CI, local).
    subprocess.run(  # noqa: S603  # nosec B603 - argv figé, pas de shell
        [
            sys.executable,
            "-m",
            "piptools",
            "compile",
            "--allow-unsafe",
            "--generate-hashes",
            "--extra",
            "dev",
            "-o",
            LOCK.name,
            "pyproject.toml",
        ],
        cwd=REPO_ROOT,
        check=True,
    )


def _restore_header(text: str) -> str:
    lines = text.splitlines(keepends=True)
    if lines and lines[0].strip() == "#":
        lines = lines[1:]
    return HEADER + "".join(lines)


def _verify_safe_filelock(text: str) -> None:
    """Refuse un lock qui réintroduirait une version vulnérable de filelock."""
    bad = "filelock==" + "4.1.0"
    if bad in text:
        raise SystemExit(f"refus : {bad} vulnérable présent dans requirements.lock")
    if "filelock==4.7.0" not in text:
        raise SystemExit("attention : vérifier la version de filelock dans requirements.lock")


def main() -> int:
    _run_pip_compile()
    text = _restore_header(LOCK.read_text(encoding="utf-8"))
    _verify_safe_filelock(text)
    LOCK.write_text(text, encoding="utf-8")
    print(f"{LOCK} régénéré (Python >= 3.11, en-tête restauré).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
