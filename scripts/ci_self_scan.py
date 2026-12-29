"""Scan du dépôt Heimdall par lui-même en CI (suite du ticket #278).

Chaque commit de ``base..HEAD`` est analysé. Le dépôt contient volontairement
des centaines de valeurs factices (tests, documentation, règles du scanner) :
un scan brut refuserait toutes les PR. Le verdict porte donc seulement sur les
valeurs **absentes de la base**, comparées par empreinte HMAC avec une clé
éphémère ; aucune valeur n'est affichée.

- nouveau secret d'un type à format reconnu (AWS, GitHub, clé privée...) hors
  de ``tests/`` : échec ;
- nom sensible avec valeur hors de ``tests/``, ``docs/`` et ``heimdall/`` : échec ;
- autre nouveauté (entropie, fixture) : avertissement à relire ;
- scan impossible ou incomplet : échec, jamais un faux « rien trouvé ».

L'allowlist est lue dans la **base** : une PR ne peut pas s'exempter elle-même.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess  # nosec B404 - argv figés, jamais de shell
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

BLOCKING_TYPES = frozenset(
    {"aws", "stripe", "slack", "pat", "jwt", "pem", "service_token", "url_credentials"}
)
_FIXTURE_ROOT = "tests/"
#: Un nom sensible avec valeur (`credential`) y est du code ou un exemple ;
#: partout ailleurs (déploiement, CI, scripts, racine), c'est un secret.
_CREDENTIAL_NOISE = ("tests/", "docs/", "heimdall/")
_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_MAX_SHOWN = 40
#: La configuration du dépôt peut faire lancer une commande à git : `core.fsmonitor`
#: à chaque lecture de l'index, un hook `post-checkout` à chaque `worktree add`.
_GIT_OVERRIDES = ("-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}")
_FINDINGS = 1


class SelfScanError(RuntimeError):
    """Scan impossible ; message statique, sans contenu analysé."""


def _run(argv: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603 - argv figé
        argv, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=600
    )


def _git(root: Path, *args: str) -> str:
    done = _run(["git", *_GIT_OVERRIDES, *args], root, dict(os.environ))
    if done.returncode != 0:
        raise SelfScanError(f"git {args[0]} a échoué")
    return done.stdout


def _findings(root: Path, env: dict[str, str], *options: str) -> list[dict[str, Any]]:
    argv = [sys.executable, "-m", "heimdall.cli.main", "scan", "--ci", "--json", *options, "."]
    done = _run(argv, root, env)
    if done.returncode not in (0, _FINDINGS):
        # `cause :` est un message constant du code (voir `cli/diagnostics.py`).
        cause = next((line for line in done.stderr.splitlines() if line.startswith("cause :")), "")
        raise SelfScanError(f"heimdall scan a rendu le code {done.returncode} {cause}".rstrip())
    try:
        report = json.loads(done.stdout)
        findings = report["findings"]
    except (json.JSONDecodeError, KeyError, TypeError):
        raise SelfScanError("rapport de scan illisible") from None
    if not isinstance(findings, list) or bool(findings) != (done.returncode == _FINDINGS):
        raise SelfScanError("rapport de scan incohérent")
    return findings


def new_findings(root: Path, base: str) -> list[dict[str, Any]]:
    """Findings de ``base..HEAD`` dont la valeur n'existe pas déjà dans la base."""
    base_sha = _git(root, "rev-parse", "--verify", f"{base}^{{commit}}").strip()
    if _SHA.fullmatch(base_sha) is None:
        raise SelfScanError("base introuvable")
    # PYTHONSAFEPATH : la base est analysée par le scanner installé, jamais par
    # l'ancienne copie de `heimdall` présente dans son dossier.
    env = {
        **os.environ,
        "HEIMDALL_SNIPPET_HMAC_KEY": secrets.token_hex(32),
        "PYTHONSAFEPATH": "1",
        "HEIMDALL_DEBUG": "1",
    }
    with tempfile.TemporaryDirectory(prefix="heimdall-self-scan-") as directory:
        temporary = Path(directory).resolve()
        config = temporary / "heimdall.toml"
        config.write_text(_git(root, "show", f"{base_sha}:heimdall.toml"), encoding="utf-8")
        config.chmod(0o600)
        changed = _findings(root, env, "--diff", base_sha, "--config", str(config))
        if not changed:
            return []  # rien à comparer : inutile d'analyser toute la base
        tree = temporary / "base"
        _git(root, "worktree", "add", "--quiet", "--detach", str(tree), base_sha)
        try:
            known = _findings(tree, env, "--no-allowlist")
        finally:
            _git(root, "worktree", "remove", "--force", str(tree))
    hashes = {item["snippet_hash"] for item in known}
    return [item for item in changed if item["snippet_hash"] not in hashes]


def is_blocking(finding: dict[str, Any]) -> bool:
    """Format reconnu hors des fixtures, ou nom sensible hors du code et des exemples."""
    if finding["type"] == "credential":
        return not finding["file"].startswith(_CREDENTIAL_NOISE)
    return finding["type"] in BLOCKING_TYPES and not finding["file"].startswith(_FIXTURE_ROOT)


def _escape(value: object) -> str:
    """Neutralise un nom de fichier piégé dans une commande GitHub Actions."""
    text = "".join(char if char.isprintable() else "?" for char in str(value))
    return text.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan des nouveautés du dépôt Heimdall")
    parser.add_argument("--base", required=True, help="commit de comparaison")
    parser.add_argument("--root", type=Path, default=Path())
    options = parser.parse_args(argv)
    if options.base.startswith("-"):
        parser.error("base invalide")
    try:
        found = new_findings(options.root.resolve(), options.base)
    except (SelfScanError, OSError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, SelfScanError) else type(error).__name__
        print(f"::error::Auto-scan impossible : {reason}")
        return 2
    blocking = [item for item in found if is_blocking(item)]
    for item in blocking[:_MAX_SHOWN]:
        place = f"file={_escape(item['file'])},line={int(item['line'])}"
        print(f"::error {place}::Nouveau secret de type {_escape(item['type'])}")
    review = Counter(str(item["type"]) for item in found if not is_blocking(item))
    if review:
        for item in [entry for entry in found if not is_blocking(entry)][:_MAX_SHOWN]:
            print(f"à relire : {_escape(item['type'])} {_escape(item['file'])}:{int(item['line'])}")
        summary = ", ".join(f"{name} x{count}" for name, count in sorted(review.items()))
        print(f"::warning::Nouveautés à relire, non bloquantes : {_escape(summary)}")
    print(f"Auto-scan : {len(found)} nouveauté(s), {len(blocking)} bloquante(s).")
    return _FINDINGS if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
