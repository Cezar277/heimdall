"""``heimdall doctor`` : diagnostic complet en une seule commande.

Vérifie, sans jamais afficher de valeur secrète ni contacter Internet :
- Git (binaire disponible, version, dépôt courant) ;
- Hook pre-commit Heimdall (installé, exécutable, géré) ;
- ``.env`` ignoré par Git (si dans un dépôt) ;
- Ollama local (joignabilité loopback uniquement) ;
- Vault (configuration ``server.env``, permissions ``0600``, intégrité SQLite) ;
- TLS (certificat lisible, expiration, droits privés de la clé) ;
- Permissions client (clé API client ``0600`` si présente).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess  # nosec B404
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal

import typer

from heimdall.cli.hook import HOOK_MARKER, HOOK_NAME, HOOK_NAMES
from heimdall.cli.vault_setup import client_ca_path, client_key_path, server_env_path
from heimdall.mcp.gitdiff import (
    GIT_CONFIG_OVERRIDES,
    GitAccess,
    confined_environment,
    trusted_git_path,
)
from heimdall.vault.atomic import parse_env_file
from heimdall.vault.backup import BackupError, verify_sqlite_integrity

CheckStatus = Literal["ok", "warn", "fail"]
DOCTOR_SCHEMA: Final[str] = "heimdall.doctor.v1"
_OLLAMA_LOCAL_URL: Final[str] = "http://127.0.0.1:11434/api/tags"
_HTTP_OK: Final[int] = 200
_TLS_WARN_DAYS: Final[int] = 14
_STATUS_ICON: Final[dict[CheckStatus, str]] = {
    "ok": "✓",
    "warn": "!",
    "fail": "✗",
}


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    status: CheckStatus
    detail: str
    action: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "action": self.action,
        }


def _check_mode_0600(path: Path) -> tuple[bool, str]:
    try:
        info = os.lstat(path)
    except OSError:
        return False, "introuvable"
    if not stat.S_ISREG(info.st_mode):
        return False, "non régulier ou lien symbolique"
    if os.name == "posix":
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            return False, f"droits trop ouverts ({oct(mode)}, attendu 0o600)"
        if info.st_uid != os.getuid():
            return False, "propriétaire différent de l'utilisateur courant"
    return True, "0600" if os.name == "posix" else "present"


def _check_git(root: Path) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    git_found = shutil.which("git", path=trusted_git_path())
    if not git_found:
        return [
            DoctorCheck(
                "git",
                "fail",
                "binaire git introuvable dans les chemins système de confiance",
                "Installez Git puis relancez `heimdall doctor`.",
            )
        ]
    git_bin = Path(git_found)
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603 - argv figé + config désactivée
            [str(git_bin), *GIT_CONFIG_OVERRIDES, "--version"],
            cwd="/",
            env=confined_environment("/"),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        version = proc.stdout.strip() or "version inconnue"
        checks.append(DoctorCheck("git", "ok", version))
    except Exception:
        checks.append(DoctorCheck("git", "fail", "impossible d'exécuter git"))
        return checks

    try:
        access = GitAccess(root.resolve())
        is_repo = access.is_repository()
    except Exception:
        access = None
        is_repo = False
    if is_repo and access is not None:
        checks.append(DoctorCheck("git_repo", "ok", "dépôt Git détecté"))
        checks.append(_check_hook(root))
        checks.append(_check_env_ignored(access))
    else:
        checks.append(
            DoctorCheck(
                "git_repo",
                "warn",
                "le répertoire courant n'est pas un dépôt Git",
                "Lancez `heimdall doctor` dans un dépôt Git pour vérifier le hook.",
            )
        )
    return checks


def _is_managed(path: Path) -> bool:
    try:
        return HOOK_MARKER in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def _check_hook(root: Path) -> DoctorCheck:  # noqa: PLR0911 - un constat par cas
    hook_path = root.resolve() / ".git" / "hooks" / HOOK_NAME
    if not hook_path.exists():
        return DoctorCheck(
            "hook",
            "warn",
            "hook pre-commit non installé",
            "Lancez `heimdall hook install` ou `heimdall init`.",
        )
    if os.path.islink(hook_path):
        return DoctorCheck(
            "hook",
            "fail",
            "hook pre-commit est un lien symbolique",
            "Remplacez-le par un hook régulier via `heimdall hook install`.",
        )
    try:
        content = hook_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return DoctorCheck("hook", "fail", "hook pre-commit illisible")
    is_exec = os.access(hook_path, os.X_OK)
    if HOOK_MARKER in content and is_exec:
        missing = [name for name in HOOK_NAMES if not _is_managed(hook_path.with_name(name))]
        if missing:
            return DoctorCheck(
                "hook",
                "warn",
                f"hook Heimdall incomplet : {', '.join(missing)} absent",
                "Relancez `heimdall hook install`.",
            )
        return DoctorCheck("hook", "ok", "hook Heimdall installé et exécutable")
    if HOOK_MARKER in content:
        return DoctorCheck(
            "hook",
            "fail",
            "hook Heimdall présent mais non exécutable",
            f"chmod 700 {hook_path}",
        )
    return DoctorCheck(
        "hook",
        "warn",
        "un hook pre-commit tiers est présent (non géré par Heimdall)",
        "Lancez `heimdall hook install` pour le chaîner.",
    )


def _check_env_ignored(access: GitAccess) -> DoctorCheck:
    try:
        ignored = access.is_ignored(".env")
    except Exception:
        return DoctorCheck("env_gitignore", "warn", "vérification .gitignore impossible")
    if ignored:
        return DoctorCheck("env_gitignore", "ok", ".env est ignoré par Git")
    return DoctorCheck(
        "env_gitignore",
        "warn",
        ".env n'est pas ignoré par Git",
        "Lancez `heimdall init` ou ajoutez `.env` à `.gitignore`.",
    )


def _check_ollama() -> DoctorCheck:
    try:
        import httpx  # noqa: PLC0415 - chargé pour ce seul contrôle (#328)

        with httpx.Client(trust_env=False, timeout=1.5) as client:
            resp = client.get(_OLLAMA_LOCAL_URL)
        if resp.status_code == _HTTP_OK:
            data = resp.json()
            models = [str(m.get("name", "")) for m in data.get("models", []) if isinstance(m, dict)]
            return DoctorCheck(
                "ollama",
                "ok",
                f"Ollama joignable localement ({len(models)} modèle(s))",
            )
        return DoctorCheck(
            "ollama",
            "warn",
            f"Ollama répond avec le statut HTTP {resp.status_code}",
            "Vérifiez `ollama serve` (optionnel pour `heimdall scan`).",
        )
    except Exception:
        return DoctorCheck(
            "ollama",
            "warn",
            "Ollama non joignable sur 127.0.0.1:11434 (optionnel pour scan/CI)",
            "Démarrez Ollama uniquement si vous utilisez la qualification LLM locale.",
        )


def _check_vault_and_tls() -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    env_path = server_env_path()
    if not os.path.lexists(env_path):
        checks.append(
            DoctorCheck(
                "vault_config",
                "warn",
                "Vault non initialisé (server.env absent)",
                "Optionnel : lancez `heimdall vault init` pour activer le coffre local.",
            )
        )
        return checks

    ok_mode, detail = _check_mode_0600(env_path)
    if not ok_mode:
        checks.append(
            DoctorCheck(
                "vault_config",
                "fail",
                f"server.env invalide : {detail}",
                "chmod 600 ~/.config/heimdall/server/server.env",
            )
        )
        return checks
    values = parse_env_file(env_path)
    if values is None:
        checks.append(
            DoctorCheck(
                "vault_config",
                "fail",
                "server.env illisible ou syntaxe invalide",
                "Vérifiez ~/.config/heimdall/server/server.env ou réinitialisez le Vault.",
            )
        )
        return checks

    def _effective(var: str) -> str:
        return (os.environ.get(var) or values.get(var) or "").strip()

    has_kek = bool(_effective("HEIMDALL_VAULT_KEK")) or (
        bool(_effective("HEIMDALL_VAULT_MASTER_KEY"))
        and bool(_effective("HEIMDALL_VAULT_KEK_SALT"))
    )
    has_pepper = bool(_effective("HEIMDALL_VAULT_API_KEY_PEPPER"))
    if not values or not has_kek or not has_pepper:
        checks.append(
            DoctorCheck(
                "vault_config",
                "fail",
                "server.env incomplet : clés Vault requises (KEK/MASTER_KEY+SALT, PEPPER)",
                "Lancez `heimdall vault init` ou complétez server.env.",
            )
        )
    else:
        checks.append(DoctorCheck("vault_config", "ok", f"server.env valide ({detail})"))

    raw_db = _effective("HEIMDALL_VAULT_DB_PATH")
    if raw_db:
        checks.extend(_check_vault_db(Path(raw_db)))

    cert_raw = _effective("HEIMDALL_VAULT_SSL_CERTFILE")
    key_raw = _effective("HEIMDALL_VAULT_SSL_KEYFILE")
    checks.extend(_check_tls_config(cert_raw, key_raw))
    return checks


def _check_vault_db(db_path: Path) -> list[DoctorCheck]:
    if not db_path.is_absolute() or ".." in db_path.parts:
        return [
            DoctorCheck(
                "vault_db",
                "fail",
                "HEIMDALL_VAULT_DB_PATH invalide : un chemin absolu sans '..' est requis",
                "Définissez un chemin absolu pour HEIMDALL_VAULT_DB_PATH.",
            )
        ]
    if not os.path.lexists(db_path):
        return [
            DoctorCheck(
                "vault_db",
                "warn",
                "base Vault pas encore créée",
                "Lancez `heimdall vault serve` ou `python -m heimdall.vault.init_db`.",
            )
        ]
    db_ok, db_detail = _check_mode_0600(db_path)
    checks = [
        DoctorCheck(
            "vault_db_perms",
            "ok" if db_ok else "fail",
            f"vault.db ({db_detail})" if db_ok else f"vault.db : {db_detail}",
        )
    ]
    try:
        integrity = verify_sqlite_integrity(db_path)
        checks.append(DoctorCheck("vault_db_integrity", "ok", f"SQLite : {integrity}"))
    except BackupError as exc:
        checks.append(DoctorCheck("vault_db_integrity", "fail", str(exc)))
    return checks


def _check_tls_config(cert_raw: str, key_raw: str) -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    if cert_raw:
        cert_path = Path(cert_raw)
        if not cert_path.is_absolute() or ".." in cert_path.parts:
            checks.append(
                DoctorCheck("tls_cert", "fail", "HEIMDALL_VAULT_SSL_CERTFILE doit être absolu")
            )
        else:
            checks.append(_check_tls_cert(cert_path))
    if key_raw:
        key_path = Path(key_raw)
        if not key_path.is_absolute() or ".." in key_path.parts:
            checks.append(
                DoctorCheck("tls_key", "fail", "HEIMDALL_VAULT_SSL_KEYFILE doit être absolu")
            )
        else:
            key_ok, key_detail = _check_mode_0600(key_path)
            checks.append(
                DoctorCheck(
                    "tls_key",
                    "ok" if key_ok else "fail",
                    f"clé TLS : {key_detail}",
                    None if key_ok else "Restreignez la clé TLS en chmod 600.",
                )
            )
    return checks


def _check_tls_cert(cert_path: Path) -> DoctorCheck:
    if not os.path.lexists(cert_path) or os.path.islink(cert_path):
        return DoctorCheck("tls_cert", "fail", "certificat TLS absent ou lien symbolique")
    try:
        from heimdall.vault.crypto import read_tls_cert_expiry  # noqa: PLC0415

        expires = read_tls_cert_expiry(cert_path.read_bytes())
        now = datetime.now(UTC)
        days_left = (expires - now).days
        if days_left < 0:
            return DoctorCheck(
                "tls_cert",
                "fail",
                f"certificat TLS expiré depuis {-days_left} jour(s)",
                "Régénérez le certificat TLS du Vault.",
            )
        if days_left < _TLS_WARN_DAYS:
            return DoctorCheck(
                "tls_cert",
                "warn",
                f"certificat TLS expire dans {days_left} jour(s)",
                "Prévoyez le renouvellement du certificat.",
            )
        return DoctorCheck(
            "tls_cert", "ok", f"certificat TLS valide ({days_left} jour(s) restants)"
        )
    except Exception:
        return DoctorCheck("tls_cert", "fail", "certificat TLS illisible ou invalide")


def _check_client_permissions() -> list[DoctorCheck]:
    checks: list[DoctorCheck] = []
    key_path = client_key_path()
    if os.path.lexists(key_path):
        ok_mode, detail = _check_mode_0600(key_path)
        checks.append(
            DoctorCheck(
                "client_api_key",
                "ok" if ok_mode else "fail",
                f"clé API client : {detail}",
                None if ok_mode else "chmod 600 ~/.config/heimdall/vault.key",
            )
        )
    ca_path = client_ca_path()
    if os.path.lexists(ca_path):
        checks.append(
            DoctorCheck(
                "client_ca",
                "ok" if not os.path.islink(ca_path) else "fail",
                "certificat CA client présent"
                if not os.path.islink(ca_path)
                else "certificat CA client est un lien symbolique",
            )
        )
    return checks


def run_doctor(root: Path) -> list[DoctorCheck]:
    """Exécute tous les contrôles de diagnostic locaux (zéro trafic sortant)."""
    checks: list[DoctorCheck] = []
    checks.extend(_check_git(root))
    checks.append(_check_ollama())
    checks.extend(_check_vault_and_tls())
    checks.extend(_check_client_permissions())
    return checks


def doctor_command(
    path: str = typer.Argument(".", help="Racine du dépôt à vérifier."),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Sortie JSON structurée (heimdall.doctor.v1, sans secret).",
    ),
) -> None:
    """Vérifie d'un coup Git, le hook, .gitignore, Ollama, le Vault, TLS et les permissions."""
    checks = run_doctor(Path(path))
    has_fail = any(check.status == "fail" for check in checks)
    has_warn = any(check.status == "warn" for check in checks)
    overall = "fail" if has_fail else "warn" if has_warn else "ok"

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "schema": DOCTOR_SCHEMA,
                    "status": overall,
                    "checks": [check.as_dict() for check in checks],
                },
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
        )
    else:
        typer.echo(f"heimdall doctor : état global = {overall}")
        for check in checks:
            icon = _STATUS_ICON[check.status]
            typer.echo(f"  {icon} {check.name} : {check.detail}")
            if check.action and check.status != "ok":
                typer.echo(f"      → {check.action}")
    if has_fail:
        raise typer.Exit(code=1)


__all__ = ["DOCTOR_SCHEMA", "DoctorCheck", "doctor_command", "run_doctor"]
