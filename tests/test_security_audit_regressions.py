"""Tests de non-régression adversariaux couvrant les 11 points d'audit sécurité.

Chaque test reproduit directement le scénario d'attaque correspondant et prouve
sa fermeture fail-closed :
1. Baseline : secret brut de 64 hex dans ``snippet_hash`` ne peut pas s'auto-supprimer
   + auditabilité ``baseline_ignored`` en JSON et SARIF.
2. Action : ``SCAN_PATH="--help"`` refusé en exit 2 (jamais exit 0).
3. Action : symlink ``heimdall-results.sarif`` dans le dépôt ne peut pas écraser une victime.
4. Restore Vault : nom contenant ``#`` / ``?`` n'ouvre jamais un autre fichier.
5. Backup/Restore Vault : courses TOCTOU source swap & temp symlink swap neutralisées par FD.
6. Restore Vault : une clé API révoquée ne ressuscite jamais après restauration d'un ancien backup.
7. Action : injection CR/LF dans ``GITHUB_OUTPUT`` refusée en exit 2.
8. Hashing : ancêtre world-writable non sticky refusé + parent épinglé par ``dir_fd``.
9. Restore Vault : verrou partagé ``VaultDbLock`` bloque la restauration sur base active
   indépendamment du port TCP.
10. Backup/Restore Vault : base superficielle (3 tables vides) refusée, checksum obligatoire,
    authentification HMAC-SHA-256 anti-substitution.
11. Doctor : ``server.env`` vide ou chemin relatif refusé fail-closed.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from heimdall.cli import doctor, vault_client
from heimdall.cli.main import app
from heimdall.mcp.masking import mask_text
from heimdall.mcp.server import is_forbidden_path
from heimdall.scanner import hashing
from heimdall.scanner.baseline import BASELINE_SCHEMA
from heimdall.scanner.errors import ScanError
from heimdall.scanner.hashing import KEY_ENV, KEY_FILE_ENV, load_local_key
from heimdall.scanner.signatures import find_signature_matches
from heimdall.vault import app as vault_app_mod
from heimdall.vault import auth as vault_auth
from heimdall.vault import backup as backup_mod
from heimdall.vault.backup import (
    BackupError,
    backup_vault_db,
    restore_vault_db,
    verify_sqlite_integrity,
)
from heimdall.vault.crypto import generate_api_key_pepper, generate_encryption_key
from heimdall.vault.database import (
    create_api_key,
    create_project,
    db_session,
    init_db,
    revoke_api_key,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER = CliRunner()


def _init_git(root: Path) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run([git_bin, "init", "-q"], cwd=root, check=True)  # noqa: S603


def _prepare_action_runner(tmp_path: Path) -> tuple[str, str, Path]:
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash indisponible")
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    scan_step = next(step for step in action["runs"]["steps"] if step.get("id") == "scan")
    script = scan_step["run"]

    runner_temp = tmp_path / "runner_temp"
    venv_bin = runner_temp / "heimdall-venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(REPO_ROOT / ".venv/bin/python")
    wrapper = venv_bin / "heimdall"
    wrapper.write_text(
        f'#!/usr/bin/env bash\nexec "{REPO_ROOT / ".venv/bin/python"}" -m heimdall.cli.main "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return bash, script, runner_temp


# ---------------------------------------------------------------------------
# 1. Baseline : un secret brut 64-hex dans snippet_hash ne peut plus s'auto-supprimer
#    + auditabilité baseline_ignored en JSON et SARIF
# ---------------------------------------------------------------------------


def test_baseline_raw_64_hex_secret_cannot_self_suppress_and_audit_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(KEY_ENV, "19" * 32)
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    # Valeur haute entropie de 64 hex glissée dans le champ snippet_hash de la baseline
    raw_hex_candidate = (
        "9f4c2a7e8b1d6035c8e2f4a90b7d31e6" + "a5c8f10294b7d3e6f8a1c4b7d0e3f6a9"
    )
    bl_file = repo / ".heimdall-baseline.json"
    bl_file.write_text(
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "count": 1,
                "entries": [
                    {
                        "file": "ghost.py",
                        "type": "high_entropy_hex",
                        "snippet_hash": raw_hex_candidate,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(bl_file), "--json", str(repo)],
    )
    assert res.exit_code == 1
    doc = json.loads(res.stdout)
    assert doc["count"] >= 1
    assert any(f["file"] == ".heimdall-baseline.json" for f in doc["findings"])

    # Maintenant un workflow légitime : secret réel dans app.py, baseliné hors dépôt
    real_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    bl_file.unlink()
    (repo / "app.py").write_text(f'TOKEN = "{real_tok}"\n', encoding="utf-8")
    ext_bl = tmp_path / "ext-baseline.json"
    write_res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--write-baseline", str(ext_bl), str(repo)],
    )
    assert write_res.exit_code == 0

    json_res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(ext_bl), "--json", str(repo)],
    )
    assert json_res.exit_code == 0
    jdoc = json.loads(json_res.stdout)
    assert jdoc["count"] == 0
    assert jdoc["baseline_ignored"] >= 1

    sarif_res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(ext_bl), "--format", "sarif", str(repo)],
    )
    assert sarif_res.exit_code == 0
    sdoc = json.loads(sarif_res.stdout)
    assert sdoc["runs"][0]["properties"]["baselineIgnored"] == jdoc["baseline_ignored"]


# ---------------------------------------------------------------------------
# 2, 3, 7. Action : --help refusé, symlink repo neutralisé, injection GITHUB_OUTPUT bloquée
# ---------------------------------------------------------------------------


def test_action_rejects_option_path_symlink_overwrite_and_output_injection(
    tmp_path: Path,
) -> None:
    bash, script, runner_temp = _prepare_action_runner(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    base_env = {
        **os.environ,
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_WORKSPACE": str(repo),
        "XDG_DATA_HOME": str(tmp_path / "xdg_data"),
        "DIFF_BASE": "",
        "OUT_FORMAT": "sarif",
        "OUT_FILE": "heimdall-results.sarif",
        "BASELINE_FILE": "",
        "CONFIG_FILE": "",
        "NO_ALLOWLIST": "true",
        "STRICT_MODE": "false",
        "INPUT_SNIPPET_HMAC_KEY": "",
    }

    # #2 : SCAN_PATH="--help" -> exit 2 (jamais 0)
    gh_help = tmp_path / "gh_help.txt"
    proc_help = subprocess.run(  # noqa: S603
        [bash, "-euo", "pipefail", "-c", script],
        env={**base_env, "GITHUB_OUTPUT": str(gh_help), "SCAN_PATH": "--help"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_help.returncode == 2
    assert "Usage:" not in proc_help.stdout

    # #3 : symlink heimdall-results.sarif dans le dépôt vers une victime -> victime intacte !
    # En --ci, le scan détecte l'exclusion du symlink (exit 2), sans jamais toucher la cible.
    victim = tmp_path / "victim.txt"
    victim.write_text("DO NOT TOUCH\n", encoding="utf-8")
    (repo / "heimdall-results.sarif").symlink_to(victim)
    gh_sym = tmp_path / "gh_sym.txt"
    proc_sym = subprocess.run(  # noqa: S603
        [bash, "-euo", "pipefail", "-c", script],
        cwd=repo,
        env={**base_env, "GITHUB_OUTPUT": str(gh_sym), "SCAN_PATH": str(repo)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_sym.returncode == 2
    assert victim.read_text(encoding="utf-8") == "DO NOT TOUCH\n"

    # #7 : injection newline dans OUT_FILE -> exit 2, rien d'injecté dans GITHUB_OUTPUT
    gh_inj = tmp_path / "gh_inj.txt"
    proc_inj = subprocess.run(  # noqa: S603
        [bash, "-euo", "pipefail", "-c", script],
        env={
            **base_env,
            "GITHUB_OUTPUT": str(gh_inj),
            "SCAN_PATH": str(repo),
            "OUT_FILE": "safe.sarif\ninjected-output=pwned",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_inj.returncode == 2
    assert "injected-output" not in gh_inj.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 4. Restore Vault : # et ? dans le nom de fichier ne peuvent jamais ouvrir B à la place de A
# ---------------------------------------------------------------------------


def test_restore_uri_special_chars_cannot_open_decoy_file(tmp_path: Path) -> None:
    db_a = tmp_path / "src_a.db"
    db_b = tmp_path / "src_b.db"
    init_db(db_a)
    init_db(db_b)
    with db_session(db_a) as conn:
        create_project(conn, "project-a")
    with db_session(db_b) as conn:
        create_project(conn, "project-b")

    # Le fichier B s'appelle "backup", le fichier A s'appelle "backup#trap?mode=ro.db"
    decoy_b = tmp_path / "backup"
    tricky_a = tmp_path / "backup#trap?mode=ro.db"
    backup_vault_db(db_b, decoy_b)
    backup_vault_db(db_a, tricky_a)

    restored = tmp_path / "restored.db"
    res = restore_vault_db(tricky_a, restored)
    assert res.checksum_verified is True

    with db_session(restored) as conn:
        projects = {r[0] for r in conn.execute("SELECT id FROM projects;").fetchall()}
    assert projects == {"project-a"}


# ---------------------------------------------------------------------------
# 5. Backup/Restore Vault : courses TOCTOU source swap & temp symlink swap neutralisées
# ---------------------------------------------------------------------------


def test_restore_source_swap_race_and_temp_symlink_swap_race_are_blocked(
    tmp_path: Path,
) -> None:
    db_good = tmp_path / "good.db"
    db_evil = tmp_path / "evil.db"
    init_db(db_good)
    init_db(db_evil)
    with db_session(db_good) as conn:
        create_project(conn, "good-proj")
    with db_session(db_evil) as conn:
        create_project(conn, "evil-proj")

    good_bak = tmp_path / "good.bak"
    backup_vault_db(db_good, good_bak)

    # Course 5.1 : un attaquant remplace good.bak sur disque juste après _sha256_fd
    real_sha256_fd = backup_mod._sha256_fd
    swapped = False

    def _swap_source_after_hash(fd: int) -> str:
        nonlocal swapped
        digest = real_sha256_fd(fd)
        if not swapped:
            swapped = True
            os.replace(db_evil, good_bak)
        return digest

    # Course 5.1 : un attaquant remplace good.bak sur disque juste après _sha256_fd.
    # Avec /dev/fd, le fichier remplacé est détecté fail-closed (BackupError) et
    # db_evil n'est JAMAIS restauré.
    restored = tmp_path / "restored_good.db"
    with patch.object(backup_mod, "_sha256_fd", side_effect=_swap_source_after_hash):
        with pytest.raises(BackupError):
            restore_vault_db(good_bak, restored)
    assert not restored.exists()

    # Course 5.2 : un attaquant remplace le fichier temporaire par un symlink vers une DB victime
    victim_db = tmp_path / "victim.db"
    vconn = sqlite3.connect(str(victim_db))
    vconn.execute("CREATE TABLE precious (val TEXT);")
    vconn.execute("INSERT INTO precious VALUES ('intact');")
    vconn.commit()
    vconn.close()

    good_bak2 = tmp_path / "good2.bak"
    backup_vault_db(db_good, good_bak2)

    real_create_temp = backup_mod._create_pinned_temp

    def _swap_temp_to_symlink(
        parent_fd: int, prefix: str
    ) -> tuple[str, int, tuple[int, int]]:
        tmp_name, tmp_fd, expected_id = real_create_temp(parent_fd, prefix)
        os.unlink(tmp_name, dir_fd=parent_fd)
        os.symlink(str(victim_db), tmp_name, dir_fd=parent_fd)
        return tmp_name, tmp_fd, expected_id

    target = tmp_path / "target_race.db"
    with patch.object(backup_mod, "_create_pinned_temp", side_effect=_swap_temp_to_symlink):
        with pytest.raises(BackupError, match="anti-TOCTOU"):
            restore_vault_db(good_bak2, target)

    # La DB victime est 100 % intacte !
    vconn = sqlite3.connect(str(victim_db))
    rows = vconn.execute("SELECT val FROM precious;").fetchall()
    vconn.close()
    assert rows == [("intact",)]


# ---------------------------------------------------------------------------
# 6. Restore Vault : une clé révoquée ne ressuscite jamais après restauration
# ---------------------------------------------------------------------------


def test_restore_preserves_api_key_revocations_anti_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    init_db(db_path)
    key_hash = "c" * 64
    with db_session(db_path) as conn:
        create_project(conn, "demo")
        create_api_key(conn, "key-1", "demo", key_hash)

    # 1. Sauvegarde pendant que la clé est active
    bak_path = tmp_path / "old.bak"
    hmac_key = b"k" * 32
    backup_vault_db(db_path, bak_path, hmac_key=hmac_key)

    # 2. Révocation de la clé dans la base courante
    with db_session(db_path) as conn:
        assert revoke_api_key(conn, "key-1") is True

    # 3. Restauration de l'ancienne sauvegarde par-dessus la base courante
    res = restore_vault_db(bak_path, db_path, force=True, hmac_key=hmac_key)
    assert res.authenticated is True
    assert res.reapplied_revocations == 1

    # 4. Vérification : la clé reste révoquée (ne ressuscite pas)
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id = 'key-1';"
        ).fetchone()
    assert row is not None and row[0] is not None

    settings = vault_app_mod.VaultSettings(
        env="test",
        storage_backend="sqlite",
        db_path=str(db_path),
        api_key_pepper=generate_api_key_pepper(),
        kek=generate_encryption_key(),
        require_auth=True,
    )
    vapp = vault_app_mod.create_app(settings)
    project, _ = vault_auth.find_api_key_project(vapp, key_hash)
    assert project is None


# ---------------------------------------------------------------------------
# 8. Hashing : ancêtre world-writable non sticky refusé + dir_fd immunisé au swap
# ---------------------------------------------------------------------------


def test_hashing_rejects_world_writable_non_sticky_ancestor_and_pins_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(KEY_ENV, raising=False)

    # 8a. Ancêtre 0777 sans sticky bit -> refus fail-closed
    world_dir = tmp_path / "world_open"
    world_dir.mkdir()
    world_dir.chmod(0o777)
    try:
        key_file = world_dir / "state" / "key"
        monkeypatch.setenv(KEY_FILE_ENV, str(key_file))
        with pytest.raises(ScanError):
            load_local_key()
    finally:
        world_dir.chmod(0o700)

    # 8b. Swap du répertoire parent après ouverture du dir_fd : la clé légitime reste utilisée
    parent = tmp_path / "safe_parent" / "state"
    parent.mkdir(parents=True, mode=0o700)
    real_key = parent / "key"
    real_key.write_bytes(b"R" * 32)
    real_key.chmod(0o600)

    evil_dir = tmp_path / "evil_state"
    evil_dir.mkdir(mode=0o700)
    (evil_dir / "key").write_bytes(b"E" * 32)
    (evil_dir / "key").chmod(0o600)

    real_open_parent = hashing._open_hardened_parent_fd

    def _swap_parent_after_open(target_parent: Path) -> int:
        fd = real_open_parent(target_parent)
        renamed = target_parent.with_name("state_moved")
        target_parent.rename(renamed)
        target_parent.symlink_to(evil_dir)
        return fd

    monkeypatch.setenv(KEY_FILE_ENV, str(real_key))
    with patch.object(hashing, "_open_hardened_parent_fd", side_effect=_swap_parent_after_open):
        loaded = load_local_key()
    assert loaded == b"R" * 32


# ---------------------------------------------------------------------------
# 9. Restore Vault : verrou partagé bloque la restauration quelle que soit la config port
# ---------------------------------------------------------------------------


def test_restore_blocked_by_shared_server_lock_regardless_of_port(tmp_path: Path) -> None:
    db_path = tmp_path / "locked_vault.db"
    init_db(db_path)
    bak_path = tmp_path / "locked.bak"
    backup_vault_db(db_path, bak_path)

    settings = vault_app_mod.VaultSettings(
        env="test",
        storage_backend="sqlite",
        db_path=str(db_path),
        api_key_pepper=generate_api_key_pepper(),
        kek=generate_encryption_key(),
        require_auth=True,
    )
    vapp = vault_app_mod.create_app(settings)

    # Pendant le cycle de vie actif du serveur (aucun port TCP ouvert), restore est bloqué !
    with TestClient(vapp):
        with pytest.raises(BackupError, match="verrouillée"):
            restore_vault_db(bak_path, db_path, force=True)

    # Une fois le serveur arrêté, la restauration aboutit.
    res = restore_vault_db(bak_path, db_path, force=True)
    assert res.integrity == "ok"


# ---------------------------------------------------------------------------
# 10. Backup/Restore : schéma superficiel refusé + HMAC anti-substitution
# ---------------------------------------------------------------------------


def test_backup_rejects_superficial_schema_and_forged_unauthenticated_pair(
    tmp_path: Path,
) -> None:
    fake_db = tmp_path / "fake.db"
    conn = sqlite3.connect(str(fake_db))
    conn.execute("CREATE TABLE projects (x TEXT);")
    conn.execute("CREATE TABLE api_keys (x TEXT);")
    conn.execute("CREATE TABLE secrets (x TEXT);")
    conn.commit()
    conn.close()

    with pytest.raises(BackupError, match="incomplet"):
        verify_sqlite_integrity(fake_db)

    # Substitution conjointe base + .sha256 détectée par HMAC-SHA-256
    real_db = tmp_path / "real.db"
    init_db(real_db)
    bak = tmp_path / "real.bak"
    hmac_key = b"S" * 32
    res = backup_vault_db(real_db, bak, hmac_key=hmac_key)
    assert res.authenticated is True

    # Un attaquant crée une autre base valide et recalcule seulement le .sha256 sans HMAC
    alt_db = tmp_path / "alt.db"
    init_db(alt_db)
    alt_bak = tmp_path / "alt.bak"
    backup_vault_db(alt_db, alt_bak)  # sans hmac_key

    with pytest.raises(BackupError, match="authentifiée"):
        restore_vault_db(alt_bak, tmp_path / "out.db", hmac_key=hmac_key)

    # Avec mauvaise balise HMAC -> refusé
    (alt_bak.with_name(f"{alt_bak.name}.sha256")).write_text(
        f"{backup_mod._sha256_file(alt_bak)}  {alt_bak.name}\nhmac-sha256:{'0' * 64}\n",
        encoding="utf-8",
    )
    with pytest.raises(BackupError, match="HMAC"):
        restore_vault_db(alt_bak, tmp_path / "out.db", hmac_key=hmac_key)


# ---------------------------------------------------------------------------
# 11. Doctor : server.env vide ou chemin relatif -> fail
# ---------------------------------------------------------------------------


def test_doctor_refuses_empty_server_env_and_relative_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / "server.env"
    monkeypatch.setattr(doctor, "server_env_path", lambda: env_file)
    for var in (
        "HEIMDALL_VAULT_KEK",
        "HEIMDALL_VAULT_MASTER_KEY",
        "HEIMDALL_VAULT_KEK_SALT",
        "HEIMDALL_VAULT_API_KEY_PEPPER",
        "HEIMDALL_VAULT_DB_PATH",
        "HEIMDALL_VAULT_SSL_CERTFILE",
        "HEIMDALL_VAULT_SSL_KEYFILE",
    ):
        monkeypatch.delenv(var, raising=False)

    env_file.write_text("", encoding="utf-8")
    env_file.chmod(0o600)
    checks = {c.name: c for c in doctor._check_vault_and_tls()}
    assert checks["vault_config"].status == "fail"

    env_file.write_text(
        "HEIMDALL_VAULT_KEK=k\n"
        "HEIMDALL_VAULT_API_KEY_PEPPER=p\n"
        "HEIMDALL_VAULT_DB_PATH=relative/vault.db\n"
        "HEIMDALL_VAULT_SSL_CERTFILE=rel.crt\n"
        "HEIMDALL_VAULT_SSL_KEYFILE=rel.key\n",
        encoding="utf-8",
    )
    checks = {c.name: c for c in doctor._check_vault_and_tls()}
    assert checks["vault_config"].status == "ok"
    assert checks["vault_db"].status == "fail"
    assert checks["tls_cert"].status == "fail"
    assert checks["tls_key"].status == "fail"


# ---------------------------------------------------------------------------
# 12. Doctor anti-M-05 : core.fsmonitor piégé dans .git/config n'est JAMAIS exécuté
# ---------------------------------------------------------------------------


def test_doctor_never_executes_malicious_fsmonitor_in_repo(tmp_path: Path) -> None:
    repo = tmp_path / "trapped_repo"
    repo.mkdir()
    _init_git(repo)
    marker = tmp_path / "pwned.txt"
    git_config = repo / ".git" / "config"
    git_config.write_text(
        git_config.read_text(encoding="utf-8")
        + f"\n[core]\n\tfsmonitor = touch {marker}\n",
        encoding="utf-8",
    )
    checks = doctor._check_git(repo)
    assert any(c.name == "env_gitignore" for c in checks)
    assert not marker.exists()


# ---------------------------------------------------------------------------
# 13. MCP masking ReDoS : "password" + 100 000 espaces reste strictement linéaire (< 0.1 s)
# ---------------------------------------------------------------------------


def test_masking_netrc_and_cli_no_redos_on_100k_spaces() -> None:
    for payload in (
        "password" + " " * 100_000,
        "--password" + " " * 100_000,
        "-u" + " " * 100_000,
    ):
        t0 = time.perf_counter()
        masked, count = mask_text(payload)
        elapsed = time.perf_counter() - t0
        assert count == 0
        assert masked == payload
        assert elapsed < 0.25, f"ReDoS détecté ({elapsed:.3f}s)"


# ---------------------------------------------------------------------------
# 14. Noms français + mysql -p + IDENTIFIED BY + setPassword (scanner ET masquage)
# ---------------------------------------------------------------------------


def test_french_names_and_cli_sql_setter_secrets_detected_and_masked() -> None:
    samples = [
        'mdp = "MonSuperMdp14!"',
        'mot_de_passe = "MonSuperMdp14!"',
        'motdepasse = "MonSuperMdp14!"',
        'cle_api = "MaCleApiPrivee99"',
        'jeton = "MonJetonSecret99"',
        "mysql -u root -pMonSuperPass14!",
        "CREATE USER 'u'@'localhost' IDENTIFIED BY 'MonSuperPass14!';",
        'client.setPassword("MonSuperPass14!")',
    ]
    for sample in samples:
        matches = find_signature_matches(sample)
        assert matches, f"Non détecté par le scanner : {sample}"
        masked, redactions = mask_text(sample)
        assert redactions >= 1, f"Non masqué pour le LLM : {sample}"
        assert "MonSuper" not in masked and "MaCleApi" not in masked and "MonJeton" not in masked


# ---------------------------------------------------------------------------
# 15. MCP fichiers sensibles interdits : prod.env, env.production, secrets.yaml, terraform.tfvars
# ---------------------------------------------------------------------------


def test_mcp_forbids_named_env_secrets_yaml_and_tfvars() -> None:
    for forbidden in (
        "prod.env",
        "config/staging.env",
        "env.production",
        "secrets.yaml",
        "secrets.yml",
        "deploy/secret.json",
        "terraform.tfvars",
        "infra/prod.tfvars.json",
        "cert.p12",
    ):
        assert is_forbidden_path(forbidden), f"Chemin sensible non bloqué : {forbidden}"
    assert not is_forbidden_path("src/secrets.py")
    assert not is_forbidden_path("docs/secrets.md")


# ---------------------------------------------------------------------------
# 16. heimdall run ne transmet pas HEIMDALL_SNIPPET_HMAC_KEY à la commande enfant
# ---------------------------------------------------------------------------


def test_vault_run_strips_snippet_hmac_key_from_child_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY", "aa" * 32)
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY_FILE", str(tmp_path / "some-key"))
    monkeypatch.setenv("HEIMDALL_API_KEY", "hv_" + "x" * 40)

    captured_env: dict[str, str] = {}

    class _FakeClient:
        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def get_secret(self, project: str, env: str, name: str) -> dict[str, str]:
            del project, env
            return {"name": name, "value": "injected-val", "status": "vaulte"}

    def _fake_run(
        cmd: list[str], env: dict[str, str], check: bool
    ) -> subprocess.CompletedProcess[bytes]:
        del cmd, check
        captured_env.update(env)
        return subprocess.CompletedProcess(args=[], returncode=0)

    monkeypatch.setattr(vault_client, "_init_client", lambda *_a, **_kw: _FakeClient())
    monkeypatch.setattr(vault_client.subprocess, "run", _fake_run)

    res = RUNNER.invoke(
        app,
        [
            "run",
            "--project",
            "demo",
            "--env",
            "dev",
            "--name",
            "APP_TOKEN",
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
    )
    assert res.exit_code == 0, res.output
    assert captured_env.get("APP_TOKEN") == "injected-val"
    assert "HEIMDALL_SNIPPET_HMAC_KEY" not in captured_env
    assert "HEIMDALL_SNIPPET_HMAC_KEY_FILE" not in captured_env
    assert "HEIMDALL_API_KEY" not in captured_env
