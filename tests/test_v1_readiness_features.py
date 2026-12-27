"""Tests des fonctionnalités de préparation v1 :
- backup / restore Vault avec contrôle d'intégrité SQLite et SHA-256 ;
- clés API avec expiration et portées (read / write / read_write, F-08) ;
- commande `heimdall doctor` (texte + JSON heimdall.doctor.v1) ;
- sortie SARIF 2.1.0 et baseline (.heimdall-baseline.json) ;
- découplage stockage/injection (`AWS_PROFILE` autorisé au push) ;
- fichiers d'adoption (.pre-commit-hooks.yaml, action.yml, opencode.json, THREAT_MODEL.md).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import jsonschema
import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from heimdall.cli.doctor import DOCTOR_SCHEMA
from heimdall.cli.main import app
from heimdall.remediation.naming import (
    is_dangerous_exec_env_var,
    is_dangerous_storage_env_var,
)
from heimdall.scanner.baseline import BASELINE_SCHEMA, load_baseline
from heimdall.scanner.errors import ScanError
from heimdall.scanner.hashing import KEY_ENV
from heimdall.vault import auth as vault_auth
from heimdall.vault.app import VaultSettings, create_app
from heimdall.vault.backup import BackupError, backup_vault_db, restore_vault_db
from heimdall.vault.crypto import generate_encryption_key
from heimdall.vault.database import db_session, init_db

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER = CliRunner()
PEPPER = "p" * 40


# --- Backup & Restore -------------------------------------------------------


def test_vault_backup_and_restore_roundtrip_and_cli_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "vault.db"
    bak = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    init_db(db)
    issued = vault_auth.issue_api_key(db, "demo", PEPPER, scope="read")

    monkeypatch.setenv("HEIMDALL_VAULT_DB_PATH", str(db))
    res = RUNNER.invoke(app, ["vault", "backup", str(bak), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["integrity"] == "ok"
    assert len(data["sha256"]) == 64
    assert Path(data["checksum_file"]).is_file()
    assert (bak.stat().st_mode & 0o077) == 0

    with patch("heimdall.cli.vault_keys._vault_server_is_listening", return_value=False):
        res_restore = RUNNER.invoke(
            app,
            ["vault", "restore", str(bak), "--db-path", str(restored), "--json"],
        )
    assert res_restore.exit_code == 0, res_restore.output
    rdata = json.loads(res_restore.stdout)
    assert rdata["integrity"] == "ok"
    assert rdata["checksum_verified"] is True
    assert (restored.stat().st_mode & 0o077) == 0

    keys = vault_auth.list_registered_keys(restored, "demo")
    assert len(keys) == 1
    assert keys[0]["id"] == issued.key_id
    assert keys[0]["scope"] == "read"


def test_vault_restore_rejects_tampered_checksum_and_corrupt_db(tmp_path: Path) -> None:
    db = tmp_path / "vault.db"
    bak = tmp_path / "backup.db"
    dst = tmp_path / "dst.db"
    init_db(db)
    result = backup_vault_db(db, bak)
    result.checksum_file.write_text("0" * 64 + f"  {bak.name}\n", encoding="utf-8")
    with pytest.raises(BackupError, match="SHA-256"):
        restore_vault_db(bak, dst)

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not a sqlite database")
    with pytest.raises(BackupError):
        restore_vault_db(corrupt, dst)


# --- API key scopes & expiration (F-08) -------------------------------------


def test_api_key_scopes_and_expiration_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HEIMDALL_ENV", "test")
    db = tmp_path / "vault.db"
    init_db(db)
    rw_key = vault_auth.issue_api_key(db, "demo", PEPPER, scope="read_write")
    ro_key = vault_auth.issue_api_key(db, "demo", PEPPER, scope="read")
    wo_key = vault_auth.issue_api_key(db, "demo", PEPPER, scope="write")
    future_iso = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    exp_key = vault_auth.issue_api_key(
        db, "demo", PEPPER, scope="read", expires_at=future_iso
    )

    settings = VaultSettings(
        env="test",
        storage_backend="sqlite",
        db_path=str(db),
        api_key_pepper=PEPPER,
        kek=generate_encryption_key(),
        require_auth=True,
    )
    vault_app = create_app(settings)
    client = TestClient(
        vault_app,
        base_url="https://127.0.0.1:8443",
        client=("127.0.0.1", 50000),
    )

    # RW key can write and read
    r_create = client.post(
        "/api/v1/secrets",
        headers={"X-Heimdall-API-Key": rw_key.raw_key},
        json={"project": "demo", "env": "dev", "name": "APP_TOKEN", "value": "SyntheticVal123456"},
    )
    assert r_create.status_code == 201, r_create.text
    assert (
        client.get(
            "/api/v1/secrets/demo/dev/APP_TOKEN",
            headers={"X-Heimdall-API-Key": ro_key.raw_key},
        ).status_code
        == 200
    )

    # Read-only key cannot POST or DELETE -> 403
    assert (
        client.post(
            "/api/v1/secrets",
            headers={"X-Heimdall-API-Key": ro_key.raw_key},
            json={
                "project": "demo",
                "env": "dev",
                "name": "OTHER_KEY",
                "value": "SyntheticVal123456",
            },
        ).status_code
        == 403
    )
    assert (
        client.delete(
            "/api/v1/secrets/demo/dev/APP_TOKEN",
            headers={"X-Heimdall-API-Key": ro_key.raw_key},
        ).status_code
        == 403
    )

    # Write-only key cannot GET -> 403
    assert (
        client.get(
            "/api/v1/secrets/demo/dev/APP_TOKEN",
            headers={"X-Heimdall-API-Key": wo_key.raw_key},
        ).status_code
        == 403
    )

    # Force exp_key expiration in DB -> 401 generic
    past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    with db_session(db) as conn:
        conn.execute("UPDATE api_keys SET expires_at = ? WHERE id = ?", (past, exp_key.key_id))
    assert (
        client.get(
            "/api/v1/secrets/demo/dev/APP_TOKEN",
            headers={"X-Heimdall-API-Key": exp_key.raw_key},
        ).status_code
        == 401
    )


def test_cli_key_create_scope_and_expires_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "vault.db"
    monkeypatch.setenv("HEIMDALL_VAULT_DB_PATH", str(db))
    monkeypatch.setenv("HEIMDALL_VAULT_API_KEY_PEPPER", PEPPER)
    monkeypatch.setenv("HEIMDALL_CONFIG_DIR", str(tmp_path / "cfg"))

    res = RUNNER.invoke(
        app,
        ["vault", "key", "create", "--project", "demo", "--scope", "read", "--expires-in", "14d"],
    )
    assert res.exit_code == 0, res.output
    assert "Portée      : read" in res.output
    assert "Expiration  : " in res.output

    listing = RUNNER.invoke(app, ["vault", "key", "list", "--project", "demo"])
    assert listing.exit_code == 0, listing.output
    assert "portée=read" in listing.output
    assert "état=active" in listing.output


# --- Doctor -----------------------------------------------------------------


def test_heimdall_doctor_json_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-cfg"))
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)  # noqa: S603, S607
    res = RUNNER.invoke(app, ["doctor", str(repo), "--json"])
    assert res.exit_code in (0, 1), res.output
    payload = json.loads(res.stdout)
    assert payload["schema"] == DOCTOR_SCHEMA
    assert payload["status"] in {"ok", "warn", "fail"}
    names = {item["name"] for item in payload["checks"]}
    assert {"git", "git_repo", "hook", "env_gitignore", "ollama", "vault_config"} <= names


# --- SARIF & Baseline -------------------------------------------------------


def test_scan_sarif_and_baseline_workflow(  # noqa: PLR0915 - scénario complet de bout en bout
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(KEY_ENV, "42" * 32)
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)  # noqa: S603, S607
    secret_val = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (repo / "legacy.py").write_text(f'TOKEN = "{secret_val}"\n', encoding="utf-8")

    # 1. SARIF output contains no secret value
    sarif_res = RUNNER.invoke(app, ["scan", "--format", "sarif", "--no-allowlist", str(repo)])
    assert sarif_res.exit_code == 1, sarif_res.output
    assert secret_val not in sarif_res.stdout
    sarif_doc = json.loads(sarif_res.stdout)
    assert sarif_doc["version"] == "2.1.0"
    results = sarif_doc["runs"][0]["results"]
    assert len(results) >= 1
    assert "heimdall/snippet_hash/v1" in results[0]["partialFingerprints"]
    expected_count = len(results)

    # 2. Write baseline (zero secret value stored)
    baseline_path = tmp_path / ".heimdall-baseline.json"
    wb_res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--write-baseline", str(baseline_path), str(repo)],
    )
    assert wb_res.exit_code == 0, wb_res.output
    baseline_raw = baseline_path.read_text(encoding="utf-8")
    assert secret_val not in baseline_raw
    baseline_doc = json.loads(baseline_raw)
    assert baseline_doc["schema"] == BASELINE_SCHEMA
    assert baseline_doc["count"] == expected_count

    # 3. Scanning with baseline ignores the legacy secret even after shifting line number
    (repo / "legacy.py").write_text(f"\n\nTOKEN = \"{secret_val}\"\n", encoding="utf-8")
    ok_res = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(baseline_path), "--json", str(repo)],
    )
    assert ok_res.exit_code == 0, ok_res.output
    assert json.loads(ok_res.stdout)["count"] == 0

    # 4. Symlinked baseline is refused
    link = tmp_path / "link.json"
    link.symlink_to(baseline_path)
    with pytest.raises(ScanError):
        load_baseline(link)

    # 5. Closed schema rejects unexpected keys and mismatched count
    bad_extra = tmp_path / "bad_extra.json"
    bad_extra.write_text(
        json.dumps({"schema": BASELINE_SCHEMA, "count": 0, "entries": [], "unexpected": 1}),
        encoding="utf-8",
    )
    with pytest.raises(ScanError):
        load_baseline(bad_extra)

    bad_count = tmp_path / "bad_count.json"
    bad_count.write_text(
        json.dumps({"schema": BASELINE_SCHEMA, "count": 999, "entries": []}),
        encoding="utf-8",
    )
    with pytest.raises(ScanError):
        load_baseline(bad_count)

    # 6. In-repo baseline suppresses ONLY its own declared fingerprint hashes in
    #    local working-tree mode, STILL detects any raw secret placed inside the
    #    baseline file (fail-closed!), and IS refused in --ci mode (CWE-345).
    in_repo_baseline = repo / ".heimdall-baseline.json"
    wb_in_repo = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--write-baseline", str(in_repo_baseline), str(repo)],
    )
    assert wb_in_repo.exit_code == 0, wb_in_repo.output
    local_ok = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(in_repo_baseline), "--json", str(repo)],
    )
    assert local_ok.exit_code == 0, local_ok.output
    assert json.loads(local_ok.stdout)["count"] == 0

    # Smuggling a raw secret inside a valid-schema baseline's `file` field MUST be caught!
    smuggled_secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    smuggled_baseline = repo / ".smuggled-baseline.json"
    smuggled_baseline.write_text(
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "count": 1,
                "entries": [
                    {
                        "file": f"src/{smuggled_secret}.py",
                        "type": "pat",
                        "snippet_hash": "a" * 64,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    caught_smuggled = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(smuggled_baseline), "--json", str(repo)],
    )
    assert caught_smuggled.exit_code == 1, caught_smuggled.output
    smuggled_findings = json.loads(caught_smuggled.stdout)["findings"]
    assert any(
        f["file"] == ".smuggled-baseline.json" and f["type"] == "pat" for f in smuggled_findings
    )

    ci_refused = RUNNER.invoke(
        app,
        [
            "scan",
            "--ci",
            "--no-allowlist",
            "--baseline",
            str(in_repo_baseline),
            str(repo),
        ],
    )
    assert ci_refused.exit_code == 2


_SARIF_210_STRICT_SCHEMA: dict[str, object] = {
    "type": "object",
    "required": ["$schema", "version", "runs"],
    "additionalProperties": False,
    "properties": {
        "$schema": {"type": "string", "const": "https://json.schemastore.org/sarif-2.1.0.json"},
        "version": {"type": "string", "const": "2.1.0"},
        "runs": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["tool", "originalUriBaseIds", "results"],
                "properties": {
                    "tool": {
                        "type": "object",
                        "required": ["driver"],
                        "properties": {
                            "driver": {
                                "type": "object",
                                "required": ["name", "version", "rules"],
                                "properties": {
                                    "name": {"type": "string", "const": "Heimdall"},
                                    "version": {"type": "string", "minLength": 1},
                                    "rules": {"type": "array"},
                                },
                            }
                        },
                    },
                    "originalUriBaseIds": {
                        "type": "object",
                        "required": ["%SRCROOT%"],
                    },
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": [
                                "ruleId",
                                "level",
                                "message",
                                "locations",
                                "partialFingerprints",
                            ],
                        },
                    },
                },
            },
        },
    },
}


def test_baseline_filters_mixed_line_warn_by_identity_and_sarif_validates_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(KEY_ENV, "42" * 32)
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)  # noqa: S603, S607
    weird_name = "dir #1/docker file%20é.yml"
    (repo / "dir #1").mkdir()
    digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2
    other_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    # Same line contains BOTH a Docker digest AND a real GitHub PAT!
    (repo / weird_name).write_text(
        f"image: alpine@sha256:{digest}  # {other_secret}\n",
        encoding="utf-8",
    )

    sarif_res = RUNNER.invoke(app, ["scan", "--format", "sarif", "--no-allowlist", str(repo)])
    assert sarif_res.exit_code == 1
    sarif_doc = json.loads(sarif_res.stdout)
    jsonschema.Draft202012Validator(_SARIF_210_STRICT_SCHEMA).validate(sarif_doc)
    uri = sarif_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert " " not in uri and "#" not in uri and "%20" in uri and "%23" in uri
    assert "%25" in uri and "%C3%A9" in uri

    # Baseline ONLY the high_entropy_hex digest (leave the PAT unbaselined on the same line!)
    json_scan = json.loads(
        RUNNER.invoke(app, ["scan", "--json", "--no-allowlist", str(repo)]).stdout
    )
    hex_only = [f for f in json_scan["findings"] if f["type"] == "high_entropy_hex"]
    assert len(hex_only) == 1
    ext_baseline = tmp_path / "ext-baseline.json"
    ext_baseline.write_text(
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "count": 1,
                "entries": [
                    {
                        "file": hex_only[0]["file"],
                        "type": hex_only[0]["type"],
                        "snippet_hash": hex_only[0]["snippet_hash"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    filtered = RUNNER.invoke(
        app,
        ["scan", "--no-allowlist", "--baseline", str(ext_baseline), "--json", str(repo)],
    )
    # PAT still triggers exit 1, but the baselined Docker digest WARN MUST disappear!
    assert filtered.exit_code == 1
    remaining_types = {f["type"] for f in json.loads(filtered.stdout)["findings"]}
    assert "pat" in remaining_types
    assert "high_entropy_hex" not in remaining_types
    assert "toujours bloquant" not in (filtered.stderr or "")


def _parse_gh_output(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            val_lines: list[str] = []
            idx += 1
            while idx < len(lines) and lines[idx] != delim:
                val_lines.append(lines[idx])
                idx += 1
            parsed[key] = "\n".join(val_lines)
        elif "=" in line:
            key, val = line.split("=", 1)
            parsed[key] = val
        idx += 1
    return parsed


def test_github_action_composite_script_runs_with_default_empty_hmac_key(
    tmp_path: Path,
) -> None:
    """Exécute réellement le script bash de action.yml (clé HMAC vide par défaut)."""
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash indisponible")
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    scan_step = next(step for step in action["runs"]["steps"] if step.get("id") == "scan")
    script = scan_step["run"]

    # Prépare un faux $RUNNER_TEMP/heimdall-venv/bin/{python,heimdall} pointant sur notre .venv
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

    # 1. Clean repo with default empty INPUT_SNIPPET_HMAC_KEY -> exit 0 + valid SARIF in RUNNER_TEMP
    clean_repo = tmp_path / "clean_repo"
    clean_repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=clean_repo, check=True)  # noqa: S603, S607
    (clean_repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    gh_out = tmp_path / "github_output.txt"
    env = {
        **os.environ,
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_WORKSPACE": str(clean_repo),
        "XDG_DATA_HOME": str(tmp_path / "xdg_data"),
        "SCAN_PATH": str(clean_repo),
        "DIFF_BASE": "",
        "OUT_FORMAT": "sarif",
        "OUT_FILE": "heimdall-results.sarif",
        "BASELINE_FILE": "",
        "CONFIG_FILE": "",
        "NO_ALLOWLIST": "true",
        "STRICT_MODE": "false",
        "INPUT_SNIPPET_HMAC_KEY": "",
    }
    proc_clean = subprocess.run(  # noqa: S603
        [bash, "-euo", "pipefail", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_clean.returncode == 0, proc_clean.stderr
    clean_outputs = _parse_gh_output(gh_out)
    assert clean_outputs["exit-code"] == "0"
    sarif_out = Path(clean_outputs["report-file"])
    assert sarif_out.is_file()
    assert sarif_out.resolve().is_relative_to(runner_temp.resolve())
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(_SARIF_210_STRICT_SCHEMA).validate(sarif_doc)
    assert sarif_doc["runs"][0]["results"] == []

    # 2. Secret repo -> exit 1 + SARIF populated!
    secret_repo = tmp_path / "secret_repo"
    secret_repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=secret_repo, check=True)  # noqa: S603, S607
    tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (secret_repo / "leak.py").write_text(f'TOKEN = "{tok}"\n', encoding="utf-8")
    gh_out_leak = tmp_path / "github_output_leak.txt"
    env_leak = {
        **env,
        "GITHUB_OUTPUT": str(gh_out_leak),
        "GITHUB_WORKSPACE": str(secret_repo),
        "SCAN_PATH": str(secret_repo),
    }
    proc_leak = subprocess.run(  # noqa: S603
        [bash, "-euo", "pipefail", "-c", script],
        env=env_leak,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_leak.returncode == 1, proc_leak.stderr
    leak_outputs = _parse_gh_output(gh_out_leak)
    assert leak_outputs["exit-code"] == "1"
    sarif_leak = Path(leak_outputs["report-file"])
    leak_doc = json.loads(sarif_leak.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(_SARIF_210_STRICT_SCHEMA).validate(leak_doc)
    assert len(leak_doc["runs"][0]["results"]) >= 1
    assert tok not in sarif_leak.read_text(encoding="utf-8")


def test_vault_auth_fail_closed_and_restore_refuses_active_server_even_with_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HEIMDALL_ENV", "test")
    settings = VaultSettings(
        env="test",
        storage_backend="memory",
        api_key_pepper=PEPPER,
        kek=generate_encryption_key(),
        require_auth=True,
    )
    vault_app = create_app(settings)
    registry = vault_app.state.api_key_registry
    # Orphan hash in _active without matching _entries must fail closed!
    orphan_hash = "a" * 64
    registry._active[orphan_hash] = "demo"
    project, _ = vault_auth.find_api_key_project(vault_app, orphan_hash)
    assert project is None
    assert vault_auth._lookup_api_key_scope(registry, orphan_hash) is None

    # vault restore --force MUST still refuse if Vault server is listening
    db = tmp_path / "vault.db"
    bak = tmp_path / "bak.db"
    init_db(db)
    backup_vault_db(db, bak)
    with patch("heimdall.cli.vault_keys._vault_server_is_listening", return_value=True):
        res = RUNNER.invoke(
            app,
            ["vault", "restore", str(bak), "--db-path", str(db), "--force"],
        )
    assert res.exit_code == 2
    assert "arrêtez le serveur" in res.output.lower()


# --- Naming decoupling (AWS_PROFILE) ---------------------------------------


def test_storage_allows_aws_profile_while_exec_stays_strict() -> None:
    assert is_dangerous_storage_env_var("AWS_PROFILE") is False
    assert is_dangerous_storage_env_var("AWS_REGION") is False
    assert is_dangerous_storage_env_var("AWS_DEFAULT_REGION") is False
    assert is_dangerous_exec_env_var("AWS_PROFILE") is True
    # Redirectors stay blocked everywhere
    for blocked in ("AWS_CONFIG_FILE", "LD_PRELOAD", "GIT_DIR", "NODE_PATH", "PATH"):
        assert is_dangerous_storage_env_var(blocked) is True
        assert is_dangerous_exec_env_var(blocked) is True


# --- Adoption & coherence artifacts -----------------------------------------


def test_adoption_files_and_opencode_restricted() -> None:
    hooks = yaml.safe_load((REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert isinstance(hooks, list) and any(h["id"] == "heimdall-scan" for h in hooks)

    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    assert "sarif" in action["inputs"]["format"]["default"]

    opencode = json.loads((REPO_ROOT / "opencode.json").read_text(encoding="utf-8"))
    perms = opencode["permission"]
    assert perms["*"] == "deny"
    assert perms["bash"] == "deny"
    assert perms["edit"] == "deny"
    assert perms["external_directory"] == "deny"

    threat_model = (REPO_ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
    assert "--no-verify" in threat_model
    assert "Révoquer" in threat_model

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Y / N / E" not in readme
    assert "docs/THREAT_MODEL.md" in readme
    assert "heimdall doctor" in readme
    assert "vault backup" in readme
