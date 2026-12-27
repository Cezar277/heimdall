"""Tests de cas limites pour les nouveaux modules v1.

Couvre les chemins d'erreur et invariants de sécurité de :
- ``heimdall.cli.doctor``
- ``heimdall.scanner.baseline``
- ``heimdall.vault.backup``
- ``heimdall.cli.banner``
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

from heimdall.cli import banner, doctor
from heimdall.cli.hook import HOOK_MARKER, HOOK_NAME, HOOK_NAMES
from heimdall.cli.main import app
from heimdall.scanner import baseline as baseline_mod
from heimdall.scanner.baseline import (
    BASELINE_SCHEMA,
    Baseline,
    BaselineEntry,
    load_baseline,
    load_baseline_bytes,
    write_baseline,
)
from heimdall.scanner.errors import ScanError
from heimdall.scanner.finding import Finding
from heimdall.vault import backup as backup_mod
from heimdall.vault.backup import (
    BackupError,
    backup_vault_db,
    restore_vault_db,
    verify_sqlite_integrity,
)
from heimdall.vault.database import init_db

RUNNER = CliRunner()
_HASH_A = "a" * 64
_HASH_B = "b" * 64


class _TTYStream(io.StringIO):
    def __init__(self, *, tty: bool = True, encoding: str = "utf-8") -> None:
        super().__init__()
        self._tty = tty
        self._encoding = encoding

    def isatty(self) -> bool:
        return self._tty

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return self._encoding


def _finding(file: str = "app.py", kind: str = "api_key", digest: str = _HASH_A) -> Finding:
    return Finding(
        file=file,
        line=1,
        type=kind,
        entropy=4.2,
        snippet_hash=digest,
        source="regex",
    )


def _init_git_repo(root: Path) -> None:
    git_bin = doctor.shutil.which("git", path=doctor.trusted_git_path())
    assert git_bin is not None
    subprocess.run([git_bin, "init", "-q"], cwd=root, check=True)  # noqa: S603


# ---------------------------------------------------------------------------
# heimdall.cli.doctor — cas limites
# ---------------------------------------------------------------------------


def test_doctor_check_mode_0600_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "missing.env"
    ok, detail = doctor._check_mode_0600(missing)
    assert not ok
    assert "introuvable" in detail

    subdir = tmp_path / "dir"
    subdir.mkdir()
    ok, detail = doctor._check_mode_0600(subdir)
    assert not ok
    assert "régulier" in detail

    target = tmp_path / "secret.env"
    target.write_text("KEY=1\n", encoding="utf-8")
    link = tmp_path / "link.env"
    link.symlink_to(target)
    ok, _ = doctor._check_mode_0600(link)
    assert not ok

    target.chmod(0o644)
    ok, detail = doctor._check_mode_0600(target)
    assert not ok
    assert "trop ouverts" in detail

    target.chmod(0o600)
    ok, detail = doctor._check_mode_0600(target)
    assert ok
    assert detail == "0600"

    real_lstat = os.lstat(target)
    fake_stat = SimpleNamespace(st_mode=real_lstat.st_mode, st_uid=os.getuid() + 1)
    monkeypatch.setattr(doctor.os, "lstat", lambda _p: fake_stat)
    ok, detail = doctor._check_mode_0600(target)
    assert not ok
    assert "propriétaire" in detail


def test_doctor_git_and_hook_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. git introuvable
    with patch.object(doctor.shutil, "which", return_value=None):
        checks = doctor._check_git(tmp_path)
    assert len(checks) == 1
    assert checks[0].name == "git" and checks[0].status == "fail"

    # 2. git --version échoue
    with patch.object(doctor.subprocess, "run", side_effect=OSError("boom")):
        checks = doctor._check_git(tmp_path)
    assert checks[0].name == "git" and checks[0].status == "fail"

    # 3. Répertoire hors Git
    outside = tmp_path / "not_a_repo"
    outside.mkdir()
    checks = doctor._check_git(outside)
    assert any(c.name == "git_repo" and c.status == "warn" for c in checks)

    # 4. GitAccess.is_repository lève une exception
    with patch.object(doctor.GitAccess, "is_repository", side_effect=RuntimeError("err")):
        checks = doctor._check_git(outside)
    assert any(c.name == "git_repo" and c.status == "warn" for c in checks)

    # 5. Dépôt Git + tous les états de hook + .env ignoré / non ignoré
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    hook_path = repo / ".git" / "hooks" / HOOK_NAME
    hook_path.parent.mkdir(parents=True, exist_ok=True)

    # Hook tiers
    hook_path.write_text("#!/bin/sh\necho third-party\n", encoding="utf-8")
    hook_path.chmod(0o700)
    assert doctor._check_hook(repo).status == "warn"

    # Hook Heimdall non exécutable
    hook_path.write_text(f"#!/bin/sh\n{HOOK_MARKER}\n", encoding="utf-8")
    hook_path.chmod(0o600)
    res_non_exec = doctor._check_hook(repo)
    assert res_non_exec.status == "fail"
    assert "exécutable" in res_non_exec.detail

    # Hook Heimdall exécutable, mais installé par une version sans pre-push
    hook_path.chmod(0o700)
    incomplete = doctor._check_hook(repo)
    assert incomplete.status == "warn"
    assert "pre-push" in incomplete.detail

    # Tous les hooks Heimdall présents
    for name in HOOK_NAMES:
        hook_path.with_name(name).write_text(f"#!/bin/sh\n{HOOK_MARKER}\n", encoding="utf-8")
        hook_path.with_name(name).chmod(0o700)
    assert doctor._check_hook(repo).status == "ok"

    # Hook illisible
    with patch.object(Path, "read_text", side_effect=OSError("denied")):
        assert doctor._check_hook(repo).status == "fail"

    # Hook lien symbolique
    target_hook = tmp_path / "real_hook.sh"
    target_hook.write_text("#!/bin/sh\n", encoding="utf-8")
    hook_path.unlink()
    hook_path.symlink_to(target_hook)
    res_link = doctor._check_hook(repo)
    assert res_link.status == "fail"
    assert "symbolique" in res_link.detail

    # .env ignoré par .gitignore (via GitAccess confiné, jamais git brut)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    access = doctor.GitAccess(repo)
    assert doctor._check_env_ignored(access).status == "ok"

    # Erreur GitAccess.is_ignored
    monkeypatch.setattr(
        doctor.GitAccess, "is_ignored", lambda _self, _p: (_ for _ in ()).throw(OSError())
    )
    assert doctor._check_env_ignored(access).status == "warn"


def test_doctor_ollama_status_branches() -> None:
    def _mock_client(status_code: int, payload: dict[str, object]) -> httpx.Client:
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(status_code, json=payload)
        )
        return httpx.Client(transport=transport)

    with patch.object(
        doctor.httpx,
        "Client",
        return_value=_mock_client(200, {"models": [{"name": "qwen2.5-coder:7b"}]}),
    ):
        res_ok = doctor._check_ollama()
    assert res_ok.status == "ok"
    assert "1 modèle" in res_ok.detail

    with patch.object(
        doctor.httpx,
        "Client",
        return_value=_mock_client(503, {"error": "down"}),
    ):
        res_warn = doctor._check_ollama()
    assert res_warn.status == "warn"
    assert "503" in res_warn.detail


def test_doctor_vault_and_tls_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / "server.env"
    db_file = tmp_path / "vault.db"
    cert_file = tmp_path / "server.crt"
    key_file = tmp_path / "server.key"

    monkeypatch.setattr(doctor, "server_env_path", lambda: env_file)
    monkeypatch.delenv("HEIMDALL_VAULT_DB_PATH", raising=False)
    monkeypatch.delenv("HEIMDALL_VAULT_SSL_CERTFILE", raising=False)
    monkeypatch.delenv("HEIMDALL_VAULT_SSL_KEYFILE", raising=False)

    # 1. server.env avec droits 0644 -> fail immédiat
    base_keys = (
        "HEIMDALL_VAULT_KEK=dummy-kek-value\n"
        "HEIMDALL_VAULT_API_KEY_PEPPER=dummy-pepper-value\n"
    )
    env_file.write_text(f"{base_keys}HEIMDALL_VAULT_DB_PATH={db_file}\n", encoding="utf-8")
    env_file.chmod(0o644)
    checks = doctor._check_vault_and_tls()
    assert len(checks) == 1 and checks[0].status == "fail"

    # 2. server.env 0600 vide -> fail (clés requises absentes)
    env_file.write_text("", encoding="utf-8")
    env_file.chmod(0o600)
    checks = doctor._check_vault_and_tls()
    assert {c.name: c for c in checks}["vault_config"].status == "fail"

    # 2b. server.env 0600 avec chemin relatif -> fail
    env_file.write_text(f"{base_keys}HEIMDALL_VAULT_DB_PATH=relative/vault.db\n", encoding="utf-8")
    checks = doctor._check_vault_and_tls()
    by_name = {c.name: c for c in checks}
    assert by_name["vault_config"].status == "ok"
    assert by_name["vault_db"].status == "fail"

    # 2c. server.env 0600 complet mais vault.db absent -> warn
    env_file.write_text(f"{base_keys}HEIMDALL_VAULT_DB_PATH={db_file}\n", encoding="utf-8")
    checks = doctor._check_vault_and_tls()
    by_name = {c.name: c for c in checks}
    assert by_name["vault_config"].status == "ok"
    assert by_name["vault_db"].status == "warn"

    # 3. vault.db présent, valide, mais droits 0644 + TLS cert/key
    init_db(db_file)
    db_file.chmod(0o644)
    cert_file.write_bytes(b"not-a-valid-pem")
    key_file.write_text("dummy-key", encoding="utf-8")
    key_file.chmod(0o644)
    env_file.write_text(
        f"{base_keys}"
        f"HEIMDALL_VAULT_DB_PATH={db_file}\n"
        f"HEIMDALL_VAULT_SSL_CERTFILE={cert_file}\n"
        f"HEIMDALL_VAULT_SSL_KEYFILE={key_file}\n",
        encoding="utf-8",
    )
    checks = doctor._check_vault_and_tls()
    by_name = {c.name: c for c in checks}
    assert by_name["vault_db_perms"].status == "fail"
    assert by_name["vault_db_integrity"].status == "ok"
    assert by_name["tls_cert"].status == "fail"
    assert by_name["tls_key"].status == "fail"

    # 4. vault.db 0600 corrompu + clé TLS 0600
    db_file.write_bytes(b"corrupted-sqlite")
    db_file.chmod(0o600)
    key_file.chmod(0o600)
    checks = doctor._check_vault_and_tls()
    by_name = {c.name: c for c in checks}
    assert by_name["vault_db_perms"].status == "ok"
    assert by_name["vault_db_integrity"].status == "fail"
    assert by_name["tls_key"].status == "ok"


def test_doctor_tls_expiry_and_client_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_file = tmp_path / "server.crt"
    cert_file.write_bytes(b"dummy")
    client_key = tmp_path / "vault.key"
    client_ca = tmp_path / "ca.crt"
    monkeypatch.setattr(doctor, "client_key_path", lambda: client_key)
    monkeypatch.setattr(doctor, "client_ca_path", lambda: client_ca)

    # _check_tls_cert : manquant, symlink, expiré, bientôt expiré, valide
    assert doctor._check_tls_cert(tmp_path / "absent.crt").status == "fail"
    cert_link = tmp_path / "cert_link.crt"
    cert_link.symlink_to(cert_file)
    assert doctor._check_tls_cert(cert_link).status == "fail"

    now = datetime.now(UTC)
    with patch(
        "heimdall.vault.crypto.read_tls_cert_expiry",
        return_value=now - timedelta(days=2),
    ):
        assert doctor._check_tls_cert(cert_file).status == "fail"
    with patch(
        "heimdall.vault.crypto.read_tls_cert_expiry",
        return_value=now + timedelta(days=5),
    ):
        assert doctor._check_tls_cert(cert_file).status == "warn"
    with patch(
        "heimdall.vault.crypto.read_tls_cert_expiry",
        return_value=now + timedelta(days=90),
    ):
        assert doctor._check_tls_cert(cert_file).status == "ok"

    # Permissions client : clé API + CA régulier / symlink
    client_key.write_text("dummy", encoding="utf-8")
    client_key.chmod(0o600)
    client_ca.write_text("dummy-ca", encoding="utf-8")
    client_checks = {c.name: c for c in doctor._check_client_permissions()}
    assert client_checks["client_api_key"].status == "ok"
    assert client_checks["client_ca"].status == "ok"

    client_key.chmod(0o644)
    ca_target = tmp_path / "ca_real.crt"
    ca_target.write_text("dummy", encoding="utf-8")
    client_ca.unlink()
    client_ca.symlink_to(ca_target)
    client_checks = {c.name: c for c in doctor._check_client_permissions()}
    assert client_checks["client_api_key"].status == "fail"
    assert client_checks["client_ca"].status == "fail"


def test_doctor_cli_human_output_and_fail_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_checks = [
        doctor.DoctorCheck("git", "ok", "git 2.45"),
        doctor.DoctorCheck("hook", "warn", "absent", "heimdall hook install"),
        doctor.DoctorCheck("vault_config", "fail", "droits 0644", "chmod 600 server.env"),
    ]
    monkeypatch.setattr(doctor, "run_doctor", lambda _root: fake_checks)

    res = RUNNER.invoke(app, ["doctor", str(tmp_path)])
    assert res.exit_code == 1
    assert "état global = fail" in res.stdout
    assert "heimdall hook install" in res.stdout
    assert "chmod 600 server.env" in res.stdout


# ---------------------------------------------------------------------------
# heimdall.scanner.baseline — cas limites
# ---------------------------------------------------------------------------


def test_baseline_entry_and_collection_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ScanError):
        BaselineEntry(file="../escape.py", type="api_key", snippet_hash=_HASH_A)
    with pytest.raises(ScanError):
        BaselineEntry(file="app.py", type="INVALID-TYPE", snippet_hash=_HASH_A)
    with pytest.raises(ScanError):
        BaselineEntry(file="app.py", type="api_key", snippet_hash="not-a-hash")

    e1 = BaselineEntry(file="a.py", type="api_key", snippet_hash=_HASH_A)
    e2 = BaselineEntry(file="b.py", type="api_key", snippet_hash=_HASH_B)
    bl = Baseline([e1])
    kept, ignored = bl.filter_findings(
        [_finding("a.py", "api_key", _HASH_A), _finding("b.py", "api_key", _HASH_B)]
    )
    assert ignored == 1
    assert len(kept) == 1 and kept[0].file == "b.py"

    monkeypatch.setattr(baseline_mod, "MAX_BASELINE_ENTRIES", 1)
    with pytest.raises(ScanError):
        Baseline([e1, e2])


def test_baseline_parsing_and_io_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Schéma et formes invalides
    for bad_payload in (
        b"[]",
        json.dumps({"schema": "wrong.v1", "count": 0, "entries": []}).encode(),
        json.dumps({"schema": BASELINE_SCHEMA, "count": 1, "entries": ["not-dict"]}).encode(),
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "count": 1,
                "entries": [{"file": "a.py", "type": "api_key", "snippet_hash": _HASH_A, "x": 1}],
            }
        ).encode(),
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "count": 2,
                "entries": [
                    {"file": "a.py", "type": "api_key", "snippet_hash": _HASH_A},
                    {"file": "a.py", "type": "api_key", "snippet_hash": _HASH_A},
                ],
            }
        ).encode(),
        b"\xff\xfe",
        b"{not json",
    ):
        with pytest.raises(ScanError):
            load_baseline_bytes(bad_payload)

    # Dépassement MAX_BASELINE_BYTES en mémoire et sur disque
    monkeypatch.setattr(baseline_mod, "MAX_BASELINE_BYTES", 32)
    with pytest.raises(ScanError):
        load_baseline_bytes(b" " * 33)

    big_file = tmp_path / "big.json"
    big_file.write_bytes(b" " * 40)
    with pytest.raises(ScanError):
        load_baseline(big_file)

    # Fichier introuvable, répertoire, symlink
    with pytest.raises(ScanError):
        load_baseline(tmp_path / "missing.json")
    with pytest.raises(ScanError):
        load_baseline(tmp_path)

    real_bl = tmp_path / "real.json"
    monkeypatch.setattr(baseline_mod, "MAX_BASELINE_BYTES", 1024 * 1024)
    write_baseline(real_bl, [_finding()])
    link_bl = tmp_path / "link.json"
    link_bl.symlink_to(real_bl)
    with pytest.raises(ScanError):
        load_baseline(link_bl)

    # Lecture tronquée / OSError pendant os.read
    with patch.object(baseline_mod.os, "read", return_value=b""):
        with pytest.raises(ScanError):
            load_baseline(real_bl)
    with patch.object(baseline_mod.os, "read", side_effect=OSError("io")):
        with pytest.raises(ScanError):
            load_baseline(real_bl)

    # write_baseline : symlink, tmp préexistant, erreur écriture / fsync
    with pytest.raises(ScanError):
        write_baseline(link_bl, [_finding()])

    dest = tmp_path / "out.json"
    tmp_clash = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
    tmp_clash.write_text("clash", encoding="utf-8")
    with pytest.raises(ScanError):
        write_baseline(dest, [_finding()])
    tmp_clash.unlink()

    with patch.object(baseline_mod.os, "fsync", side_effect=OSError("disk full")):
        with pytest.raises(ScanError):
            write_baseline(dest, [_finding()])
    assert not tmp_clash.exists()


# ---------------------------------------------------------------------------
# heimdall.vault.backup — cas limites
# ---------------------------------------------------------------------------


def test_backup_verify_and_checksum_edge_cases(tmp_path: Path) -> None:
    # _sha256_file sur un répertoire -> BackupError
    with pytest.raises(BackupError):
        backup_mod._sha256_file(tmp_path)

    # verify_sqlite_integrity : absent, vide, symlink, corrompu, schéma incomplet
    with pytest.raises(BackupError):
        verify_sqlite_integrity(tmp_path / "missing.db")

    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    with pytest.raises(BackupError):
        verify_sqlite_integrity(empty)

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not a sqlite database at all")
    with pytest.raises(BackupError):
        verify_sqlite_integrity(corrupt)

    incomplete = tmp_path / "incomplete.db"
    conn = sqlite3.connect(str(incomplete))
    conn.execute("CREATE TABLE other (id INTEGER PRIMARY KEY);")
    conn.commit()
    conn.close()
    with pytest.raises(BackupError, match="incomplet"):
        verify_sqlite_integrity(incomplete)

    # _read_expected_checksum : absent -> (None, None), symlink, trop gros, mauvais UTF-8, format
    assert backup_mod._read_expected_checksum(tmp_path / "none.sha256") == (None, None)

    bad_utf8 = tmp_path / "bad_utf8.sha256"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(BackupError):
        backup_mod._read_expected_checksum(bad_utf8)

    bad_fmt = tmp_path / "bad_fmt.sha256"
    bad_fmt.write_text("not-a-hex-digest  vault.db\n", encoding="utf-8")
    with pytest.raises(BackupError):
        backup_mod._read_expected_checksum(bad_fmt)

    oversize = tmp_path / "big.sha256"
    oversize.write_text("a" * 2048, encoding="utf-8")
    with pytest.raises(BackupError):
        backup_mod._read_expected_checksum(oversize)

    link_chk = tmp_path / "link.sha256"
    link_chk.symlink_to(bad_fmt)
    with pytest.raises(BackupError):
        backup_mod._read_expected_checksum(link_chk)

    # _write_checksum_at : nettoyage du temporaire en cas d'erreur fsync
    parent_fd = backup_mod._open_parent_dir_fd(tmp_path)
    try:
        with patch.object(backup_mod.os, "fsync", side_effect=OSError("disk full")):
            with pytest.raises(OSError):
                backup_mod._write_checksum_at(parent_fd, "vault.db.sha256", "vault.db", _HASH_A)
    finally:
        os.close(parent_fd)
    assert not list(tmp_path.glob(".vault.db.sha256.*.tmp"))


def test_backup_error_guards(tmp_path: Path) -> None:
    src = tmp_path / "vault.db"
    init_db(src)
    dst = tmp_path / "backup.db"

    # Chemins relatifs
    with pytest.raises(BackupError):
        backup_vault_db(Path("vault.db"), dst)
    with pytest.raises(BackupError):
        backup_vault_db(src, Path("backup.db"))

    # Source absente / vide
    with pytest.raises(BackupError):
        backup_vault_db(tmp_path / "no.db", dst)
    empty_src = tmp_path / "empty_src.db"
    empty_src.write_bytes(b"")
    with pytest.raises(BackupError):
        backup_vault_db(empty_src, dst)

    # Destination existante sans --force, puis symlink, puis sidecar symlink, puis tmp préexistant
    dst.write_bytes(b"existing")
    with pytest.raises(BackupError):
        backup_vault_db(src, dst, force=False)
    dst.unlink()

    link_dst = tmp_path / "link_backup.db"
    link_dst.symlink_to(src)
    with pytest.raises(BackupError):
        backup_vault_db(src, link_dst, force=True)

    sidecar_target = tmp_path / "sidecar_target"
    sidecar_target.write_text("x", encoding="utf-8")
    sidecar_link = dst.with_name(f"{dst.name}.sha256")
    sidecar_link.symlink_to(sidecar_target)
    with pytest.raises(BackupError):
        backup_vault_db(src, dst)
    sidecar_link.unlink()

    # Erreur SQLite pendant backup -> nettoyage du tmp aléatoire
    with patch.object(backup_mod, "db_session", side_effect=sqlite3.OperationalError("locked")):
        with pytest.raises(BackupError):
            backup_vault_db(src, dst)
    assert not list(tmp_path.glob(f".{dst.name}.*.tmp"))


def test_restore_error_guards(tmp_path: Path) -> None:
    src = tmp_path / "vault.db"
    init_db(src)
    dst = tmp_path / "backup.db"
    res = backup_vault_db(src, dst)
    res.checksum_file.unlink()

    with pytest.raises(BackupError):
        restore_vault_db(Path("backup.db"), tmp_path / "r.db")
    with pytest.raises(BackupError):
        restore_vault_db(dst, Path("restored.db"))

    restored = tmp_path / "restored.db"
    # Sans .sha256 -> refusé par défaut (fail-closed)
    with pytest.raises(BackupError, match="sha256"):
        restore_vault_db(dst, restored)

    restored.write_bytes(b"existing")
    with pytest.raises(BackupError):
        restore_vault_db(dst, restored, force=False, allow_unverified=True)
    restored.unlink()

    restored_link = tmp_path / "restored_link.db"
    restored_link.symlink_to(src)
    with pytest.raises(BackupError):
        restore_vault_db(dst, restored_link, force=True, allow_unverified=True)

    # Restore sans sidecar .sha256 avec allow_unverified=True -> checksum_verified=False
    r_res = restore_vault_db(dst, restored, allow_unverified=True)
    assert r_res.checksum_verified is False
    assert r_res.integrity == "ok"

    # Erreur SQLite pendant restore -> nettoyage du tmp
    restored2 = tmp_path / "restored2.db"
    with patch.object(backup_mod.sqlite3, "connect", side_effect=sqlite3.OperationalError("io")):
        with pytest.raises(BackupError):
            restore_vault_db(dst, restored2, allow_unverified=True)
    assert not list(tmp_path.glob(f".{restored2.name}.*.tmp"))


# ---------------------------------------------------------------------------
# heimdall.cli.banner — cas limites restants (TERM=dumb, frame skip, resize)
# ---------------------------------------------------------------------------


def test_banner_dumb_term_and_frame_delay_skip_and_loop_resize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "dumb")
    assert banner._supports_color(_TTYStream()) is False

    monkeypatch.setenv("TERM", "xterm-256color")

    # _play_once avec frame_delay > 0 (avance l'horloge pour couvrir sleep + skip)
    clock = iter([0.0, 0.001, 0.05, 5.0, 10.0])
    tty = _TTYStream()
    with (
        patch("shutil.get_terminal_size", return_value=os.terminal_size((110, 30))),
        patch("heimdall.cli.banner.time.monotonic", side_effect=lambda: next(clock, 10.0)),
        patch("heimdall.cli.banner.time.sleep", return_value=None),
    ):
        banner.play_gjallarhorn_animation(tty, frame_delay=1 / 30)
    assert tty.getvalue().endswith(banner._SHOW_CURSOR)

    # _play_once interrompu par KeyboardInterrupt (avec frame_delay > 0)
    tty_int = _TTYStream()
    with (
        patch("shutil.get_terminal_size", return_value=os.terminal_size((110, 30))),
        patch("heimdall.cli.banner.time.sleep", side_effect=KeyboardInterrupt),
    ):
        banner.play_gjallarhorn_animation(tty_int, frame_delay=1 / 30)
    assert tty_int.getvalue().endswith(banner._SHOW_CURSOR)

    # _play_loop : redimensionnement puis terminal trop petit -> sortie propre
    sizes = iter(
        [
            os.terminal_size((110, 30)),  # play_gjallarhorn_animation
            os.terminal_size((110, 30)),  # _play_loop init
            os.terminal_size((100, 30)),  # resize -> \x1b[2J
            os.terminal_size((100, 5)),   # trop bas -> return
        ]
    )
    fallback_size = os.terminal_size((100, 5))
    tty_loop = _TTYStream()
    with (
        patch(
            "shutil.get_terminal_size",
            side_effect=lambda fallback=(110, 28): next(sizes, fallback_size),
        ),
        patch("heimdall.cli.banner.time.sleep", return_value=None),
    ):
        banner.play_gjallarhorn_animation(tty_loop, loop=True)
    out = tty_loop.getvalue()
    assert "\x1b[2J" in out
    assert banner._MAIN_SCREEN in out
