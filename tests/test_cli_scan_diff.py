"""Mode CI différentiel ``heimdall scan --ci --diff REF`` (#37).

Le périmètre comprend les blobs ajoutés ou modifiés dans ``REF..HEAD``.
Les tests couvrent le verdict (0/1/2), l'absence de fuite, le JSON, les bornes, le
clone superficiel et les gardes de référence/TOCTOU.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import Mock

import pytest
from support.git_repo import GIT, GitRepo
from typer.testing import CliRunner

import heimdall.cli.scan as scan_module
from heimdall.cli.main import app
from heimdall.cli.scan import (
    EXIT_CLEAN,
    EXIT_ERROR,
    EXIT_FINDINGS,
    JSON_SCHEMA,
    collect,
)
from heimdall.mcp.errors import ToolFailure
from heimdall.mcp.gitdiff import GitAccess, StagedChange
from heimdall.scanner.errors import ScanError

#: Exemple officiel de la documentation AWS : jamais une clé fonctionnelle.
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
#: Clé HMAC locale de test : empreintes déterministes, aucun fichier créé.
TEST_HMAC_KEY = "00" * 32
#: Libellé unique du code 2 (invariant 8 : aucune entrée reflétée).
SCAN_ERROR_MESSAGE = (
    "heimdall scan : scan impossible (erreur d'outillage). "
    "Relancez avec --debug pour afficher la cause."
)


@pytest.fixture(autouse=True)
def _cle_hmac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY", TEST_HMAC_KEY)
    monkeypatch.delenv("HEIMDALL_SNIPPET_HMAC_KEY_FILE", raising=False)


@pytest.fixture
def git_repo() -> Iterator[GitRepo]:
    repo = GitRepo("heimdall-t37-")
    try:
        yield repo
    finally:
        repo.close()


def _run(*arguments: str) -> object:
    return CliRunner().invoke(app, list(arguments))


def _base_and_feature(repo: GitRepo) -> None:
    """Crée ``main`` (base), ``origin/main`` puis la branche ``feature``."""
    repo.write("app.py", "x = 1\n")
    repo.commit_all("base")
    repo.git("branch", "-M", "main")
    repo.git("update-ref", "refs/remotes/origin/main", "main")
    repo.git("checkout", "-q", "-b", "feature")


def _commit(repo: GitRepo, message: str) -> None:
    repo.commit_all(message)


# --- résolution de référence et plage de commits ---------------------------


def test_resolve_commit_returns_a_full_sha(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    access = GitAccess(git_repo.root)
    sha = access.resolve_commit("origin/main")
    assert len(sha) == 40
    assert set(sha) <= set("0123456789abcdef")
    assert access.resolve_commit("HEAD") == sha


def test_resolve_commit_accepts_at_as_head(git_repo: GitRepo) -> None:
    """``@`` seul est l'alias git de ``HEAD`` (accepté, pas une option)."""
    _base_and_feature(git_repo)
    access = GitAccess(git_repo.root)
    assert access.resolve_commit("@") == access.resolve_commit("HEAD")


def test_resolve_commit_refuses_an_overlong_ref(git_repo: GitRepo) -> None:
    """Une référence géante est refusée avant de devenir un argv démesuré."""
    _base_and_feature(git_repo)
    access = GitAccess(git_repo.root)
    with pytest.raises(ToolFailure):
        access.resolve_commit("a" * 257)


def test_resolve_commit_refuses_an_unknown_ref(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    access = GitAccess(git_repo.root)
    with pytest.raises(ToolFailure):
        access.resolve_commit("absente")


@pytest.mark.parametrize(
    "ref",
    [
        "-x",
        "--help",
        "a..b",
        "a@{1}",
        "a b",
        "a//b",
        ".hidden",
        "a.lock",
        "a~1",
        "a^",
        "a:b",
        "a?",
        "a*",
        "a[",
        "a\\b",
        "a/./b",
        "a/.hidden",
    ],
)
def test_resolve_commit_refuses_option_like_refs(git_repo: GitRepo, ref: str) -> None:
    _base_and_feature(git_repo)
    access = GitAccess(git_repo.root)
    with pytest.raises(ToolFailure):
        access.resolve_commit(ref)


def test_diff_changes_uses_three_dots(git_repo: GitRepo) -> None:
    """Un secret de la branche cible, absent de la branche courante, n'est pas scanné."""
    _base_and_feature(git_repo)
    git_repo.git("checkout", "-q", "main")
    git_repo.write("main-only.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "main advance")
    git_repo.git("update-ref", "refs/remotes/origin/main", "main")
    git_repo.git("checkout", "-q", "feature")
    git_repo.write("feature-only.py", "x = 2\n")
    _commit(git_repo, "feature")

    access = GitAccess(git_repo.root)
    base = access.resolve_commit("origin/main")
    head = access.resolve_commit("HEAD")
    changes = access.diff_changes(base, head)

    assert [change.path for change in changes] == ["feature-only.py"]


def test_diff_changes_ignores_deleted_files(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("old.py", "x = 1\n")
    _commit(git_repo, "add old")
    git_repo.git("update-ref", "refs/remotes/origin/main", "feature")
    git_repo.git("checkout", "-q", "-b", "delete", "feature")
    git_repo.git("rm", "-q", "old.py")
    _commit(git_repo, "delete old")

    access = GitAccess(git_repo.root)
    base = access.resolve_commit("feature")
    head = access.resolve_commit("HEAD")
    assert access.diff_changes(base, head) == []


def test_diff_changes_refuses_a_missing_merge_base(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("feature.py", "x = 2\n")
    _commit(git_repo, "feature")
    git_repo.git("checkout", "-q", "--orphan", "orphan")
    git_repo.git("rm", "-rf", ".")
    git_repo.write("orphan.py", "y = 3\n")
    _commit(git_repo, "orphan")

    access = GitAccess(git_repo.root)
    base = access.resolve_commit("feature")
    head = access.resolve_commit("HEAD")
    with pytest.raises(ToolFailure):
        access.diff_changes(base, head)


# --- verdict CLI -----------------------------------------------------------


def test_scan_diff_detects_a_secret_added_on_the_branch(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("new.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "feature")

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_FINDINGS
    assert "new.py:1" in result.stdout
    assert FAKE_AWS_KEY not in result.stdout
    assert FAKE_AWS_KEY not in result.stderr


@pytest.mark.parametrize("delete_file", [False, True])
def test_scan_diff_reports_a_secret_from_an_intermediate_commit(
    git_repo: GitRepo, delete_file: bool
) -> None:
    _base_and_feature(git_repo)
    git_repo.write("fixture.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "add fixture")
    introduced = git_repo.git_output("rev-parse", "HEAD").strip()
    if delete_file:
        git_repo.git("rm", "--", "fixture.py")
    else:
        git_repo.write("fixture.py", "x = 2\n")
    _commit(git_repo, "clean fixture")

    args = ("scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root))
    result = _run(*args, "--json")
    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert document["schema"] == JSON_SCHEMA
    assert document["count"] == len(document["findings"]) == 1
    assert document["findings"][0]["file"] == "fixture.py"
    assert document["finding_commits"] == [introduced]
    assert FAKE_AWS_KEY not in result.stdout + result.stderr
    assert f"commit={introduced}" in _run(*args).stdout


def test_scan_diff_follows_a_merged_branch_and_scans_merge_changes(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.git("checkout", "-q", "-b", "side")
    git_repo.write("side.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "add side fixture")
    side_commit = git_repo.git_output("rev-parse", "HEAD").strip()
    git_repo.git("rm", "--", "side.py")
    _commit(git_repo, "clean side fixture")
    git_repo.git("checkout", "-q", "feature")
    git_repo.git("merge", "--no-ff", "--no-commit", "side")
    git_repo.write("merge.py", f'x = 2\nAWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "merge side")
    merge_commit = git_repo.git_output("rev-parse", "HEAD").strip()

    result = _run("scan", "--ci", "--diff", "origin/main", "--json", str(git_repo.root))
    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert [finding["file"] for finding in document["findings"]] == ["merge.py", "side.py"]
    assert document["finding_commits"] == [merge_commit, side_commit]


def test_scan_diff_does_not_report_a_blob_inherited_from_the_target(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("feature.py", "x = 2\n")
    _commit(git_repo, "feature change")
    git_repo.git("checkout", "-q", "main")
    git_repo.write("target.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "target change")
    git_repo.git("update-ref", "refs/remotes/origin/main", "main")
    git_repo.git("checkout", "-q", "feature")
    git_repo.git("merge", "--no-ff", "--no-edit", "main")

    result = _run("scan", "--ci", "--diff", "origin/main", "--json", str(git_repo.root))
    assert result.exit_code == EXIT_CLEAN
    assert json.loads(result.stdout)["findings"] == []


def test_scan_diff_scans_a_root_commit_in_the_range(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.git("checkout", "-q", "--orphan", "new-history")
    git_repo.git("rm", "-rf", "--", ".")
    git_repo.write("root.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "root commit")

    result = _run("scan", "--ci", "--diff", "origin/main", str(git_repo.root))
    assert result.exit_code == EXIT_FINDINGS
    assert "root.py:1" in result.stdout


def test_scan_diff_reads_each_blob_once_across_commits_and_paths(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    _base_and_feature(git_repo)
    content = "# example\n" * 8000
    git_repo.write("first.py", content)
    _commit(git_repo, "first copy")
    git_repo.write("second.py", content)
    _commit(git_repo, "second copy")
    original = GitAccess.blob_bytes
    read = []

    def track(self: GitAccess, blob: str, *, timeout: float) -> bytes:
        read.append(blob)
        return original(self, blob, timeout=timeout)

    monkeypatch.setattr(GitAccess, "blob_bytes", track)
    result = _run("scan", "--ci", "--diff", "origin/main", str(git_repo.root))
    assert result.exit_code == EXIT_CLEAN
    assert len(read) == 1


def test_scan_diff_preserves_external_allowlist_path_scope(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    content = f'AWS = "{FAKE_AWS_KEY}"\n'
    git_repo.write("fixture.py", content)
    _commit(git_repo, "allowlisted path")
    git_repo.write("app.py", content)
    _commit(git_repo, "copy outside allowlist")
    config = git_repo.root.parent / "team.toml"
    config.write_text(
        '[allowlist]\nversion = "1"\n[[allowlist.rules]]\nname = "fixture"\n'
        'description = "synthetic example"\n'
        f'exact_keywords = ["{FAKE_AWS_KEY}"]\npaths = ["fixture.py"]\n',
        encoding="utf-8",
    )

    args = ("scan", "--ci", "--diff", "origin/main", "--config", str(config), "--json")
    result = _run(*args, str(git_repo.root))
    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert document["count"] == document["ignored_count"] == 1
    assert document["findings"][0]["file"] == "app.py"
    assert document["traces"][0]["file"] == "fixture.py"


@pytest.mark.parametrize("rename", [False, True])
def test_scan_diff_reports_a_copied_or_renamed_secret_at_each_path(
    git_repo: GitRepo, rename: bool
) -> None:
    _base_and_feature(git_repo)
    content = f'AWS = "{FAKE_AWS_KEY}"\n'
    git_repo.write("first.py", content)
    _commit(git_repo, "first path")
    first = git_repo.git_output("rev-parse", "HEAD").strip()
    if rename:
        git_repo.git("mv", "first.py", "second.py")
    else:
        git_repo.write("second.py", content)
    _commit(git_repo, "second path")
    second = git_repo.git_output("rev-parse", "HEAD").strip()

    result = _run("scan", "--ci", "--diff", "origin/main", "--json", str(git_repo.root))
    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert [finding["file"] for finding in document["findings"]] == ["first.py", "second.py"]
    assert document["finding_commits"] == [first, second]
    assert "1 fichier(s) analysé(s)" in result.stderr


def test_scan_diff_reports_sha256_commits() -> None:
    repo = GitRepo("heimdall-diff-sha256-", object_format="sha256")
    try:
        _base_and_feature(repo)
        repo.write("fixture.py", f'AWS = "{FAKE_AWS_KEY}"\n')
        _commit(repo, "fixture")
        sha = repo.git_output("rev-parse", "HEAD").strip()
        result = _run("scan", "--ci", "--diff", "origin/main", "--json", str(repo.root))
        assert result.exit_code == EXIT_FINDINGS
        assert len(sha) == 64
        assert json.loads(result.stdout)["finding_commits"] == [sha]
    finally:
        repo.close()


def test_scan_diff_clean_branch_exits_zero(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("new.py", "x = 2\n")
    _commit(git_repo, "feature")

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_CLEAN
    assert "Aucun secret détecté" in result.stdout
    assert "1 fichier(s) analysé(s)" in result.stderr


def test_scan_diff_empty_range_reports_zero_files(git_repo: GitRepo) -> None:
    """``--diff HEAD`` est une plage vide : le résumé CI doit le rendre visible."""
    _base_and_feature(git_repo)

    result = _run(
        "scan", "--ci", "--diff", "HEAD", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_CLEAN
    assert "0 fichier(s) analysé(s)" in result.stderr


def test_scan_diff_ignores_a_secret_outside_the_diff(git_repo: GitRepo) -> None:
    """Le secret est dans la base, pas dans les changements de la branche."""
    _base_and_feature(git_repo)
    git_repo.write("unchanged.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "base secret")
    git_repo.git("update-ref", "refs/remotes/origin/main", "feature")
    git_repo.git("checkout", "-q", "-b", "clean", "feature")
    git_repo.write("clean.py", "x = 2\n")
    _commit(git_repo, "clean feature")

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_CLEAN


def test_scan_diff_ignores_a_secret_deleted_on_the_branch(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("old.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "base secret")
    git_repo.git("update-ref", "refs/remotes/origin/main", "feature")
    git_repo.git("checkout", "-q", "-b", "delete", "feature")
    git_repo.git("rm", "-q", "old.py")
    _commit(git_repo, "delete secret")

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_CLEAN


def test_scan_diff_scans_the_whole_modified_blob(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("config.py", "x = 1\n")
    _commit(git_repo, "base config")
    git_repo.git("update-ref", "refs/remotes/origin/main", "feature")
    git_repo.git("checkout", "-q", "-b", "modify", "feature")
    git_repo.write("config.py", f'x = 1\nAWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "modify config")

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )

    assert result.exit_code == EXIT_FINDINGS
    assert "config.py:2" in result.stdout


def test_scan_diff_requires_ci(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    result = _run("scan", "--diff", "origin/main", str(git_repo.root))
    assert result.exit_code == EXIT_ERROR
    assert "--diff exige --ci" in result.stderr


def test_scan_diff_and_staged_are_mutually_exclusive(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    result = _run(
        "scan", "--ci", "--staged", "--diff", "origin/main", str(git_repo.root)
    )
    assert result.exit_code == EXIT_ERROR
    assert "--diff et --staged" in result.stderr


def test_scan_diff_missing_ref_exits_two(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    result = _run(
        "scan", "--ci", "--diff", "absente", "--no-allowlist", str(git_repo.root)
    )
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE


def test_scan_diff_json_contract(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("new.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "feature")

    result = _run(
        "scan",
        "--ci",
        "--json",
        "--diff",
        "origin/main",
        "--no-allowlist",
        str(git_repo.root),
    )

    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert document["schema"] == JSON_SCHEMA
    assert document["scope"] == "diff"
    assert document["count"] == 1
    assert document["findings"][0]["file"] == "new.py"
    assert FAKE_AWS_KEY not in result.stdout
    assert FAKE_AWS_KEY not in result.stderr


def test_scan_diff_refuses_a_repo_config_in_ci(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write("heimdall.toml", '[allowlist]\nversion = "1"\n')
    _commit(git_repo, "config")
    git_repo.write("new.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "feature")

    result = _run("scan", "--ci", "--diff", "origin/main", str(git_repo.root))
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )
    assert result.exit_code == EXIT_FINDINGS


def test_scan_diff_accepts_an_external_config(
    git_repo: GitRepo, tmp_path: Path
) -> None:
    """Un ``--config`` hors dépôt reste autorisé en ``--ci --diff``."""
    _base_and_feature(git_repo)
    git_repo.write("new.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    _commit(git_repo, "feature")
    external = tmp_path / "allowlist.toml"
    external.write_text('[allowlist]\nversion = "1"\n', encoding="utf-8")

    result = _run(
        "scan",
        "--ci",
        "--diff",
        "origin/main",
        "--config",
        str(external),
        "--json",
        str(git_repo.root),
    )

    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert document["scope"] == "diff"
    assert document["config_hash"] is not None


@pytest.mark.parametrize(
    "options",
    [{"max_file_bytes": 1024}, {"skipped_files": []}],
)
def test_collect_diff_rejects_tree_options(
    git_repo: GitRepo, options: dict[str, object]
) -> None:
    """Le contrat API refuse les options d'arbre avec ``diff``."""
    _base_and_feature(git_repo)
    with pytest.raises(ScanError):
        collect(
            git_repo.root,
            staged=False,
            diff="origin/main",
            ci=True,
            **options,
        )


def test_collect_diff_rejects_staged_and_non_ci(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    with pytest.raises(ScanError):
        collect(git_repo.root, staged=True, diff="origin/main", ci=True)
    with pytest.raises(ScanError):
        collect(git_repo.root, staged=False, diff="origin/main", ci=False)
    with pytest.raises(ScanError):
        collect(git_repo.root, staged=False, diff="", ci=True)


def test_scan_diff_shallow_clone_exits_two(git_repo: GitRepo, tmp_path: Path) -> None:
    """Un clone superficiel est refusé même lorsque les deux refs sont disponibles."""
    _base_and_feature(git_repo)
    git_repo.write("feature.py", "x = 2\n")
    _commit(git_repo, "feature")
    git_repo.git("checkout", "-q", "main")
    git_repo.write("main.py", "y = 3\n")
    _commit(git_repo, "main advance")
    git_repo.git("checkout", "-q", "feature")

    assert GIT is not None
    clone = tmp_path / "shallow"
    completed = subprocess.run(  # noqa: S603 - argv figé, aucun shell
        [
            GIT,
            "clone",
            "--depth",
            "1",
            "--no-single-branch",
            f"file://{git_repo.root}",
            str(clone),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(clone)
    )
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE
    for ref in ("origin/main", "HEAD"):
        assert GitAccess(clone).resolve_commit(ref)
    assert _run("scan", "--ci", "--diff", "HEAD", str(clone)).exit_code == EXIT_ERROR


def test_scan_diff_refuses_head_moved_mid_scan(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    _base_and_feature(git_repo)
    git_repo.write("new.py", "x = 2\n")
    _commit(git_repo, "feature")

    original = GitAccess.resolve_commit
    calls = {"head": 0}

    def changing(self: GitAccess, ref: str, **options: object) -> str:
        sha = original(self, ref, **options)  # type: ignore[arg-type]
        if ref == "HEAD":
            calls["head"] += 1
            if calls["head"] == 2:
                return "0" * 40
        return sha

    monkeypatch.setattr(GitAccess, "resolve_commit", changing)

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE


def test_scan_diff_refuses_a_binary_blob(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    git_repo.write_bytes("image.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
    _commit(git_repo, "binary")

    result = _run(
        "scan", "--strict", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE


def test_scan_diff_refuses_too_many_files(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    _base_and_feature(git_repo)
    git_repo.write("one.py", "x = 1\n")
    git_repo.write("two.py", "y = 2\n")
    _commit(git_repo, "two files")
    monkeypatch.setattr(scan_module, "MAX_STAGED_FILES", 1)

    result = _run(
        "scan", "--ci", "--diff", "origin/main", "--no-allowlist", str(git_repo.root)
    )
    assert result.exit_code == EXIT_ERROR
    assert result.stderr.strip() == SCAN_ERROR_MESSAGE


@pytest.mark.parametrize("limit", ["MAX_DIFF_COMMITS", "MAX_DIFF_CHANGES"])
def test_scan_diff_refuses_truncated_history(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    _base_and_feature(git_repo)
    for name in ("first.py", "second.py"):
        git_repo.write(name, "x = 2\n")
        _commit(git_repo, f"add {name}")
    monkeypatch.setattr(scan_module, limit, 1)

    result = _run("scan", "--ci", "--diff", "origin/main", str(git_repo.root))
    assert result.exit_code == EXIT_ERROR


def test_git_access_refuses_commit_1001(git_repo: GitRepo) -> None:
    _base_and_feature(git_repo)
    assert GIT is not None
    base = git_repo.git_output("rev-parse", "HEAD").strip()
    parent = base
    commands = []
    for index in range(1, 1002):
        commands.append(
            f"commit refs/heads/generated\nmark :{index}\n"
            "committer Test <test@example.invalid> 1700000000 +0000\n"
            f"data 1\nx\nfrom {parent}\n\n"
        )
        parent = f":{index}"
    commands.append("reset refs/heads/at-limit\nfrom :1000\n\n")
    imported = subprocess.run(  # noqa: S603 - argv figé, aucun shell
        [GIT, "-C", str(git_repo.root), "fast-import", "--quiet"],
        input="".join(commands).encode("ascii"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert imported.returncode == 0, imported.stderr.decode("utf-8", errors="replace")
    access = GitAccess(git_repo.root)
    limit = scan_module.MAX_DIFF_COMMITS
    head = access.resolve_commit("at-limit")
    assert len(access.commits_in_range(base, head, max_commits=limit)) == limit
    with pytest.raises(ToolFailure):
        access.commits_in_range(base, access.resolve_commit("generated"), max_commits=limit)


@pytest.mark.parametrize("max_changes", [1, 2], ids=["over-budget", "no-candidates"])
def test_diff_blobs_checks_the_budget_and_stops_when_merge_candidates_are_exhausted(
    monkeypatch: pytest.MonkeyPatch, max_changes: int
) -> None:
    access = Mock(spec=GitAccess)
    access.commit_changes.side_effect = [
        [StagedChange("first.py", "a" * 40)],
        [StagedChange("second.py", "b" * 40)],
    ]
    monkeypatch.setattr(scan_module, "MAX_DIFF_CHANGES", max_changes)
    parents = ("1" * 40, "2" * 40, "3" * 40)
    commits = [("4" * 40, parents)]
    deadline = time.monotonic() + 10

    if max_changes == 1:
        with pytest.raises(ScanError):
            scan_module._diff_blobs(access, commits, deadline)
    else:
        assert scan_module._diff_blobs(access, commits, deadline) == {}
    assert [call.args[1] for call in access.commit_changes.call_args_list] == list(parents[:2])


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize(
    ("reason", "tolerant_exit"), [("too_large", EXIT_ERROR), ("binary", EXIT_FINDINGS)]
)
def test_scan_diff_reports_content_exclusions(
    git_repo: GitRepo,
    monkeypatch: pytest.MonkeyPatch,
    reason: str,
    tolerant_exit: int,
    strict: bool,
) -> None:
    _base_and_feature(git_repo)
    git_repo.write("fixture.py", f'AWS = "{FAKE_AWS_KEY}"\n')
    if reason == "too_large":
        git_repo.write("excluded.dat", "# example\n" * 10)
        monkeypatch.setattr(scan_module, "MAX_FILE_BYTES", 64)
    else:
        git_repo.write_bytes("excluded.dat", b"\x00")
    _commit(git_repo, "fixtures")

    args = ("scan", "--ci", "--diff", "origin/main", "--json", str(git_repo.root))
    result = _run(*args, "--strict") if strict else _run(*args)
    assert result.exit_code == (EXIT_ERROR if strict else tolerant_exit)
    if strict:
        assert not result.stdout
        return
    document = json.loads(result.stdout)
    assert not document["complete"]
    assert document["count"] == 1
    assert document["skipped"] == [{"file": "excluded.dat", "reason": reason, "line": None}]


def test_public_digest_diff_warns_without_leaking(git_repo: GitRepo) -> None:
    """#298 : le mode --ci --diff conserve le finding et aide sur stderr."""
    _base_and_feature(git_repo)
    candidate = hashlib.sha256(b"heimdall-298-diff-digest").hexdigest()
    git_repo.write(
        "docker-compose.yml",
        f"image: python:3.12-slim@sha256:{candidate}\n",
    )
    _commit(git_repo, "add synthetic public digest")

    result = _run(
        "scan",
        "--ci",
        "--diff",
        "origin/main",
        "--no-allowlist",
        "--json",
        str(git_repo.root),
    )
    assert result.exit_code == EXIT_FINDINGS
    document = json.loads(result.stdout)
    assert document["scope"] == "diff"
    assert document["count"] == 1
    assert len(document["finding_commits"]) == 1
    assert "WARN" in result.stderr
    assert "digest Docker @sha256" in result.stderr
    assert "exact_keywords" in result.stderr
    assert candidate not in result.stdout + result.stderr
