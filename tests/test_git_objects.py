"""Lecteur d'objets Git persistant (#329) et cache des arbres (#332)."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator

import pytest
from support.git_repo import GitRepo

from heimdall.cli import history, history_trees
from heimdall.cli.history_trees import TreeWalker
from heimdall.cli.scan import collect
from heimdall.mcp import git_objects
from heimdall.mcp.errors import ToolFailure
from heimdall.mcp.git_objects import ObjectReader
from heimdall.mcp.gitdiff import MAX_FILE_BYTES, GitAccess
from heimdall.scanner.allowlist import Allowlist
from heimdall.scanner.errors import ScanError

SYNTHETIC = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture
def repo(monkeypatch: pytest.MonkeyPatch) -> Iterator[GitRepo]:
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY", "01" * 32)
    instance = GitRepo("heimdall-objects-")
    try:
        yield instance
    finally:
        instance.close()


def _blob(repo: GitRepo, name: str, data: bytes) -> str:
    repo.write_bytes(name, data)
    return repo.git_output("hash-object", "-w", name).strip()


def _reader(access: GitAccess) -> ObjectReader:
    assert access._reader is not None
    return access._reader


def test_reader_returns_the_same_bytes_as_one_process_per_object(repo: GitRepo) -> None:
    contents = [b"", b"x", b"a\nb\n", b"\0\xff\n\n" * 50, b"sans fin", b"z" * MAX_FILE_BYTES]
    blobs = [_blob(repo, f"f{i}", data) for i, data in enumerate(contents)]
    access = GitAccess(repo.root)
    alone = [(access.blob_size(oid), access.blob_bytes(oid)) for oid in blobs]
    assert [data for _size, data in alone] == contents
    with access.object_reader():
        assert [(access.blob_size(oid), access.blob_bytes(oid)) for oid in blobs] == alone
        assert [access.blob_bytes(oid) for oid in reversed(blobs)] == contents[::-1]
    assert access._reader is None


def test_one_process_serves_every_object(repo: GitRepo, monkeypatch) -> None:
    started = []
    original = subprocess.Popen

    def count(args, **kwargs):
        started.append(args)
        return original(args, **kwargs)

    blobs = [_blob(repo, f"f{i}", str(i).encode()) for i in range(20)]
    access = GitAccess(repo.root)
    monkeypatch.setattr(git_objects.subprocess, "Popen", count)
    with access.object_reader(), access.object_reader():
        for oid in blobs:
            access.blob_size(oid)
            access.blob_bytes(oid)
    assert len(started) == 1
    assert started[0][-3:] == ["--no-replace-objects", "cat-file", "--batch"]


def test_oversized_blob_is_sized_but_never_loaded(repo: GitRepo) -> None:
    """Un contenu non voulu est écarté, et l'objet suivant reste lisible."""
    small = _blob(repo, "small", b"ok")
    for size in (5000, MAX_FILE_BYTES + 1, 3 * MAX_FILE_BYTES):
        large = _blob(repo, "large", b"y" * size)
        access = GitAccess(repo.root)
        with access.object_reader():
            assert access.blob_size(large) == size
            assert access.blob_bytes(small) == b"ok"
            if size > MAX_FILE_BYTES:
                with pytest.raises(ToolFailure):
                    access.blob_bytes(large)
                assert _reader(access)._process is None


@pytest.mark.parametrize("bad", ["f" * 40, "tree"])
def test_missing_object_and_wrong_type_are_refused(repo: GitRepo, bad: str) -> None:
    repo.write("a", "a")
    repo.commit_all("a")
    oid = repo.git_output("rev-parse", "HEAD^{tree}").strip() if bad == "tree" else bad
    access = GitAccess(repo.root)
    with access.object_reader():
        with pytest.raises(ToolFailure):
            access.blob_size(oid)
        assert _reader(access)._process is None


@pytest.mark.parametrize("value", ["--help", "HEAD", "a" * 39, "a" * 40 + "\n", "a" * 40 + " x"])
def test_only_object_names_are_written_to_git(repo: GitRepo, value: str) -> None:
    access = GitAccess(repo.root)
    with access.object_reader():
        with pytest.raises(ToolFailure):
            access.blob_bytes(value)
        assert _reader(access)._process is None


def test_killed_process_is_a_failure_not_an_empty_file(repo: GitRepo) -> None:
    oid = _blob(repo, "a", b"contenu")
    access = GitAccess(repo.root)
    with access.object_reader():
        access.blob_size(oid)
        process = _reader(access)._process
        process.kill()
        process.wait()
        with pytest.raises(ToolFailure):
            access.blob_bytes(_blob(repo, "b", b"autre"))


@pytest.mark.parametrize("reply", [b"", b"zz\n", b"a" * 40 + b" blob 5", b"b" * 40 + b" blob 5\n"])
def test_truncated_or_shifted_answer_is_refused(repo: GitRepo, monkeypatch, reply) -> None:
    access = GitAccess(repo.root)
    monkeypatch.setattr(ObjectReader, "_exchange", lambda *_args: reply)
    with access.object_reader(), pytest.raises(ToolFailure):
        access.blob_size("a" * 40)


def test_short_content_is_refused(repo: GitRepo, monkeypatch) -> None:
    replies = iter([b"a" * 40 + b" blob 5\n", b"abc"])
    monkeypatch.setattr(ObjectReader, "_exchange", lambda *_args: next(replies))
    access = GitAccess(repo.root)
    with access.object_reader(), pytest.raises(ToolFailure):
        access.blob_bytes("a" * 40)


@pytest.mark.parametrize(
    "value", ["", "HEAD", "a" * 39, "A" * 40, "a" * 40 + "\n", "a" * 40 + "\n" + "b" * 40, "é" * 40]
)
def test_reader_checks_names_by_itself(tmp_path, value: str) -> None:
    """Sans passer par ``gitdiff`` : refus avant même de lancer Git."""
    reader = ObjectReader("/bin/false", (), str(tmp_path), {})
    for call in (
        lambda: reader.size(value, "blob", timeout=1),
        lambda: reader.read(value, "blob", 10, timeout=1),
    ):
        with pytest.raises(ToolFailure):
            call()
    assert reader._process is None


@pytest.mark.parametrize("timeout", [0, -1.0])
def test_spent_deadline_is_refused_before_reading(repo: GitRepo, timeout: float) -> None:
    oid = _blob(repo, "a", b"un")
    access = GitAccess(repo.root)
    with access.object_reader():
        reader = _reader(access)
        with pytest.raises(ToolFailure):
            reader.size(oid, "blob", timeout=timeout)
        assert reader._process is None
        assert reader.size(oid, "blob", timeout=5) == 2
        with pytest.raises(ToolFailure):
            reader.read(oid, "blob", 10, timeout=timeout)
        assert reader._process is None


def test_short_discarded_content_is_refused(repo: GitRepo) -> None:
    """Un contenu écarté mais coupé décalerait la réponse suivante."""
    first, second = _blob(repo, "a", b"un"), _blob(repo, "b", b"deux")
    access = GitAccess(repo.root)
    with access.object_reader():
        reader = _reader(access)
        reader.size(first, "blob", timeout=5)
        assert reader._process is not None
        reader._process.kill()
        reader._pending = (first, "blob", 500)
        with pytest.raises(ToolFailure):
            reader.size(second, "blob", timeout=5)
        assert reader._process is None
        assert reader.read(second, "blob", 10, timeout=5) == b"deux"


def test_silent_git_is_killed_at_the_deadline(tmp_path) -> None:
    fake = tmp_path / "git"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(0o755)
    reader = ObjectReader(str(fake), (), str(tmp_path), {"PATH": "/usr/bin:/bin"})
    started = time.monotonic()
    with pytest.raises(ToolFailure):
        reader.size("a" * 40, "blob", timeout=0.2)
    assert time.monotonic() - started < 10
    assert reader._process is None


def test_missing_git_is_a_failure(tmp_path) -> None:
    reader = ObjectReader(str(tmp_path / "absent"), (), str(tmp_path), {})
    with pytest.raises(ToolFailure):
        reader.size("a" * 40, "blob", timeout=5)
    reader.close()


def test_replaced_object_cannot_hide_a_staged_secret(repo: GitRepo) -> None:
    """``git replace`` montre un autre contenu ; le commit, lui, porte le vrai."""
    repo.write("config.py", SYNTHETIC)
    repo.git("add", "-A")
    real = repo.git_output("rev-parse", ":config.py").strip()
    harmless = _blob(repo, "other", b"rien\n")
    repo.git("replace", real, harmless)
    access = GitAccess(repo.root)
    assert access.blob_bytes(real) == SYNTHETIC.encode()
    assert collect(repo.root, staged=True, allowlist=Allowlist.empty()).findings


def _tree(repo: GitRepo, commit: str) -> list[tuple[str, str]]:
    raw = repo.git_output("ls-tree", "-r", "--full-tree", commit)
    rows = [line.split("\t", 1) for line in raw.splitlines()]
    return [(path, head.split()[2]) for head, path in rows if head.split()[1] == "blob"]


def _walk(access: GitAccess, walker: TreeWalker, commit: str, *, mark: bool):
    found = []
    for item in walker.files(access.commit_tree(commit, max_bytes=1024 * 1024)):
        found.append(item)
        if mark:
            walker.mark()
    return found


def _nested(repo: GitRepo) -> list[str]:
    for path in ("a", "a.b/c", "a-b/x", "d/e/f/g", "d/e/h", "z", "d.txt", "é/ü"):
        repo.write(path, f"contenu {path}")
    repo.commit_all("un")
    repo.write("d/e/h", "autre")
    repo.commit_all("deux")
    repo.write("d/e/f/g", "autre")
    repo.write("neuf/x", "neuf")
    repo.commit_all("trois")
    return repo.git_output("rev-list", "HEAD").split()


def test_walker_gives_the_same_files_as_ls_tree(repo: GitRepo) -> None:
    commits = _nested(repo)
    repo.git("config", "core.quotepath", "false")
    access = GitAccess(repo.root)
    reads = []

    def read(oid: str) -> bytes:
        reads.append(oid)
        return access.tree_bytes(oid, max_bytes=1024 * 1024)

    with access.object_reader():
        walker = TreeWalker(read=read, check=lambda: None)
        for commit in commits * 2:
            assert _walk(access, walker, commit, mark=True) == _tree(repo, commit)
            assert walker.take_unseen() == 0
    assert len(reads) == len(set(reads))


def test_clean_folders_are_counted_without_being_walked_again(repo: GitRepo) -> None:
    commits = _nested(repo)
    repo.git("config", "core.quotepath", "false")
    access = GitAccess(repo.root)
    walker = TreeWalker(
        read=lambda oid: access.tree_bytes(oid, max_bytes=1024 * 1024), check=lambda: None
    )
    seen: set[tuple[str, str]] = set()
    for commit in commits * 2:
        expected = _tree(repo, commit)
        found = _walk(access, walker, commit, mark=False)
        assert len(found) + walker.take_unseen() == len(expected)
        seen.update(found)
        assert set(expected) <= seen
    assert _walk(access, walker, commits[0], mark=False) == []


def test_eviction_keeps_the_result(repo: GitRepo, monkeypatch) -> None:
    commits = _nested(repo)
    repo.git("config", "core.quotepath", "false")
    monkeypatch.setattr(history_trees, "MAX_CACHED_ENTRIES", 1)
    monkeypatch.setattr(history_trees, "MAX_CLEAN_FOLDERS", 1)
    access = GitAccess(repo.root)
    walker = TreeWalker(
        read=lambda oid: access.tree_bytes(oid, max_bytes=1024 * 1024), check=lambda: None
    )
    for commit in commits:
        assert _walk(access, walker, commit, mark=True) == _tree(repo, commit)


def test_nested_trees_are_bounded(monkeypatch) -> None:
    """Un arbre qui se contient (dépôt forgé) s'arrête, sans récursion Python."""
    walker = TreeWalker(read=lambda _oid: b"40000 a\0" + b"\xaa" * 20, check=lambda: None)
    with pytest.raises(ScanError):
        list(walker.files("aa" * 20))


def test_every_commit_of_a_secret_is_listed_through_unchanged_folders(repo: GitRepo) -> None:
    repo.write("conf/prod/settings.py", SYNTHETIC)
    repo.write("docs/a", "rien")
    repo.commit_all("un")
    for number in range(4):
        repo.write("docs/a", f"rien {number}")
        repo.commit_all(f"suite {number}")
    repo.git("mv", "conf", "renomme")
    repo.commit_all("renommage")
    report = history.collect_history(repo.root, ci=True)
    commits = {item.finding.file: len(item.commits) for item in report.findings}
    assert commits == {"conf/prod/settings.py": 5, "renomme/prod/settings.py": 1}
    assert report.entries_scanned == 12


def test_entry_limit_counts_skipped_folders(repo: GitRepo, monkeypatch) -> None:
    repo.write("d/a", "a")
    repo.write("d/b", "b")
    repo.commit_all("un")
    repo.write("c", "c")
    repo.commit_all("deux")
    monkeypatch.setattr(history, "MAX_ENTRIES", 5)
    assert history.collect_history(repo.root, ci=True).entries_scanned == 5
    monkeypatch.setattr(history, "MAX_ENTRIES", 4)
    with pytest.raises(ScanError, match="limite historique dépassée"):
        history.collect_history(repo.root, ci=True)


def test_commit_limit_is_checked_before_any_scan(repo: GitRepo, monkeypatch) -> None:
    for number in range(3):
        repo.write("a", str(number))
        repo.commit_all(str(number))
    monkeypatch.setattr(history, "MAX_COMMITS", 2)
    monkeypatch.setattr(history, "scan_commit_message", lambda *_: pytest.fail("scan lancé"))
    with pytest.raises(ScanError, match="limite historique dépassée"):
        history.collect_history(repo.root, ci=True)


def test_sha256_repository(tmp_path) -> None:
    root = tmp_path / "sha256"
    if subprocess.run(  # noqa: S603
        ["git", "init", "-q", "--object-format=sha256", str(root)],  # noqa: S607
        capture_output=True, check=False,
    ).returncode:
        pytest.skip("Git sans SHA-256")
    (root / "d").mkdir()
    (root / "d/config.py").write_text(SYNTHETIC)
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], check=True)  # noqa: S603
    subprocess.run([*git, "commit", "-qm", "x"], check=True)  # noqa: S603
    report = history.collect_history(root, ci=True)
    assert [item.finding.file for item in report.findings] == ["d/config.py"]
