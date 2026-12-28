"""Analyse par processus (#330) : même résultat, mêmes bornes, mêmes refus."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from heimdall.cli.main import app
from heimdall.cli.scan import collect
from heimdall.scanner import detect, parallel
from heimdall.scanner.allowlist import Allowlist, AllowlistRule
from heimdall.scanner.detect import Scanner
from heimdall.scanner.errors import ScanError
from heimdall.scanner.hashing import SnippetHasher

ROOT = Path(__file__).resolve().parents[1]
KEY = b"K" * 32
SYNTHETIC = "AKIAIOSFODNN7EXAMPLE"
DIGEST = "FROM python@sha256:" + "0123456789abcdef" * 4
METHODS = ["fork", "spawn"] if sys.platform == "linux" else ["spawn"]


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """Petit arbre varié, analysé en parallèle dès le premier fichier."""
    root = tmp_path / "depot"
    for number in range(12):
        folder = root / f"d{number % 3}"
        folder.mkdir(parents=True, exist_ok=True)
        secret = f"AKIA{number:02d}SFODNN7EXAMPLE"
        lines = [f'aws = "{secret}"'] if number % 2 else ["x = 1"]
        (folder / f"f{number}.py").write_text("\n".join(lines * (number + 1)) + "\n")
    (root / "image.bin").write_bytes(b"\0\1\2" + SYNTHETIC.encode() + b"\0")
    (root / "Dockerfile").write_text(DIGEST + "\n")
    (root / "long.txt").write_text("A" * 6000 + "\n")
    monkeypatch.setattr(detect, "FORK_THRESHOLD", 1)
    monkeypatch.setattr(detect, "SPAWN_THRESHOLD", 1)
    return root


def _scan(root: Path, jobs: int, **options):
    scanner = Scanner(root, hasher=SnippetHasher(key=KEY), strict=False, jobs=jobs, **options)
    findings = scanner.scan()
    return (
        findings, scanner.traces, scanner.public_digest_warnings, scanner.skipped,
        scanner.files_scanned,
    )


@pytest.mark.parametrize("method", METHODS)
def test_result_does_not_depend_on_the_number_of_jobs(tree, monkeypatch, method):
    ignored = AllowlistRule(
        name="exemple", description="test", exact_keywords=("AKIA01SFODNN7EXAMPLE",)
    )
    allowlist = Allowlist([ignored])
    monkeypatch.setattr(detect, "start_method", lambda: method)
    alone = _scan(tree, 1, allowlist=allowlist)
    assert alone[0] and alone[1] and alone[2] and alone[3]
    for jobs in (2, 3):
        assert _scan(tree, jobs, allowlist=allowlist) == alone


def test_small_tree_starts_no_process(tree, monkeypatch):
    monkeypatch.setattr(detect, "FORK_THRESHOLD", 10**9)
    monkeypatch.setattr(detect, "SPAWN_THRESHOLD", 10**9)
    monkeypatch.setattr(detect, "ordered_pool", lambda *_, **__: pytest.fail("processus lancé"))
    assert _scan(tree, 4)[0]


@pytest.mark.parametrize("bound", [{"max_files": 5}, {"max_bytes": 300}, {"max_findings": 3}])
def test_global_limits_still_refuse(tree, bound):
    for jobs in (1, 3):
        with pytest.raises(ScanError):
            _scan(tree, jobs, **bound)


def test_expired_deadline_is_refused_in_workers(tree):
    scanner = Scanner(tree, hasher=SnippetHasher(key=KEY), strict=False, jobs=2)
    with pytest.raises(ScanError):
        scanner.scan(deadline=time.monotonic() - 1)


def _factory(kind):
    def task(value):
        if kind == "dead":
            os.kill(os.getpid(), signal.SIGKILL)
        if kind == "frozen":
            os.kill(os.getpid(), signal.SIGSTOP)
        if kind == "panic":
            raise RuntimeError("valeur-secrete")
        if kind == "refuse":
            raise ScanError("refus")
        if kind == "slow":
            time.sleep(0.2 if value == 0 else 0)
        return value * 2

    return task


@pytest.mark.skipif("fork" not in METHODS, reason="fonctions locales au test")
@pytest.mark.parametrize("kind", ["dead", "panic", "refuse"])
def test_lost_worker_is_an_error_never_a_clean_file(kind):
    with pytest.raises(ScanError) as caught, parallel.ordered_pool(
        2, "fork", _factory, kind
    ) as pool:
        for number in range(3):
            list(pool.submit(number, number))
        list(pool.drain())
    assert "valeur-secrete" not in str(caught.value)
    assert caught.value.__cause__ is None


@pytest.mark.skipif("fork" not in METHODS, reason="fonctions locales au test")
def test_frozen_worker_does_not_outlive_the_deadline():
    """Un processus figé (`SIGSTOP`) ne contrôle plus son propre délai."""
    start = time.monotonic()
    with pytest.raises(ScanError), parallel.ordered_pool(
        2, "fork", _factory, "frozen", deadline=start + 0.5
    ) as pool:
        list(pool.submit(0, 0))
        processes = list(pool._pool._processes.values())
        list(pool.drain())
    assert 0.4 < time.monotonic() - start < 10
    assert processes
    assert not any(process.is_alive() for process in processes)


@pytest.mark.skipif("fork" not in METHODS, reason="fonctions locales au test")
@pytest.mark.parametrize("error", [ValueError, ProcessLookupError])
def test_one_closed_worker_does_not_save_the_others(monkeypatch, error):
    with pytest.raises(RuntimeError, match="arrêt"), parallel.ordered_pool(
        3, "fork", _factory, "slow"
    ) as pool:
        for number in range(6):
            list(pool.submit(number, number))
        list(pool.drain())
        processes = list(pool._pool._processes.values())
        kill, killed = type(processes[0]).kill, []

        def refuse_first(process):
            killed.append(process)
            kill(process)
            if len(killed) == 1:
                raise error

        monkeypatch.setattr(type(processes[0]), "kill", refuse_first)
        raise RuntimeError("arrêt")
    assert killed == processes


def test_import_protection_lasts_until_the_last_scan(monkeypatch):
    for before in (None, "0"):
        if before is None:
            monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
        else:
            monkeypatch.setenv("PYTHONSAFEPATH", before)
        first, second = parallel._safe_imports(), parallel._safe_imports()
        first.__enter__()
        second.__enter__()
        first.__exit__(None, None, None)
        assert os.environ["PYTHONSAFEPATH"] == "1"
        second.__exit__(None, None, None)
        assert os.environ.get("PYTHONSAFEPATH") == before


@pytest.mark.skipif("fork" not in METHODS, reason="fonctions locales au test")
def test_results_come_back_in_order_with_a_bounded_queue():
    seen = []
    with parallel.ordered_pool(2, "fork", _factory, "slow") as pool:
        for number in range(60):
            seen.extend(pool.submit(number, number))
            assert len(pool._waiting) <= pool._limit
        seen.extend(pool.drain())
    assert seen == [(number, number * 2) for number in range(60)]


@pytest.mark.parametrize("method", METHODS)
def test_workers_import_nothing_from_the_scanned_repository(tree, method):
    """`python -c` met le dossier courant en tête des imports : il est scanné."""
    for name in ("multiprocessing", "concurrent", "json", "heimdall", "hmac", "re"):
        (tree / f"{name}.py").write_text(
            f"import pathlib; pathlib.Path({str(tree)!r}, 'PIEGE').write_text('x')\n"
        )
    script = tree.parent / "lance.py"
    script.write_text(
        "import sys\n"
        "from heimdall.scanner import detect\n"
        "from heimdall.scanner.hashing import SnippetHasher\n"
        "if __name__ == '__main__':\n"
        "    detect.FORK_THRESHOLD = detect.SPAWN_THRESHOLD = 1\n"
        f"    detect.start_method = lambda: {method!r}\n"
        "    scanner = detect.Scanner('.', hasher=SnippetHasher(key=b'K' * 32),\n"
        "        strict=False, jobs=2)\n"
        "    print(len(scanner.scan()))\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(script)], cwd=tree, capture_output=True, text=True, check=False,
        env={"PATH": os.defpath, "PYTHONPATH": str(ROOT)},
    )
    assert result.returncode == 0, result.stderr
    assert int(result.stdout) > 0
    assert not (tree / "PIEGE").exists()
    assert "PYTHONSAFEPATH" not in os.environ


@pytest.mark.skipif("fork" not in METHODS, reason="/proc requis")
def test_workers_stop_when_the_parent_is_killed(tmp_path):
    script = tmp_path / "parent.py"
    script.write_text(
        "import os, signal, time\n"
        "from heimdall.scanner import parallel\n"
        "def factory():\n"
        "    return lambda: os.getpid()\n"
        "with parallel.ordered_pool(3, 'fork', factory) as pool:\n"
        "    for i in range(9):\n"
        "        list(pool.submit(i))\n"
        "    list(pool.drain())\n"
        "    print(*[p.pid for p in pool._pool._processes.values()], flush=True)\n"
        "    os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(script)], capture_output=True, text=True, check=False,
        env={"PATH": os.defpath, "PYTHONPATH": str(ROOT)}, timeout=60,
    )
    pids = [int(pid) for pid in result.stdout.split()]
    assert len(pids) == 3

    def alive(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except OSError:
            return False
        return state.rpartition(")")[2].split()[0] != "Z"

    limit = time.monotonic() + 20
    while any(map(alive, pids)) and time.monotonic() < limit:
        time.sleep(0.05)
    assert not any(map(alive, pids))


def test_key_is_neither_in_arguments_nor_environment(tree, monkeypatch):
    """La clé HMAC passe en mémoire (`fork`) ou par un tube (`spawn`)."""
    seen = []
    original = detect.ordered_pool

    def spy(*arguments, **options):
        seen.append(dict(os.environ))
        return original(*arguments, **options)

    monkeypatch.setattr(detect, "ordered_pool", spy)
    assert _scan(tree, 2)[0]
    assert seen
    assert not any("KKKK" in value for env in seen for value in env.values())


def test_start_method_avoids_fork_with_threads(monkeypatch):
    monkeypatch.setattr(parallel.sys, "platform", "linux")
    monkeypatch.setattr(threading, "active_count", lambda: 1)
    assert parallel.start_method() == "fork"
    monkeypatch.setattr(threading, "active_count", lambda: 2)
    assert parallel.start_method() == "spawn"
    monkeypatch.setattr(parallel.sys, "platform", "darwin")
    monkeypatch.setattr(threading, "active_count", lambda: 1)
    assert parallel.start_method() == "spawn"


@pytest.mark.parametrize(
    ("quota", "expected"),
    [("max 100000", 8), ("200000 100000", 2), ("50000 100000", 1), ("n'importe", 8), (None, 8)],
)
def test_container_quota_bounds_the_default(tmp_path, monkeypatch, quota, expected):
    path = tmp_path / "cpu.max"
    if quota is not None:
        path.write_text(quota)
    monkeypatch.setattr(os, "sched_getaffinity", lambda _pid: set(range(8)), raising=False)
    assert parallel.available_cpus(path) == expected


@pytest.mark.parametrize(("cpus", "jobs"), [(1, 1), (2, 1), (4, 2), (8, 4), (64, 4)])
def test_default_uses_half_of_the_cores_up_to_four(monkeypatch, cpus, jobs):
    monkeypatch.setattr(parallel, "available_cpus", lambda: cpus)
    assert parallel.default_jobs() == jobs


@pytest.mark.parametrize("jobs", [0, -1, 17, True, "2", 1.5])
def test_invalid_jobs_are_refused(tmp_path, jobs):
    with pytest.raises(ValueError, match="nombre de processus invalide"):
        Scanner(tmp_path, jobs=jobs)
    with pytest.raises(ScanError, match="nombre de processus invalide"):
        collect(tmp_path, staged=False, jobs=jobs)


@pytest.mark.parametrize(("value", "code"), [("0", 2), ("17", 2), ("x", 2), ("2", 1)])
def test_cli_option(tree, value, code, monkeypatch):
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY", "01" * 32)
    subprocess.run(["git", "init", "-q", str(tree)], check=True)  # noqa: S603, S607
    assert CliRunner().invoke(app, ["scan", str(tree), "--jobs", value]).exit_code == code
