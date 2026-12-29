"""Lance la suite de tests sur plusieurs processus, avec la couverture.

Un seul ``pytest`` n'occupe qu'un cœur, et beaucoup de tests attendent un serveur
ou Git. Les mêmes fichiers sont répartis en lots, chaque lot est un ``pytest``
séparé, puis les couvertures sont réunies dans ``.coverage``. En CI, la suite est
d'abord partagée entre plusieurs machines (``--part 1/3``).

    python scripts/ci_tests.py             # toute la suite, un processus par cœur
    python scripts/ci_tests.py --part 2/3  # le deuxième tiers

Les tests marqués ``chrono`` mesurent un temps : ils passent ensuite, seuls, pour
que leurs voisins ne faussent pas la mesure.

Code 1 si un seul lot échoue ou ne trouve aucun test. Le seuil de couverture se
vérifie ensuite avec ``coverage report``.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import subprocess  # nosec B404 - argv figés, jamais de shell
import sys
import tempfile
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: Noms reconnus par défaut par pytest.
_PATTERNS = ("test_*.py", "*_test.py")
#: Durées indicatives (secondes) des fichiers lents. Elles ne servent qu'à
#: équilibrer les lots : un fichier absent d'ici est lancé quand même.
_SECONDS = {
    "test_mcp_sanitize_file.py": 85.0,
    "test_mcp_read_diff.py": 75.0,
    "test_scanner_prefilter.py": 58.0,
    "test_mcp_client.py": 48.0,
    "test_scanner_entropy.py": 40.0,
    "test_vault_audit.py": 38.0,
    "test_pentest_followup_regressions.py": 29.0,
    "test_scanner_fail_closed.py": 29.0,
    "test_banner.py": 27.0,
    "test_vault_availability.py": 20.0,
    "test_mcp_server.py": 20.0,
    "test_scanner_tolerance.py": 20.0,
    "test_scanner_parallel.py": 18.0,
    "test_ticket17_acceptance.py": 17.0,
    "test_check_model.py": 17.0,
    "test_cli_review.py": 15.0,
    "test_vault_app.py": 14.0,
    "test_cli_scan.py": 14.0,
    "test_prompt_injection_corpus.py": 12.0,
    "test_cold_start.py": 12.0,
    "test_hook_commit_index.py": 12.0,
}
_DEFAULT_SECONDS = 3.0
_UNTIMED = "not chrono"
_NO_TEST_SELECTED = 5
#: Plusieurs lots par processus : un lot plus long que prévu est compensé.
_BATCHES_PER_JOB = 3


def test_files(folder: Path) -> list[Path]:
    """Tous les fichiers de tests que ``pytest`` découvrirait dans ``folder``."""
    return sorted({path for pattern in _PATTERNS for path in folder.rglob(pattern)})


def batches(files: Sequence[Path], count: int) -> list[list[Path]]:
    """Répartit chaque fichier dans un seul lot ; les lots les plus longs d'abord."""
    lots: list[tuple[float, list[Path]]] = [(0.0, []) for _ in range(max(1, count))]
    for path in sorted(files, key=lambda item: (-_seconds(item), item)):
        index = min(range(len(lots)), key=lambda position: lots[position][0])
        total, members = lots[index]
        lots[index] = (total + _seconds(path), [*members, path])
    return [members for _total, members in sorted(lots, key=lambda lot: -lot[0]) if members]


def _seconds(path: Path) -> float:
    return _SECONDS.get(path.name, _DEFAULT_SECONDS)


def _part(value: str) -> tuple[int, int]:
    match = re.fullmatch(r"([1-9][0-9]?)/([1-9][0-9]?)", value)
    if match is None or int(match[1]) > int(match[2]):
        raise argparse.ArgumentTypeError("attendu : numéro/total, par exemple 2/3")
    return int(match[1]), int(match[2])


def _is_timed(path: Path) -> bool:
    """Vrai si un test ou une classe porte ``@pytest.mark.chrono``.

    Un fichier sans ce décorateur est lancé sans filtre : rien ne se perd.
    """
    try:
        tree = ast.parse(path.read_bytes())
    except (SyntaxError, ValueError):
        return False  # pytest signalera l'erreur
    return any(
        ast.unparse(decorator) == "pytest.mark.chrono"
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        for decorator in node.decorator_list
    )


def _run(files: Sequence[Path], data: Path, selection: str = "") -> tuple[int, str, float]:
    start = time.monotonic()
    done = subprocess.run(  # noqa: S603  # nosec B603 - argv figé
        [
            sys.executable, "-m", "pytest", "-p", "no:cacheprovider",
            "--cov=heimdall", "--cov-branch", "--cov-report=",
            *(("-m", selection) if selection else ()), *map(str, files),
        ],
        cwd=ROOT,
        env={**os.environ, "COVERAGE_FILE": str(data)},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        check=False,
    )
    code = done.returncode
    if code == _NO_TEST_SELECTED and selection == _UNTIMED:
        code = 0  # tous les tests du fichier sont chronométrés : ils passent ensuite
    return code, done.stdout, time.monotonic() - start


def _report(names: str, result: tuple[int, str, float]) -> bool:
    """Affiche un lot : replié s'il est vert, visible en entier s'il échoue."""
    code, output, seconds = result
    print(f"::group::{seconds:.0f} s : {names}" if code == 0 else f"ÉCHEC : {names}")
    print(output, end="")
    print("::endgroup::" if code == 0 else f"::error::Lot en échec (code {code})", flush=True)
    return code == 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Suite de tests en parallèle")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--part", type=_part, default=(1, 1), metavar="N/TOTAL")
    options = parser.parse_args(argv)
    if options.jobs < 1:
        parser.error("--jobs doit valoir au moins 1")
    number, total = options.part
    parts = batches(test_files(ROOT / "tests"), total)
    if len(parts) < total:
        print("::error::Pas assez de fichiers de tests")
        return 1
    timed = [path for path in parts[number - 1] if _is_timed(path)]
    plain = [path for path in parts[number - 1] if path not in timed]
    lots = [(lot, "") for lot in batches(plain, options.jobs * _BATCHES_PER_JOB)]
    lots += [([path], _UNTIMED) for path in timed]
    lots.sort(key=lambda lot: -sum(map(_seconds, lot[0])))
    passed = []
    with tempfile.TemporaryDirectory(prefix="heimdall-tests-") as directory:
        data = [Path(directory) / f"lot.{index}" for index in range(len(lots) + 1)]
        with ThreadPoolExecutor(options.jobs) as pool:
            running = {
                pool.submit(_run, lot, file, selection): lot
                for (lot, selection), file in zip(lots, data, strict=False)
            }
            for future in as_completed(running):
                names = ", ".join(path.name for path in running[future])
                passed.append(_report(names, future.result()))
        if timed:
            passed.append(_report("tests chronométrés", _run(timed, data[-1], "chrono")))
        combined = subprocess.run(  # noqa: S603  # nosec B603 - argv figé
            [
                sys.executable, "-m", "coverage", "combine", "--quiet",
                f"--data-file={ROOT / '.coverage'}", *(str(file) for file in data if file.exists()),
            ],
            cwd=ROOT,
            check=False,
        )
    print(f"{len(passed)} lots, {passed.count(False)} en échec.")
    return 0 if all(passed) and combined.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
