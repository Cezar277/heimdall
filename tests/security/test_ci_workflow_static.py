"""Garde statique du workflow CI (#20) : les invariants de sécurité de
`.github/workflows/ci.yml` ne peuvent pas régresser silencieusement.

Pas de dépendance YAML ici : le fichier est lu en texte et seules des
propriétés simples sont vérifiées — épinglage SHA des actions, moindre
privilège, séparation des privilèges entre le job qui exécute le code de PR
(`test`) et ceux qui publient le check `CI (/ci)` (`resolve`, `report`).
"""

import re
import tomllib
from pathlib import Path

import pytest

from scripts import ci_tests

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
TEXT = CI.read_text(encoding="utf-8")

# Lignes actives uniquement : un commentaire pleine ligne ne compte pas.
ACTIVE = "\n".join(
    line for line in TEXT.splitlines() if not line.lstrip().startswith("#")
)

# Bloc `jobs:` seul (les clés de déclencheurs sont aussi à 2 espaces).
JOBS = ACTIVE.split("\njobs:\n", 1)[1]
JOB_KEY = re.compile(r"^  ([a-z][a-z0-9-]*):$", re.MULTILINE)


#: Jobs qui exécutent le code de la PR.
UNTRUSTED = ("checks", "test", "coverage")


def _jobs() -> dict[str, str]:
    """Découpe `jobs:` en {nom: bloc} (clés à 2 espaces, blocs successifs)."""
    jobs: dict[str, str] = {}
    keys = list(JOB_KEY.finditer(JOBS))
    for index, key in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(JOBS)
        jobs[key.group(1)] = JOBS[key.start() : end]
    return jobs


def test_actions_epinglees_par_sha() -> None:
    uses = re.findall(r"uses:\s*(\S+)", ACTIVE)
    assert uses, "le workflow n'utilise aucune action ?"
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), action
    expected = [
        *["actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"] * 3,
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3",
        "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3",
        *["actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"] * 3,
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    ]
    assert sorted(uses) == sorted(expected)


def test_all_workflows_pin_actions_by_sha() -> None:
    """Aucun workflow ne consomme d'action via tag mutable (revue #144).

    `test_actions_epinglees_par_sha` ne lit que `ci.yml` : sans ce garde,
    `vault-contract.yml` est repassé à `actions/checkout@v7` sans être
    détecté. Ici on itère sur tous les `*.yml` de `.github/workflows/`
    avec la même regex : chaque `uses:` doit être `nom@sha40`.
    Seule la forme est exigée (pas la liste exacte par fichier, qui
    évolue avec Dependabot, ex. `actions/cache` en #143).
    """
    workflows = sorted((REPO / ".github" / "workflows").glob("*.yml"))
    assert workflows, "aucun workflow ?"
    for workflow in workflows:
        active = "\n".join(
            line
            for line in workflow.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        uses = re.findall(r"uses:\s*(\S+)", active)
        for action in uses:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), (
                f"{workflow.name}: {action}"
            )


def test_pas_de_pull_request_target_ni_pull_request() -> None:
    # pull_request_target exécuterait du code de PR avec un token en écriture.
    assert "pull_request_target" not in ACTIVE
    assert not re.search(r"^  pull_request:$", ACTIVE, re.MULTILINE)


def test_runners_heberges_par_github_pour_tous_les_jobs() -> None:
    assert set(re.findall(r"runs-on:\s*(\S+)", ACTIVE)) == {"ubuntu-latest"}


def test_aucun_workflow_actif_sur_runner_self_hosted() -> None:
    """Dépôt public : une PR (y compris de fork) ne doit jamais exécuter de
    code sur une machine du projet. Seuls les `*.yml`/`*.yaml` sont lus par
    GitHub ; un workflow archivé en `.bak` est inerte."""
    workflows = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
    assert workflows, "aucun workflow ?"
    for workflow in workflows:
        active = "\n".join(
            line
            for line in workflow.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        runners = set(re.findall(r"runs-on:\s*(\S+)", active))
        assert runners == {"ubuntu-latest"}, f"{workflow.name}: {runners}"


def test_separation_des_privileges_entre_check_et_code_de_pr() -> None:
    jobs = _jobs()
    assert set(jobs) == {"resolve", *UNTRUSTED, "report"}
    # Les jobs qui exécutent le code de la PR n'ont aucun droit d'écriture, et
    # vérifient chacun que ce code est bien celui du check.
    for untrusted in UNTRUSTED:
        assert not re.search(r":\s*write\b", jobs[untrusted])
        assert "contents: read" in jobs[untrusted]
        assert "persist-credentials: false" in jobs[untrusted]
        assert "EXPECTED_SHA: ${{ needs.resolve.outputs.check_sha }}" in jobs[untrusted]
        assert "checkout_ref || github.sha" in jobs[untrusted]
    # Les jobs qui écrivent le check ne checkout jamais le code de la PR.
    for trusted in ("resolve", "report"):
        assert "checks: write" in jobs[trusted]
        assert "actions/checkout" not in jobs[trusted]
        assert not re.search(r"^\s*run\s*:", jobs[trusted], re.MULTILINE)


def test_le_verdict_exige_tous_les_jobs() -> None:
    """Un job oublié dans `needs` pourrait échouer sans rougir le check."""
    report = _jobs()["report"]
    assert f"needs: [resolve, {', '.join(UNTRUSTED)}]" in report
    assert "RESULTS: ${{ join(needs.*.result, ' ') }}" in report
    assert "results.every(result => result === 'success') ? 'success'" in report


def test_integrite_du_check_publie() -> None:
    # Check publié sur le commit de merge, puis comparaison du HEAD réellement
    # checkouté à ce SHA (anti-TOCTOU) passée au job de test via `needs`.
    assert "checks.create" in ACTIVE
    assert "rev-parse HEAD" in ACTIVE
    assert "needs.resolve.outputs.check_sha" in ACTIVE
    assert "EXPECTED_SHA: ${{ needs.resolve.outputs.check_sha }}" in ACTIVE
    assert '[ "$tested" != "$EXPECTED_SHA" ]' in ACTIVE
    assert '"${{ needs.resolve.outputs.check_sha }}"' not in ACTIVE
    assert "github.paginate(" in ACTIVE
    assert "response.data.check_runs" in ACTIVE
    assert "per_page: 100" in ACTIVE
    assert "external_id: externalId" in ACTIVE
    assert "matchingChecks.find(run => run?.external_id === externalId)?.id" in ACTIVE
    assert "let checkId = created?.data?.id" in ACTIVE
    assert "if (!checkId)" in ACTIVE
    assert "String(checkId)" in ACTIVE
    assert "issues: write" not in ACTIVE
    assert "createForIssueComment" not in ACTIVE


def test_pr_fermee_ou_mergee_ne_publie_pas_de_check() -> None:
    """Une review traitée après le merge ne doit pas polluer le check de main."""
    resolve = _jobs()["resolve"]
    fetch = resolve.index("const { data: pr } = await github.rest.pulls.get")
    guard = resolve.index("if (pr.state !== 'open' || pr.merged)")
    fork = resolve.index("if (!pr.head.repo || pr.head.repo.fork)", guard)
    merge_sha = resolve.index("const mergeSha = pr.merge_commit_sha")
    create = resolve.index("github.rest.checks.create")

    # La garde doit précéder toute exploitation du SHA et toute publication.
    assert fetch < guard < fork < merge_sha < create
    blocked = resolve[guard:fork]
    assert "core.setOutput('has_pr', 'false')" in blocked
    assert "core.setOutput('run_tests', 'false')" in blocked
    assert "return;" in blocked


def test_installation_verrouillee() -> None:
    assert "--require-hashes" in ACTIVE
    assert "--no-build-isolation" in ACTIVE
    assert "persist-credentials: false" in ACTIVE
    # Pas de mise à jour de pip hors verrou : casserait la chaîne de hashes.
    assert "--upgrade pip" not in ACTIVE
    lock_text = (REPO / "requirements.lock").read_text(encoding="utf-8")
    assert re.search(r"^pip==[^\n]+\\\n\s+--hash=sha256:[0-9a-f]{64}", lock_text, re.MULTILINE)


def test_seuils_de_couverture() -> None:
    assert "coverage report --show-missing --fail-under=85" in ACTIVE
    includes = re.findall(r'--include="([^"]+)"', ACTIVE)
    assert sorted(includes) == sorted(
        ["heimdall/vault/*", "heimdall/scanner/*", "heimdall/mcp/*"]
    )
    assert ACTIVE.count("--fail-under=70") == 3


def test_la_suite_complete_est_lancee_en_parallele(tmp_path: Path) -> None:
    """Chaque fichier de tests est dans un lot, et un seul."""
    jobs = _jobs()
    assert 'ci_tests.py --part "$PART/3"' in jobs["test"]
    assert "part: [1, 2, 3]" in jobs["test"]
    for part in (1, 2, 3):
        assert f"couvertures/couverture-{part}/.coverage" in jobs["coverage"]
    files = ci_tests.test_files(REPO / "tests")
    assert Path(__file__).resolve() in files
    assert len(files) > 80
    for count in (1, 5, 12, 500):
        lots = ci_tests.batches(files, count)
        assert sorted(path for lot in lots for path in lot) == files
        assert len(lots) == min(count, len(files))
    (tmp_path / "sous").mkdir()
    for name in ("test_a.py", "sous/b_test.py", "sous/aide.py"):
        (tmp_path / name).write_text("")
    assert [path.name for path in ci_tests.test_files(tmp_path)] == ["b_test.py", "test_a.py"]


_ONLY_TIMED = """import pytest
@pytest.mark.chrono
def test_a(): assert {timed}
"""
_TIMED = """import pytest
def test_a(): assert {plain}
@pytest.mark.chrono
def test_b(): assert {timed}
"""


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ("def test_a(): pass", 0),
        ("def test_a(): assert 0", 1),
        ("import absent", 1),
        ("", 1),
        (_TIMED.format(plain=1, timed=1), 0),
        (_TIMED.format(plain=0, timed=1), 1),
        (_TIMED.format(plain=1, timed=0), 1),
        (_ONLY_TIMED.format(timed=1), 0),
        (_ONLY_TIMED.format(timed=0), 1),
        ("# ordre chronologique, @pytest.mark.chrono\ndef test_a(): pass", 0),
    ],
)
def test_un_lot_en_echec_fait_echouer_la_ci(tmp_path, monkeypatch, body, code) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(body + "\n", encoding="utf-8")
    monkeypatch.setattr(ci_tests, "ROOT", tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(REPO))
    assert ci_tests.main(["--jobs", "2"]) == code


def test_seuls_les_vrais_tests_chronometres_sont_isoles() -> None:
    """Un commentaire ou une chaîne qui cite le marqueur ne compte pas."""
    timed = {path.name for path in ci_tests.test_files(REPO / "tests") if ci_tests._is_timed(path)}
    assert "test_mcp_hardening.py" in timed
    assert Path(__file__).name not in timed


@pytest.mark.parametrize("part", ["0/3", "4/3", "1", "a/b", "1/0"])
def test_partie_invalide_refusee(part: str) -> None:
    with pytest.raises(SystemExit) as caught:
        ci_tests.main(["--part", part])
    assert caught.value.code == 2


def test_pins_directs_pyproject_synchronises_avec_le_lock() -> None:
    """Toute dépendance directe `==` doit avoir la même version dans le lock."""
    document = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    project = document["project"]
    requirements = list(document["build-system"]["requires"])
    requirements.extend(project["dependencies"])
    for group in project["optional-dependencies"].values():
        requirements.extend(group)

    declared: dict[str, str] = {}
    for requirement in requirements:
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^;\s]+)", requirement)
        assert match, f"dépendance directe non épinglée par == : {requirement}"
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        assert name not in declared or declared[name] == match.group(2), (
            f"épinglages contradictoires pour {name}"
        )
        declared[name] = match.group(2)

    lock_text = (REPO / "requirements.lock").read_text(encoding="utf-8")
    locked = {
        re.sub(r"[-_.]+", "-", name).lower(): version
        for name, version in re.findall(
            r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\;]+)",
            lock_text,
            re.MULTILINE,
        )
    }
    drift = {
        name: {"pyproject.toml": version, "requirements.lock": locked.get(name)}
        for name, version in declared.items()
        if locked.get(name) != version
    }
    assert not drift, f"pyproject.toml et requirements.lock divergent : {drift}"


def test_commande_ci_en_debut_de_commentaire() -> None:
    valid = ("/ci", "/ci extra", "  /ci", "/ci\nextra")
    invalid = ("/ciX", "/ci-malveillant", "texte /ci", " /cix")
    command = re.compile(r"^/ci(?:$|\s)")
    assert all(command.match(body.strip()) for body in valid)
    assert not any(command.match(body.strip()) for body in invalid)
    # Les expressions GitHub n'ont pas trim : le job de contexte filtre le
    # résultat exact après trim avant d'autoriser `test`.
    assert "context.payload.comment.body.trim()" in ACTIVE
    assert r"if (!/^\/ci(?:$|\s)/.test(command))" in ACTIVE
    assert "run_tests: ${{ steps.ctx.outputs.run_tests }}" in ACTIVE
    assert "if: needs.resolve.outputs.run_tests == 'true'" in ACTIVE


def test_forks_et_dispatch_ne_lancent_pas_de_code_non_revu() -> None:
    # Les reviews de forks sont filtrées avant d'allouer un runner ; le chemin
    # /ci vérifie aussi head.repo via l'API (l'event issue_comment ne l'expose pas).
    assert "github.event.pull_request.head.repo.fork == false" in ACTIVE
    assert "if (!pr.head.repo || pr.head.repo.fork)" in ACTIVE
    assert "core.setOutput('run_tests', 'false')" in ACTIVE
    # Dispatch de debug uniquement sur main, sans PR/check publié.
    assert "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'" in ACTIVE
    assert "core.setOutput('run_tests', 'true')" in ACTIVE
    assert "core.setOutput('has_pr', 'false')" in ACTIVE


def test_aucun_workflow_ne_parle_encore_de_python_310() -> None:
    """Python 3.10 n'est plus pris en charge : ni version installée ni commentaire (#297)."""
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["requires-python"] == ">=3.11"
    workflows = sorted((REPO / ".github" / "workflows").glob("*.yml"))
    assert workflows
    outdated = [
        path.name
        for path in workflows
        if re.search(r"(?<![\d.])3\.10(?![\d.]*\d)", path.read_text(encoding="utf-8"))
    ]
    assert outdated == []


def test_lock_filelock_requires_python_311_safe_version() -> None:
    """Heimdall exige Python >= 3.11 : aucun pin filelock 4.1.0 vulnérable."""
    lock_text = (REPO / "requirements.lock").read_text(encoding="utf-8")
    filelock_lines = [
        line for line in lock_text.splitlines() if line.startswith("filelock==")
    ]
    assert len(filelock_lines) == 1, filelock_lines
    assert "4.1.0" not in filelock_lines[0], filelock_lines
    assert "python_version" not in filelock_lines[0], filelock_lines
    assert re.search(
        r"^filelock==4\.7\.0 \\\n(?:    --hash=sha256:[0-9a-f]{64} \\\n)+",
        lock_text,
        re.MULTILINE,
    )
    script = (REPO / "scripts" / "regen_lock.py").read_text(encoding="utf-8")
    assert "filelock==4.1.0" not in script
    assert "filelock==4.7.0" in script


def test_gardes_abus_du_declencheur() -> None:
    # Seuls OWNER/MEMBER/COLLABORATOR passent, et la garde est présente sur
    # les deux chemins (approbation et commentaire /ci).
    assert ACTIVE.count("author_association") == 2
    assert '"OWNER","MEMBER","COLLABORATOR"' in ACTIVE
    assert '"NONE"' not in ACTIVE
    assert "CONTRIBUTOR" not in ACTIVE
    assert "github.event.review.state == 'approved'" in ACTIVE
    assert "github.event.pull_request.head.repo.fork == false" in ACTIVE
    # merge_commit_sha absent (conflits) : échec fail-closed, pas de check.
    assert "if (!pr.merge_commit_sha)" in ACTIVE
    assert "Commit de merge indisponible" in ACTIVE
