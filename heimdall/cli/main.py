"""Point d'entrée ``heimdall`` — squelette du ticket #17.

Les sous-commandes réelles arrivent avec leurs tickets :
``scan`` (#29 branche le scanner #22),
``vault`` (#25/#26/#64), ``mcp`` (#27), ``cold-start`` et ``deep-scan``
(#107–#110 : entonnoir puis LLM, historique complet, limites, alerte de
révocation). La boucle Y/N/E (#32) est livrée comme API de
``heimdall.cli.review`` (rendu masqué, choix humain, journal, mode non
interactif) ; sa commande CLI et le remplacement du secret arrivent avec
T30 (#83–#86). ``scan`` reste une lecture seule, sans dialogue.

Codes de sortie (invariant 11) : 0 propre, 1 secrets détectés, 2 erreur
d'outillage. Une commande non branchée est une panne d'outillage, donc 2 —
jamais 1, réservé aux secrets avérés. Et **jamais 0 après une erreur** : un
scan raté ne doit pas laisser passer un pipeline (c'est le piège du ticket
#29, et l'exigence REQ-SEC-07).

Invariant 8 : aucun message d'erreur ne reflète une entrée (chemin, contenu,
candidat). Les messages sont statiques.
"""

import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import ClassVar, Final

import typer

import heimdall
from heimdall.cli import diagnostics
from heimdall.cli.banner import banner_command
from heimdall.cli.hook import hook_app
from heimdall.cli.lazy import LazyGroup, deferred
from heimdall.cli.scan import (
    EXIT_CLEAN,
    EXIT_ERROR,
    EXIT_FINDINGS,
    ToolFailure,
    apply_baseline,
    collect,
    load_guarded_baseline,
    render_json,
    render_public_digest_warnings,
    render_sarif,
    render_text,
)
from heimdall.scanner.allowlist import Allowlist
from heimdall.scanner.baseline import write_baseline
from heimdall.scanner.errors import ScanError
from heimdall.scanner.parallel import MAX_JOBS

# Commandes lourdes, chargées à leur premier appel (#328) : voir `heimdall.cli.lazy`.
collect_cold_start = deferred("heimdall.cli.cold_start", "collect_cold_start")
render_cold_start = deferred("heimdall.cli.cold_start", "render_cold_start")
collect_history = deferred("heimdall.cli.history", "collect_history")
render_history = deferred("heimdall.cli.history", "render_history")
run_stdio = deferred("heimdall.mcp.server", "run_stdio")

#: Libellé **unique** du code 2 : une panne anticipée (`ScanError`,
#: `ToolFailure`) et une panne inattendue ne doivent pas être distinguables
#: par un observateur du canal stderr (invariant 8, oracle minimal).
_SCAN_ERROR_MESSAGE: Final[str] = "heimdall scan : scan impossible (erreur d'outillage)."


#: Option ``--debug`` partagée : la cause statique et l'action à faire.
_DEBUG_OPTION = typer.Option(
    False,
    "--debug",
    help="En cas d'erreur, affiche la cause et l'action à faire (jamais de valeur).",
)


def _scan_root_argument(path: str) -> Path:
    """Refuse un argument vide avant sa normalisation par Path en point."""
    if not path:
        raise ScanError("scan impossible : entrée non analysable")
    return Path(path)

_QUICKSTART: Final[str] = (
    "Pour commencer, dans votre dépôt :\n\n"
    "  heimdall init          installe le hook et fait un premier scan\n\n"
    "  heimdall scan          cherche les secrets dans l'arbre de travail\n\n"
    "  heimdall fix           déplace chaque secret vers .env, avec validation Y/N\n\n"
    "  heimdall doctor        vérifie Git, hook, Ollama, Vault, TLS et permissions\n\n"
    "  heimdall banner        affiche et anime le Gjallarhorn\n\n"
    "Vault local chiffré : heimdall vault init --help. "
    "En cas d'erreur, ajoutez --debug pour voir la cause."
)


def _add_init(parent: typer.Typer) -> None:
    from heimdall.cli.onboarding import init_command  # noqa: PLC0415

    parent.command("init")(init_command)


def _add_doctor(parent: typer.Typer) -> None:
    from heimdall.cli.doctor import doctor_command  # noqa: PLC0415

    parent.command("doctor")(doctor_command)


def _add_fix(parent: typer.Typer) -> None:
    from heimdall.cli.fix import fix_command  # noqa: PLC0415

    parent.command(
        "fix",
        help=(
            "Propose et applique la remédiation interactive (Y/N) des secrets détectés. "
            "L'édition (E) n'est pas prise en charge par cette commande."
        ),
    )(fix_command)


def _add_run(parent: typer.Typer) -> None:
    """Exécution avec injection en mémoire (ticket #101).

    Voie canonique : `heimdall run`. L'alias `heimdall vault run`
    (vault_keys.py) partage le même callback et les mêmes réglages
    (RUN_CONTEXT_SETTINGS) — voir docs/t35-samm.md §5.
    """
    from heimdall.cli.vault_client import RUN_CONTEXT_SETTINGS, vault_run  # noqa: PLC0415

    parent.command(
        "run",
        help=(
            "Lance une commande avec les secrets injectés en mémoire.\n\n"
            "Limite de sécurité : sous Linux, les variables d'environnement d'un processus sont "
            "visibles par les processus du même utilisateur via /proc/<pid>/environ."
        ),
        context_settings=RUN_CONTEXT_SETTINGS,
    )(vault_run)


def _add_vault(parent: typer.Typer) -> None:
    """Administration du Vault (clés API de projet, #64) et client (#35)."""
    from heimdall.cli.vault_keys import vault_app  # noqa: PLC0415

    parent.add_typer(vault_app, name="vault")


class _RootGroup(LazyGroup):
    lazy: ClassVar[Mapping[str, Callable[[typer.Typer], None]]] = {
        "init": _add_init,
        "doctor": _add_doctor,
        "fix": _add_fix,
        "run": _add_run,
        "vault": _add_vault,
    }
    order: ClassVar[tuple[str, ...]] = (
        "init", "doctor", "banner", "fix", "run", "scan", "cold-start", "deep-scan",
        "rejections", "mcp", "vault", "hook",
    )


app = typer.Typer(
    name="heimdall",
    cls=_RootGroup,
    help="Sentinelle DevSecOps 100 % locale : empêche les secrets de finir dans Git.",
    epilog=_QUICKSTART,
    no_args_is_help=True,
    invoke_without_command=True,  # `--version` seul ne doit pas exiger de sous-commande.
)
# Hook Git pre-commit (tickets #36, #103-#106).
app.add_typer(hook_app, name="hook")

app.command(
    "banner",
    help="Affiche et anime le Gjallarhorn, égérie ASCII de Heimdall.",
)(banner_command)


def _echo_stderr_best_effort(message: str) -> None:
    """Écrit un message sur stderr sans jamais lever.

    En CI, stderr peut être fermé : un ``typer.echo(..., err=True)`` qui lève
    (``BrokenPipeError``, ``OSError``) dans un handler d'erreur ferait sortir
    une traceback Typer en exit 1 — réservé aux secrets avérés (invariant
    11). L'écriture de secours est donc best-effort : en cas d'échec, elle
    est abandonnée en silence, et l'appelant sort en 2.
    """
    try:
        typer.echo(message, err=True)
    # Best-effort volontaire (voir la docstring) : l'échec est abandonné.
    except Exception:  # noqa: S110 # nosec B110
        pass


@app.callback()
def _root(
    version: bool = typer.Option(False, "--version", help="Affiche la version et sort."),
    debug: bool = _DEBUG_OPTION,
) -> None:
    diagnostics.begin_invocation(debug)
    if version:
        typer.echo(f"heimdall {heimdall.__version__}")
        raise typer.Exit(0)


_MAX_PUSHED_REFS_CHARS: Final[int] = 1024 * 1024


def _read_pushed_refs() -> str:
    """Entrée du hook ``pre-push``, bornée ; trop longue, le push est refusé."""
    text = sys.stdin.read(_MAX_PUSHED_REFS_CHARS + 1)
    if len(text) > _MAX_PUSHED_REFS_CHARS:
        raise ScanError("trop de références envoyées")
    return text


@app.command()
def scan(  # noqa: PLR0912, PLR0913, PLR0915, PLR0917
    path: str = typer.Argument(".", help="Chemin du dépôt à analyser."),
    config: str | None = typer.Option(
        None,
        "--config",
        help="Chemin explicite du fichier de configuration (heimdall.toml par défaut).",
    ),
    no_allowlist: bool = typer.Option(
        False,
        "--no-allowlist",
        help="Désactive l'allowlist déterministe.",
    ),
    no_gitignore: bool = typer.Option(
        False,
        "--no-gitignore",
        help=(
            "Scanne aussi les fichiers non suivis ignorés par .gitignore "
            "(aucune exclusion Git). Sans effet avec --staged et --diff."
        ),
    ),
    ci: bool = typer.Option(
        False,
        "--ci",
        help="Mode CI headless : verdict déterministe porté par le code de sortie.",
    ),
    diff: str | None = typer.Option(
        None,
        "--diff",
        metavar="REF",
        help=(
            "Analyse les blobs ajoutés ou modifiés dans chaque commit de REF..HEAD. Exige --ci."
        ),
    ),
    staged: bool = typer.Option(
        False,
        "--staged",
        help="Analyse les blobs de l'index (ajoutés ou modifiés) au lieu de l'arbre de travail.",
    ),
    pre_push: bool = typer.Option(
        False,
        "--pre-push",
        help="Réservé au hook pre-push : lit sur stdin les références envoyées.",
        hidden=True,
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Refuse les contenus exclus au lieu de rendre un rapport partiel."
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Sortie JSON sur stdout (contrat machine heimdall.scan.v1).",
    ),
    output_format: str | None = typer.Option(
        None,
        "--format",
        help="Format de sortie : text, json ou sarif (onglet Security GitHub).",
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help="Fichier de référence (.heimdall-baseline.json) des secrets déjà connus à ignorer.",
    ),
    write_baseline_path: str | None = typer.Option(
        None,
        "--write-baseline",
        help="Enregistre les détections actuelles (empreintes HMAC seules) comme baseline.",
    ),
    jobs: int | None = typer.Option(
        None,
        "--jobs",
        min=1,
        max=MAX_JOBS,
        help=(
            "Processus d'analyse de l'arbre (défaut : la moitié des cœurs, 4 au plus). "
            "Sans effet avec --staged et --diff."
        ),
    ),
    debug: bool = _DEBUG_OPTION,
) -> None:
    """Scanne le dépôt à la recherche de secrets.

    Par défaut, l'arbre de travail est analysé en mode tolérant : la base
    VCS et les entrées non suivies qu'un ``.gitignore`` du dépôt déclare
    ignorées sont écartées (compteurs ``vcs_ignored`` et ``git_ignored``).
    Un fichier **suivi** est toujours analysé, même s'il matche un
    ``.gitignore`` (``git add -f``) ; ``vendor/`` et les lockfiles non ignorés
    sont donc parcourus. Les exclusions de contenu sont rendues dans le
    rapport ; ``--strict`` les refuse. ``--no-gitignore`` inclut les non-suivis ignorés.
    Avec ``--staged``, ce sont les blobs **ajoutés ou modifiés** dans l'index
    git qui sont analysés, sans aucune exclusion de chemin. Avec
    ``--ci --diff REF``, ce sont les blobs **ajoutés ou modifiés** dans
    chaque commit de ``REF..HEAD``, y compris les versions intermédiaires.

    L'allowlist déterministe écarte les cas évidents sans passer par
    le LLM et émet une trace pour chaque rejet (règle, fichier, ligne).

    ``--ci`` active le mode headless : aucun dialogue, aucun LLM, aucun
    réseau — le verdict est le code de sortie, et un résumé déterministe est
    écrit sur stderr. ``--json`` remplace le rapport humain par le document
    JSON du contrat ``heimdall.scan.v1``.

    En cas de doute, **refus par défaut** : une entrée non analysable (racine
    absente, index en conflit, fichier illisible) sort en 2, jamais en 0.
    """
    diagnostics.set_debug(debug)
    if config is not None and no_allowlist:
        _echo_stderr_best_effort("options incompatibles : --config et --no-allowlist")
        raise typer.Exit(code=2)
    if diff is not None and not ci:
        _echo_stderr_best_effort("options incompatibles : --diff exige --ci")
        raise typer.Exit(code=2)
    if diff is not None and staged:
        _echo_stderr_best_effort("options incompatibles : --diff et --staged")
        raise typer.Exit(code=2)
    if pre_push and (ci or staged or diff is not None):
        _echo_stderr_best_effort("options incompatibles : --pre-push est un périmètre à part")
        raise typer.Exit(code=2)
    if output_format is not None and output_format not in {"text", "json", "sarif"}:
        _echo_stderr_best_effort("format invalide : attendu text, json ou sarif")
        raise typer.Exit(code=2)
    if json_output and output_format not in (None, "json"):
        _echo_stderr_best_effort("options incompatibles : --json et --format")
        raise typer.Exit(code=2)
    if baseline is not None and write_baseline_path is not None:
        _echo_stderr_best_effort("options incompatibles : --baseline et --write-baseline")
        raise typer.Exit(code=2)
    effective_format = "json" if json_output else (output_format or "text")

    try:
        custom_allowlist = Allowlist.empty() if no_allowlist else None
        report = collect(
            _scan_root_argument(path),
            staged=staged,
            diff=diff,
            pushed=_read_pushed_refs() if pre_push else None,
            config=config,
            allowlist=custom_allowlist,
            ci=ci,
            respect_gitignore=not no_gitignore,
            strict=strict,
            jobs=jobs,
        )
        baseline_ignored = 0
        if baseline is not None:
            loaded_baseline, baseline_rel = load_guarded_baseline(
                _scan_root_argument(path),
                baseline,
                ci=ci,
                staged=staged,
            )
            report, baseline_ignored = apply_baseline(
                report,
                loaded_baseline,
                baseline_rel_path=baseline_rel,
            )
        if write_baseline_path is not None:
            written = write_baseline(write_baseline_path, report.findings)
            typer.echo(
                f"heimdall scan : baseline écrite ({len(written)} entrée(s), aucune valeur).",
                err=True,
            )
            raise typer.Exit(code=EXIT_CLEAN if report.complete else EXIT_ERROR)
        # Le **rendu** et le résumé --ci sont dans le même try que la
        # collecte : un échec de rendu (bug futur, panne mémoire, écriture
        # refusée) est une erreur d'outillage, jamais l'exit 1 réservé aux
        # secrets avérés (invariant 11). Un try qui ne couvrirait que
        # `collect()` laisserait une traceback Typer sortir en 1.
        if effective_format == "json":
            typer.echo(render_json(report))
        elif effective_format == "sarif":
            typer.echo(render_sarif(report, version=heimdall.__version__))
        else:
            typer.echo(render_text(report))
        if baseline_ignored > 0:
            typer.echo(
                f"heimdall scan : {baseline_ignored} secret(s) connu(s) ignoré(s) par la baseline.",
                err=True,
            )
        if ci or effective_format in {"json", "sarif"}:
            # En JSON/CI, l'aide humaine reste sur stderr : le contrat stdout
            # heimdall.scan.v1 et ses sept champs Finding sont inchangés (#298).
            warning_text = render_public_digest_warnings(report)
            if warning_text:
                typer.echo(warning_text, err=True)
        if ci:
            # Résumé déterministe sur stderr : le journal CI montre toujours
            # le verdict, les findings ignorés, les bases VCS élaguées et
            # l'empreinte sha256 de config.
            hash_info = f" (config sha256:{report.config_hash})" if report.config_hash else ""
            scanned = report.scanned_files if report.scanned_files is not None else 0
            history = (
                "historique de la plage parcouru" if diff is not None else "historique non parcouru"
            )
            typer.echo(
                f"heimdall scan : périmètre {report.scope}, "
                f"{scanned} fichier(s) analysé(s), "
                f"{len(report.findings)} secret(s) détecté(s), "
                f"{report.ignored_count} ignoré(s) par l'allowlist{hash_info}, "
                f"{report.vcs_ignored} base(s) VCS élaguée(s) "
                f"({history}), "
                f"{report.git_ignored} entrée(s) ignorée(s) par .gitignore. "
                f"{len(report.skipped)} exclusion(s) de contenu, "
                f"{len({item.file for item in report.skipped})} fichier(s) concerné(s) ; "
                f"analyse {'complète' if report.complete else 'partielle'}.",
                err=True,
            )
        # Une couverture partielle ne met jamais au vert une CI ou un hook.
        exit_code = (
            EXIT_FINDINGS if report.findings else EXIT_CLEAN if report.complete else EXIT_ERROR
        )
        if diff is not None and any(item.reason == "too_large" for item in report.skipped):
            exit_code = EXIT_ERROR
    except typer.Exit:
        raise
    except (ScanError, ToolFailure) as exc:
        # Erreur d'outillage : le périmètre n'a pas été analysé en entier.
        # Jamais 0, jamais 1 : c'est 2 (REQ-SEC-07). L'écriture est
        # best-effort (stderr fermé en CI) : elle ne doit pas lever à son
        # tour, sinon la traceback sortirait en 1. La cause n'est affichée
        # qu'en --debug (message statique, voir heimdall.cli.diagnostics).
        diagnostics.report_failure(_SCAN_ERROR_MESSAGE, exc)
        raise typer.Exit(code=2) from None
    except Exception as exc:
        # Panne inattendue (collecte, rendu ou résumé --ci) : même contrat,
        # **même libellé** que ci-dessus (un observateur ne doit pas
        # distinguer une panne anticipée d'une panne inattendue), écriture
        # best-effort (invariant 8). En --debug : le type seul, jamais le
        # message (il pourrait contenir une valeur).
        diagnostics.report_failure(_SCAN_ERROR_MESSAGE, exc)
        raise typer.Exit(code=2) from None
    raise typer.Exit(code=exit_code)


@app.command("cold-start")
def cold_start(  # noqa: PLR0913, PLR0917 - options CLI explicites
    path: str = typer.Argument(".", help="Racine du dépôt existant à analyser."),
    ci: bool = typer.Option(False, "--ci", help="Déterministe : aucun appel LLM ni journal."),
    llm: bool = typer.Option(
        True, "--llm/--no-llm", help="Qualifie les seuls candidats localement."
    ),
    json_output: bool = typer.Option(False, "--json", help="Rapport machine sans secret."),
    max_file_bytes: int = typer.Option(
        1_048_576,
        "--max-file-bytes",
        min=1,
        max=1_048_576,
        help="Taille maximale par fichier, en octets.",
    ),
    strict: bool = typer.Option(False, "--strict", help="Refuse les exclusions de contenu."),
    config: str | None = typer.Option(
        None,
        "--config",
        help="Configuration explicite (requise hors dépôt avec --ci si heimdall.toml existe).",
    ),
    no_allowlist: bool = typer.Option(
        False,
        "--no-allowlist",
        help="Désactive l'allowlist déterministe.",
    ),
    debug: bool = _DEBUG_OPTION,
) -> None:
    """Premier scan complet : regex/entropie puis avis du LLM local.

    Hors CI avec LLM, les propositions faux_positif sont journalisées au
    chemin opérateur par défaut. --ci ou --no-llm désactive ce journal.
    Comme ``scan --ci``, ``--ci`` refuse l'allowlist du dépôt scanné
    (CWE-345) : fournir ``--config`` hors dépôt ou ``--no-allowlist``.
    """
    diagnostics.set_debug(debug)
    if config is not None and no_allowlist:
        _echo_stderr_best_effort("options incompatibles : --config et --no-allowlist")
        raise typer.Exit(code=2)
    try:
        report = collect_cold_start(
            _scan_root_argument(path),
            ci=ci,
            llm=llm,
            max_file_bytes=max_file_bytes,
            strict=strict,
            config=config,
            allowlist=Allowlist.empty() if no_allowlist else None,
        )
        typer.echo(render_cold_start(report, json_output=json_output))
    except Exception as exc:
        diagnostics.report_failure(_SCAN_ERROR_MESSAGE, exc)
        raise typer.Exit(code=2) from None
    if report.skipped_files or not report.scan.complete:
        raise typer.Exit(code=2)
    raise typer.Exit(code=EXIT_FINDINGS if report.scan.findings else EXIT_CLEAN)


@app.command("deep-scan")
def deep_scan(  # noqa: PLR0913, PLR0917 - options CLI explicites
    path: str = typer.Argument(".", help="Racine du dépôt dont l'historique est analysé."),
    ci: bool = typer.Option(False, "--ci", help="Aucun appel LLM ni journal."),
    llm: bool = typer.Option(True, "--llm/--no-llm", help="Avis local consultatif."),
    json_output: bool = typer.Option(False, "--json", help="Rapport historique sans secret."),
    strict: bool = typer.Option(False, "--strict", help="Refuse les exclusions de contenu."),
    max_file_bytes: int = typer.Option(
        1_048_576,
        "--max-file-bytes",
        min=1,
        max=1_048_576,
        help="Taille maximale par blob, en octets.",
    ),
    debug: bool = _DEBUG_OPTION,
) -> None:
    """Scanne tous les commits accessibles et signale les secrets à révoquer.

    Hors CI avec LLM, les propositions faux_positif sont journalisées au
    chemin opérateur par défaut. --ci ou --no-llm désactive ce journal.
    """
    diagnostics.set_debug(debug)
    try:
        report = collect_history(
            _scan_root_argument(path), ci=ci, llm=llm, max_file_bytes=max_file_bytes, strict=strict
        )
        typer.echo(render_history(report, json_output=json_output))
        exit_code = (
            EXIT_FINDINGS if report.findings else EXIT_CLEAN if report.complete else EXIT_ERROR
        )
    except Exception as exc:
        diagnostics.report_failure(_SCAN_ERROR_MESSAGE, exc)
        raise typer.Exit(code=2) from None
    raise typer.Exit(code=exit_code)


@app.command()
def rejections(
    details: bool = typer.Option(False, "--details", help="Affiche les entrées JSONL vérifiées."),
) -> None:
    """Vérifie et affiche le journal local des propositions de rejet du LLM."""
    try:
        from heimdall.llm.rejections import (  # noqa: PLC0415 - chargé à la demande (#328)
            RejectionJournal,
            rejection_summary,
        )

        entries = RejectionJournal().read()
        typer.echo(rejection_summary(len(entries)))
        if details:
            for entry in entries:
                # Échappement JSON : ni contrôle terminal ni nom trompeur brut.
                typer.echo(json.dumps(entry, sort_keys=True, ensure_ascii=True, allow_nan=False))
    except Exception:
        _echo_stderr_best_effort("heimdall : journal des rejets indisponible ou invalide.")
        raise typer.Exit(code=2) from None


@app.command()
def mcp(
    root: str = typer.Option(".", "--root", help="Racine du dépôt exposée au LLM."),
) -> None:
    """Démarre le serveur MCP sur stdio (outils en lecture seule).

    Le serveur vit en sous-processus et n'ouvre aucun port. La racine est
    fixée ici, au démarrage : le LLM ne la fournit jamais. stdout ne porte
    que le protocole — tout le reste va sur stderr, sous peine de casser le
    canal.
    """
    try:
        run_stdio(root)
    except BrokenPipeError:
        raise typer.Exit(code=0) from None
    except ValueError as exc:
        # Message statique : aucune entrée reflétée (invariant 8).
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from None
    except Exception:
        # Échec inattendu au démarrage : message statique seul (invariant 8).
        typer.echo("erreur au démarrage du serveur MCP", err=True)
        raise typer.Exit(code=2) from None


def main() -> None:
    """Entrée console ``heimdall`` (voir ``[project.scripts]``)."""
    app()


if __name__ == "__main__":
    main()
