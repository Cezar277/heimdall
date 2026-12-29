"""Analyse de plusieurs fichiers en parallèle, par processus (#330).

Le parent garde tout ce qui touche au disque et aux limites : parcours, gardes de
lien, lecture, volume, nombre de Findings, délai. Un processus de travail ne
reçoit qu'un texte déjà lu et ne rend que des Findings (empreintes), des traces
et des avertissements. Les résultats sont repris dans l'ordre d'envoi : le
rapport ne dépend ni du nombre de processus, ni de leur vitesse.

**Démarrage.** ``fork`` sous Linux tant que le programme n'a qu'un fil : aucun
module n'est relu, la clé HMAC reste en mémoire. Ailleurs, ``spawn``, qui la passe
par un tube — jamais par la ligne de commande ni l'environnement. ``spawn`` lance
``python -c``, qui chercherait ses modules d'abord dans le dossier courant, donc
dans le dépôt scanné : ``PYTHONSAFEPATH`` l'interdit.
"""

from __future__ import annotations

import multiprocessing
import os
import signal
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from contextlib import contextmanager
from multiprocessing.connection import wait
from pathlib import Path
from typing import Any, Final

from heimdall.scanner.errors import ScanError

MAX_JOBS: Final[int] = 16
_DEFAULT_MAX_JOBS: Final[int] = 4
#: Volume analysé par le parent seul : en dessous, lancer des processus coûte
#: plus cher qu'il ne rapporte (`spawn` relit tous les modules).
FORK_THRESHOLD: Final[int] = 128 * 1024
SPAWN_THRESHOLD: Final[int] = 1024 * 1024
#: Textes envoyés d'avance par processus (1 Mio au plus chacun) : un gros fichier en
#: tête ne laisse pas les autres processus inactifs, la mémoire reste bornée.
_AHEAD: Final[int] = 8
_CPU_QUOTA: Final[Path] = Path("/sys/fs/cgroup/cpu.max")
_ERROR: Final[str] = "scan impossible : entrée non analysable"

Task = Callable[..., Any]
_task: Task | None = None


def available_cpus(quota: Path = _CPU_QUOTA) -> int:
    """Cœurs utilisables : affinité du processus et quota du conteneur."""
    if hasattr(os, "sched_getaffinity"):
        cpus = len(os.sched_getaffinity(0))
    else:
        cpus = os.cpu_count() or 1
    try:
        limit, period = quota.read_text(encoding="ascii").split()
        if limit != "max":
            cpus = min(cpus, int(limit) // int(period))
    except (OSError, ValueError, ZeroDivisionError):
        pass  # pas de cgroup v2 : l'affinité suffit
    return max(1, cpus)


def default_jobs() -> int:
    """La moitié des cœurs utilisables, entre 1 et 4 : le poste reste utilisable."""
    return min(_DEFAULT_MAX_JOBS, max(1, available_cpus() // 2))


def checked_jobs(jobs: int) -> int:
    """Refuse un nombre de processus hors de ``1..MAX_JOBS``."""
    if type(jobs) is not int or not 1 <= jobs <= MAX_JOBS:
        raise ValueError("nombre de processus invalide")
    return jobs


def start_method() -> str:
    """``fork`` n'est sûr que sans autre fil d'exécution, et sous Linux."""
    if sys.platform == "linux" and threading.active_count() == 1:
        return "fork"
    return "spawn"


def _exit_with_parent() -> None:  # pragma: no cover - exécuté dans le processus fils
    parent = multiprocessing.parent_process()
    if parent is not None:
        wait([parent.sentinel])
        os._exit(1)


def _initialize(factory: Callable[..., Task], settings: tuple[Any, ...]) -> None:
    """Prépare un processus de travail."""
    global _task  # noqa: PLW0603 - état propre à chaque processus fils
    # Ctrl-C : le parent décide et arrête ses processus, sans trace du fils.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    threading.Thread(target=_exit_with_parent, daemon=True).start()
    _task = factory(*settings)


def _run(*arguments: Any) -> Any:
    if _task is None:
        raise ScanError(_ERROR)
    return _task(*arguments)


_safe_lock = threading.Lock()
_safe_users = 0
_safe_before: str | None = None


@contextmanager
def _safe_imports() -> Iterator[None]:
    """Les processus lancés ici n'importent rien depuis le dossier courant.

    L'environnement est commun à tous les fils : si plusieurs scans tournent
    ensemble, le premier pose la protection et seul le dernier la retire.
    """
    global _safe_users, _safe_before  # noqa: PLW0603 - compteur sous verrou
    with _safe_lock:
        if _safe_users == 0:
            _safe_before = os.environ.get("PYTHONSAFEPATH")
            os.environ["PYTHONSAFEPATH"] = "1"
        _safe_users += 1
    try:
        yield
    finally:
        with _safe_lock:
            _safe_users -= 1
            if _safe_users == 0:
                if _safe_before is None:
                    os.environ.pop("PYTHONSAFEPATH", None)
                else:
                    os.environ["PYTHONSAFEPATH"] = _safe_before


class OrderedPool:
    """Tâches parallèles, résultats dans l'ordre d'envoi, file bornée."""

    def __init__(
        self,
        jobs: int,
        method: str,
        factory: Callable[..., Task],
        settings: tuple[Any, ...],
        deadline: float | None = None,
    ) -> None:
        self._deadline = deadline
        self._waiting: deque[tuple[Any, Future[Any]]] = deque()
        self._limit = jobs * _AHEAD
        self._pool = ProcessPoolExecutor(
            max_workers=jobs,
            mp_context=multiprocessing.get_context(method),
            initializer=_initialize,
            initargs=(factory, settings),
        )

    def submit(self, label: Any, *arguments: Any) -> Iterator[tuple[Any, Any]]:
        """Envoie une tâche ; rend les résultats à reprendre pour libérer la file."""
        while len(self._waiting) >= self._limit:
            yield self._next()
        try:
            self._waiting.append((label, self._pool.submit(_run, *arguments)))
        except (OSError, RuntimeError):
            raise ScanError(_ERROR) from None

    def drain(self) -> Iterator[tuple[Any, Any]]:
        """Résultats restants."""
        while self._waiting:
            yield self._next()

    def _next(self) -> tuple[Any, Any]:
        label, future = self._waiting.popleft()
        # Un processus de travail contrôle lui-même le délai, sauf s'il est figé.
        remaining = (
            None if self._deadline is None else max(0.0, self._deadline - time.monotonic())
        )
        try:
            return label, future.result(timeout=remaining)
        except ScanError as exc:
            # Même message, sans la trace du processus fils.
            raise ScanError(str(exc)) from None
        except Exception:
            # Processus mort (mémoire, signal), figé ou en panne : jamais un fichier
            # tenu pour propre sans avoir été analysé.
            raise ScanError(_ERROR) from None

    def close(self, *, abort: bool) -> None:
        """Arrête les processus ; ``abort`` n'attend pas la fin des analyses."""
        if abort:
            # `_processes` est privé ; `kill_workers()` n'existe qu'en Python 3.14.
            for process in list((getattr(self._pool, "_processes", None) or {}).values()):
                try:
                    process.kill()
                except (OSError, ValueError):
                    pass  # déjà arrêté ou fermé : les suivants doivent l'être aussi
        self._pool.shutdown(wait=True, cancel_futures=True)


@contextmanager
def ordered_pool(
    jobs: int,
    method: str,
    factory: Callable[..., Task],
    *settings: Any,
    deadline: float | None = None,
) -> Iterator[OrderedPool]:
    """Processus de travail pour la durée du bloc, tués s'il se termine en erreur.

    ``deadline`` est une échéance ``time.monotonic()`` : aucun résultat n'est
    attendu au-delà.
    """
    with _safe_imports():
        try:
            pool = OrderedPool(jobs, method, factory, settings, deadline)
        except (OSError, ValueError, NotImplementedError):
            raise ScanError(_ERROR) from None
        try:
            yield pool
        except BaseException:
            pool.close(abort=True)
            raise
        pool.close(abort=False)


__all__ = [
    "FORK_THRESHOLD",
    "MAX_JOBS",
    "SPAWN_THRESHOLD",
    "OrderedPool",
    "available_cpus",
    "checked_jobs",
    "default_jobs",
    "ordered_pool",
    "start_method",
]
