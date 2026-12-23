"""Tests du ticket #111 — rate-limiting en fenêtre glissante.

Le ticket demande une fenêtre glissante par clé et par IP, un 429 avec
``Retry-After`` et une documentation de la limite mémoire (mono-processus).
Ces tests utilisent une horloge injectée pour être déterministes : ils
distinguent une vraie fenêtre glissante d'une fenêtre fixe (qui autoriserait
deux fois le budget à cheval sur deux fenêtres).

Preuves SAMM : module + ligne (voir ``docs/t111-samm.md``).
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from heimdall.vault import ratelimit as ratelimit_module
from heimdall.vault.database import db_session
from heimdall.vault.ratelimit import RateLimiter, SqliteRateLimiter


class SlidingWindowMemoryTests(unittest.TestCase):
    def test_budget_is_not_doubled_at_a_fixed_window_boundary(self) -> None:
        """Deux admissions à t=0/5 bloquent t=9, puis une seule passe à t=10.1."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=2,
            per_peer=100,
            global_limit=100,
            window_seconds=10,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
        now[0] = 5.0
        self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
        now[0] = 9.0
        allowed, retry = limiter.check("127.0.0.1", "key", "demo")
        self.assertFalse(allowed)
        self.assertEqual(retry, 1)
        # t=10.1 : l'admission de t=0 est sortie, celle de t=5 reste.
        now[0] = 10.1
        self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
        now[0] = 10.2
        allowed, retry = limiter.check("127.0.0.1", "key", "demo")
        self.assertFalse(allowed)
        self.assertEqual(retry, 5)

    def test_peek_is_read_only_and_returns_the_exact_retry_after(self) -> None:
        """``peek`` ne consomme rien et annonce le délai exact de la plus ancienne."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=100,
            per_peer=2,
            global_limit=100,
            window_seconds=10,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.check("127.0.0.1")[0])
        now[0] = 1.0
        self.assertTrue(limiter.check("127.0.0.1")[0])
        now[0] = 2.0
        allowed, retry = limiter.peek("127.0.0.1")
        self.assertFalse(allowed)
        self.assertEqual(retry, 8)
        # Le peek n'a pas consommé : le budget pair est toujours à 2, pas 3.
        self.assertEqual(limiter._buckets["anon_peer:127.0.0.1"].count, 2)

    def test_authenticated_key_budget_is_evaluated_first(self) -> None:
        """Une clé pleine est refusée sans consommer le budget global authentifié."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=1,
            per_peer=3,
            global_limit=100,
            window_seconds=10,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
        now[0] = 1.0
        self.assertFalse(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
        now[0] = 2.0
        self.assertFalse(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
        self.assertEqual(limiter._buckets["key:key"].count, 1)
        self.assertEqual(limiter._buckets["global"].count, 1)
        now[0] = 3.0
        allowed, retry = limiter.check_authenticated("127.0.0.1", "key", "demo")
        self.assertFalse(allowed)
        self.assertEqual(retry, 7)

    def test_anonymous_flood_does_not_block_authenticated_requests(self) -> None:
        """Le budget anonyme est séparé du budget authentifié (audit M-02)."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=2,
            per_peer=2,
            global_limit=2,
            window_seconds=10,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.check("127.0.0.1")[0])
        self.assertTrue(limiter.check("127.0.0.1")[0])
        self.assertFalse(limiter.check("127.0.0.1")[0])
        # Le flot anonyme a épuisé anon_peer/anon_global, pas key/global.
        self.assertTrue(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
        now[0] = 1.0
        self.assertTrue(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
        self.assertFalse(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])

    def test_clear_resets_every_budget(self) -> None:
        limiter = RateLimiter(
            per_key=1,
            per_peer=1,
            global_limit=1,
            window_seconds=10,
            clock=lambda: 0.0,
        )
        self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
        self.assertFalse(limiter.check("127.0.0.1", "key", "demo")[0])
        limiter.clear()
        self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])

    def test_rejected_distinct_key_hashes_do_not_create_buckets(self) -> None:
        """Un rejet global/pair ne laisse pas un bucket vide par hash évalué."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=1,
            per_peer=1,
            global_limit=1,
            window_seconds=10,
            clock=lambda: now[0],
        )
        self.assertTrue(limiter.check_authenticated("127.0.0.1", "key-0", "demo")[0])
        initial = set(limiter._buckets)
        for index in range(1, 500):
            now[0] = index * 0.001
            allowed, retry = limiter.check_authenticated("127.0.0.1", f"key-{index}", "demo")
            self.assertFalse(allowed)
            self.assertTrue(1 <= retry <= 10)
        self.assertEqual(set(limiter._buckets), initial)

    def test_rejected_request_prunes_expired_buckets(self) -> None:
        """La purge des budgets expirés a aussi lieu sur le chemin de rejet."""
        now = [0.0]
        limiter = RateLimiter(
            per_key=1,
            per_peer=100,
            global_limit=1,
            window_seconds=10,
            clock=lambda: now[0],
        )
        with patch.object(ratelimit_module, "_MAX_TRACKED_BUCKETS", 100):
            # Remplit des budgets clé distincts (check_key public supprimé, M-02).
            for index in range(10):
                self.assertTrue(limiter._evaluate([(f"key:key-{index}", 1)], now[0])[0])
            now[0] = 20.0
            self.assertTrue(limiter.check_authenticated("127.0.0.1", "key-new", "demo")[0])
            self.assertGreater(len(limiter._buckets), 5)
        with patch.object(ratelimit_module, "_MAX_TRACKED_BUCKETS", 5):
            allowed, _retry = limiter.check_authenticated("127.0.0.1", "key-other", "demo")
        self.assertFalse(allowed)
        self.assertLessEqual(len(limiter._buckets), 3)


class AuthenticatedPeerAndClockTests(unittest.TestCase):
    """Budget par pair authentifié (M-02) et recul d'horloge mémoire (F-15)."""

    def test_non_monotonic_clock_drops_every_future_hit(self) -> None:
        """Deque non trié [100, 50] à now=50 : le futur 100 n'est plus compté (F-15)."""
        now = [50.0]
        limiter = RateLimiter(
            per_key=100, per_peer=2, global_limit=100, window_seconds=10, clock=lambda: now[0]
        )
        bucket = limiter._ensure_bucket("anon_peer:10.0.0.7")
        bucket.hits.extend([100.0, 50.0])  # horloge reculée puis avancée
        limiter._prune_bucket(bucket, now[0])
        pruned = limiter._buckets["anon_peer:10.0.0.7"]
        self.assertEqual(list(pruned.hits), [50.0])
        # Un seul hit réel : la requête suivante passe, puis per_peer=2 est atteint.
        allowed, retry = limiter.check("10.0.0.7")
        self.assertTrue(allowed)
        self.assertEqual(retry, 0)
        allowed, retry = limiter.check("10.0.0.7")
        self.assertFalse(allowed)
        self.assertLessEqual(retry, 10)

    def test_no_public_key_only_budget_entry_point(self) -> None:
        """Aucune voie publique ne consomme le budget clé sans auth_peer ni global."""
        for cls in (RateLimiter, SqliteRateLimiter):
            with self.subTest(backend=cls.__name__):
                self.assertFalse(hasattr(cls, "check_key"))

    def _limiters(self, tmp: str, clock: object) -> list[RateLimiter | SqliteRateLimiter]:
        kwargs = {
            "per_key": 100,
            "per_peer": 2,
            "global_limit": 100,
            "window_seconds": 10,
            "clock": clock,
        }
        return [
            RateLimiter(**kwargs),  # type: ignore[arg-type]
            SqliteRateLimiter(Path(tmp) / "vault.db", **kwargs),  # type: ignore[arg-type]
        ]

    def test_distinct_keys_share_the_peer_budget_outside_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp, lambda: 1000.0):
                with self.subTest(backend=type(limiter).__name__):
                    self.assertTrue(limiter.check_authenticated("10.0.0.1", "k1", "demo")[0])
                    self.assertTrue(limiter.check_authenticated("10.0.0.1", "k2", "demo")[0])
                    self.assertFalse(limiter.check_authenticated("10.0.0.1", "k3", "demo")[0])
                    # Un autre pair n'est pas affecté.
                    self.assertTrue(limiter.check_authenticated("10.0.0.2", "k3", "demo")[0])
                    self.assertFalse(limiter.peek_authenticated("10.0.0.1")[0])

    def test_check_with_key_never_consumes_anonymous_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp, lambda: 1000.0):
                with self.subTest(backend=type(limiter).__name__):
                    self.assertTrue(limiter.check("10.0.0.5", "k1", "demo")[0])
                    self.assertTrue(limiter.check("10.0.0.5", "k2", "demo")[0])
                    # auth_peer (per_peer=2) plein, mais budget anonyme intact.
                    self.assertFalse(limiter.check("10.0.0.5", "k3", "demo")[0])
                    self.assertTrue(limiter.check("10.0.0.5")[0])
                    self.assertTrue(limiter.check("10.0.0.5")[0])
                    self.assertFalse(limiter.check("10.0.0.5")[0])

    def test_clock_rollback_ignores_future_hits_and_bounds_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            for limiter in self._limiters(tmp, lambda: now[0]):
                with self.subTest(backend=type(limiter).__name__):
                    now[0] = 1000.0
                    self.assertTrue(limiter.check_authenticated("10.0.0.9", "k", "demo")[0])
                    self.assertTrue(limiter.check_authenticated("10.0.0.9", "k", "demo")[0])
                    self.assertFalse(limiter.check_authenticated("10.0.0.9", "k", "demo")[0])
                    now[0] = 1000.0 - 3600.0
                    allowed, retry = limiter.check_authenticated("10.0.0.9", "k", "demo")
                    self.assertTrue(allowed)
                    self.assertEqual(retry, 0)
                    self.assertTrue(limiter.check_authenticated("10.0.0.9", "k", "demo")[0])
                    allowed, retry = limiter.check_authenticated("10.0.0.9", "k", "demo")
                    self.assertFalse(allowed)
                    self.assertLessEqual(retry, 10)


class ProjectBudgetTests(unittest.TestCase):
    """Budget par projet et exemption loopback d'``auth_peer`` (V-12, #286)."""

    def _limiters(self, tmp: str, **limits: int) -> list[RateLimiter | SqliteRateLimiter]:
        kwargs: dict = {
            "per_key": 100,
            "per_peer": 100,
            "per_project": 100,
            "global_limit": 100,
            "window_seconds": 10,
            "clock": lambda: 1000.0,
        }
        kwargs.update(limits)
        return [RateLimiter(**kwargs), SqliteRateLimiter(Path(tmp) / "vault.db", **kwargs)]

    def test_saturated_project_does_not_block_another_project(self) -> None:
        for peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            with tempfile.TemporaryDirectory() as tmp:
                for limiter in self._limiters(tmp, per_key=2, per_peer=4, per_project=4):
                    with self.subTest(backend=type(limiter).__name__, peer=peer):
                        for key in ("e1", "e1", "e2", "e2"):
                            self.assertTrue(limiter.check_authenticated(peer, key, "evil")[0])
                        allowed, retry = limiter.check_authenticated(peer, "e3", "evil")
                        self.assertFalse(allowed)
                        self.assertEqual(retry, 10)
                        self.assertTrue(limiter.peek_authenticated(peer)[0])
                        self.assertTrue(limiter.check_authenticated(peer, "v", "victim")[0])

    def test_many_keys_of_one_project_cannot_bypass_the_project_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp, per_project=3):
                with self.subTest(backend=type(limiter).__name__):
                    results = [
                        limiter.check_authenticated("127.0.0.1", f"k{index}", "evil")[0]
                        for index in range(10)
                    ]
                    self.assertEqual(results, [True] * 3 + [False] * 7)

    def test_global_budget_still_caps_all_projects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp, per_peer=1, global_limit=3):
                with self.subTest(backend=type(limiter).__name__):
                    for project in ("a", "b", "c"):
                        self.assertTrue(
                            limiter.check_authenticated("127.0.0.1", project, project)[0]
                        )
                    self.assertFalse(limiter.check_authenticated("127.0.0.1", "d", "d")[0])
                    self.assertFalse(limiter.peek_authenticated("127.0.0.1")[0])

    def test_project_rejection_consumes_no_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp, per_key=2, per_project=1, global_limit=2):
                with self.subTest(backend=type(limiter).__name__):
                    self.assertTrue(limiter.check_authenticated("127.0.0.1", "a", "evil")[0])
                    for _ in range(5):
                        self.assertFalse(limiter.check_authenticated("127.0.0.1", "b", "evil")[0])
                    self.assertTrue(limiter.check_authenticated("127.0.0.1", "v", "victim")[0])

    def test_authenticated_admission_requires_a_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for limiter in self._limiters(tmp):
                with self.subTest(backend=type(limiter).__name__):
                    with self.assertRaises(ValueError):
                        limiter.check("127.0.0.1", "key")

    def test_project_limit_must_be_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self._limiters(tmp, per_project=0)


class SlidingWindowSqliteTests(unittest.TestCase):
    def test_sqlite_budget_is_not_doubled_at_a_fixed_window_boundary(self) -> None:
        """La fenêtre glissante est aussi exacte avec le backend partagé SQLite."""
        with tempfile.TemporaryDirectory() as tmp:
            now = [0.0]
            limiter = SqliteRateLimiter(
                Path(tmp) / "vault.db",
                per_key=2,
                per_peer=100,
                global_limit=100,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
            now[0] = 5.0
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
            now[0] = 9.0
            allowed, retry = limiter.check("127.0.0.1", "key", "demo")
            self.assertFalse(allowed)
            self.assertEqual(retry, 1)
            now[0] = 10.1
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
            now[0] = 10.2
            allowed, retry = limiter.check("127.0.0.1", "key", "demo")
            self.assertFalse(allowed)
            self.assertEqual(retry, 5)

    def test_sqlite_peek_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = [0.0]
            limiter = SqliteRateLimiter(
                Path(tmp) / "vault.db",
                per_key=100,
                per_peer=2,
                global_limit=100,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check("127.0.0.1")[0])
            self.assertTrue(limiter.peek("127.0.0.1")[0])
            self.assertTrue(limiter.check("127.0.0.1")[0])
            allowed, retry = limiter.peek("127.0.0.1")
            self.assertFalse(allowed)
            self.assertEqual(retry, 10)

    def test_sqlite_peer_and_global_are_consumed_on_key_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = [0.0]
            limiter = SqliteRateLimiter(
                Path(tmp) / "vault.db",
                per_key=1,
                per_peer=3,
                global_limit=100,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
            now[0] = 1.0
            self.assertFalse(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
            now[0] = 2.0
            self.assertFalse(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
            now[0] = 3.0
            allowed, retry = limiter.check_authenticated("127.0.0.1", "key", "demo")
            self.assertFalse(allowed)
            self.assertEqual(retry, 7)

    def test_sqlite_rejected_flood_from_distinct_peers_keeps_table_bounded(self) -> None:
        """Un flot de rejets de pairs neufs ne fait pas croître la table sans borne."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            now = [0.0]
            limiter = SqliteRateLimiter(
                db_path,
                per_key=1,
                per_peer=3,
                global_limit=5,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check("10.0.0.0", "key", "demo")[0])
            rejected = 0
            for index in range(1, 2000):
                now[0] = index * 0.5
                allowed, retry = limiter.check(f"10.0.{index // 250}.{index % 250}", "key", "demo")
                if not allowed:
                    rejected += 1
                    self.assertTrue(1 <= retry <= 10)
            self.assertGreater(rejected, 1500)
            with db_session(db_path) as conn:
                rows = conn.execute("SELECT COUNT(*) FROM rate_limit_hits").fetchone()[0]
            self.assertLessEqual(rows, 40)

    def test_sqlite_authenticated_reject_flood_keeps_table_bounded(self) -> None:
        """Budget clé plein : les rejets ne dépassent pas la somme des budgets."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            now = [0.0]
            limiter = SqliteRateLimiter(
                db_path,
                per_key=1,
                per_peer=3,
                global_limit=5,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check_authenticated("127.0.0.1", "key", "demo")[0])
            for index in range(1, 500):
                now[0] = index * 0.001
                allowed, retry = limiter.check_authenticated("127.0.0.1", "key", "demo")
                self.assertFalse(allowed)
                self.assertTrue(1 <= retry <= 10)
            with db_session(db_path) as conn:
                rows = conn.execute("SELECT COUNT(*) FROM rate_limit_hits").fetchone()[0]
            self.assertLessEqual(rows, 1 + 3 + 5)

    def test_sqlite_clock_rollback_bounds_retry_after(self) -> None:
        """Un recul d'horloge ne prolonge pas le blocage au-delà de la fenêtre (F-15)."""
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            limiter = SqliteRateLimiter(
                Path(tmp) / "vault.db",
                per_key=1,
                per_peer=1,
                global_limit=1,
                window_seconds=10,
                clock=lambda: now[0],
            )
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
            now[0] = 1000.0 - 3600.0
            # Les admissions « futures » sont ignorées : pas de blocage à tort.
            allowed, retry = limiter.check("127.0.0.1", "key", "demo")
            self.assertTrue(allowed)
            self.assertEqual(retry, 0)
            allowed, retry = limiter.check("127.0.0.1", "key", "demo")
            self.assertFalse(allowed)
            self.assertLessEqual(retry, 10)

    def test_sqlite_clear_resets_every_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            limiter = SqliteRateLimiter(
                Path(tmp) / "vault.db",
                per_key=1,
                per_peer=1,
                global_limit=1,
                window_seconds=10,
                clock=lambda: 0.0,
            )
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
            self.assertFalse(limiter.check("127.0.0.1", "key", "demo")[0])
            limiter.clear()
            self.assertTrue(limiter.check("127.0.0.1", "key", "demo")[0])
