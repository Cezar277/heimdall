"""Tests du ticket #113 — journal d'audit du Vault.

Couvre les exigences du sous-ticket :

- un événement par accès, refus 401/403 et limitations 429 compris ;
- aucun secret, aucune clé API complète et aucun corps de requête dans le
  journal ;
- chaînage par hash et détection d'altération ;
- fail-closed si l'écriture d'audit échoue ;
- consultation et vérification par la CLI ``heimdall vault audit`` ;
- backend SQLite partagé entre workers et backend mémoire pour les tests.

Preuves SAMM : module + ligne (voir ``docs/t113-samm.md``).
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from typer.testing import CliRunner

from heimdall.cli.main import app as cli_app
from heimdall.vault import audit as audit_module
from heimdall.vault.app import VaultSettings, create_app
from heimdall.vault.audit import InMemoryAuditLog, SqliteAuditLog
from heimdall.vault.crypto import (
    VaultCipher,
    generate_api_key,
    generate_encryption_key,
    generate_server_hmac_key,
)
from heimdall.vault.database import DatabaseUnavailableError, db_session, init_db
from heimdall.vault.store import InMemorySecretStore, SqliteSecretStore

PEPPER = "t113_pepper_value_0123456789abcdef"
CANARY_VALUE = "canary-secret-value-t113-never-in-audit"


def _memory_app(**settings: object):
    """Application mémoire isolée (journal d'audit en mémoire)."""
    return create_app(VaultSettings(api_key_pepper=PEPPER, **settings))


def _sqlite_app(tmp: str, name: str = "vault.db", **settings: object):
    """Application SQLite isolée (journal d'audit persistant)."""
    db_path = Path(tmp) / name
    return create_app(
        VaultSettings(
            db_path=str(db_path),
            storage_backend="sqlite",
            kek=generate_encryption_key(),
            api_key_pepper=PEPPER,
            **settings,
        )
    )


def _client(app):
    return AsyncClient(
        transport=ASGITransport(app=app, client=("127.0.0.1", 54321)),
        base_url="http://127.0.0.1:8443",
    )


class AuditTrailTests(unittest.IsolatedAsyncioTestCase):
    async def test_list_is_audited_with_its_requested_project_target(self) -> None:
        """GET /secrets?project= : la cible est le projet demandé, même en 401."""
        app = _memory_app()
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        async with _client(app) as client:
            allowed = await client.get(
                "/api/v1/secrets",
                params={"project": "demo"},
                headers={"X-Heimdall-API-Key": key},
            )
            forbidden = await client.get(
                "/api/v1/secrets",
                params={"project": "other"},
                headers={"X-Heimdall-API-Key": key},
            )
            anonymous = await client.get("/api/v1/secrets", params={"project": "demo"})
            anonymous_invalid = await client.get(
                "/api/v1/secrets", params={"project": "INVALID!"}
            )
        self.assertEqual(
            [
                allowed.status_code,
                forbidden.status_code,
                anonymous.status_code,
                anonymous_invalid.status_code,
            ],
            [200, 403, 401, 401],
        )
        events = app.state.audit_log.list_events(limit=10)
        self.assertEqual(
            [(event["status_code"], event["target"]) for event in events],
            [(200, "demo"), (403, "other"), (401, "demo"), (401, None)],
        )
        self.assertNotIn(key, json.dumps(events))
        self.assertNotIn("INVALID!", json.dumps(events))

    async def test_success_and_auth_rejections_are_audited(self) -> None:
        """Chaque accès produit un événement : 200, 404, 403 et 401 compris."""
        app = _memory_app()
        key = generate_api_key()
        key_id = app.state.register_api_key(key, "demo")
        async with _client(app) as client:
            health = await client.get("/api/v1/health")
            allowed = await client.get(
                "/api/v1/secrets/demo/dev/TOKEN",
                headers={"X-Heimdall-API-Key": key},
            )
            forbidden = await client.get(
                "/api/v1/secrets/other/dev/TOKEN",
                headers={"X-Heimdall-API-Key": key},
            )
            missing = await client.get("/api/v1/secrets/demo/dev/TOKEN")
            unknown = await client.get(
                "/api/v1/secrets/demo/dev/TOKEN",
                headers={"X-Heimdall-API-Key": "unknown-key-value"},
            )

        self.assertEqual(
            [health.status_code, allowed.status_code, forbidden.status_code, missing.status_code,
             unknown.status_code],
            [200, 404, 403, 401, 401],
        )
        events = app.state.audit_log.list_events(limit=10)
        self.assertEqual([event["status_code"] for event in events], [200, 404, 403, 401, 401])
        self.assertEqual(events[0]["outcome"], "allowed")
        self.assertEqual(events[2]["outcome"], "forbidden")
        self.assertEqual(events[2]["project"], "demo")
        self.assertEqual(events[1]["key_id"], key_id)
        self.assertEqual(events[2]["key_id"], key_id)
        self.assertEqual(events[3]["outcome"], "unauthenticated")
        self.assertIsNone(events[3]["key_fingerprint"])
        self.assertIsNotNone(events[4]["key_fingerprint"])
        self.assertIsNone(events[4]["key_id"])
        self.assertNotIn(key, json.dumps(events))
        self.assertNotIn("unknown-key-value", json.dumps(events))

    async def test_health_with_key_is_correlated_without_consuming_key_budget(self) -> None:
        """Health reste public : la clé est corrélée dans l'audit, pas consommée."""
        app = _memory_app(
            rate_limit_per_key=1,
            rate_limit_per_peer=100,
            rate_limit_global=100,
        )
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        async with _client(app) as client:
            health = await client.get(
                "/api/v1/health", headers={"X-Heimdall-API-Key": key}
            )
            read = await client.get(
                "/api/v1/secrets/demo/dev/TOKEN",
                headers={"X-Heimdall-API-Key": key},
            )
        self.assertEqual(health.status_code, 200)
        self.assertEqual(read.status_code, 404)
        events = app.state.audit_log.list_events(limit=10)
        self.assertEqual([event["status_code"] for event in events], [200, 404])
        self.assertIsNotNone(events[0]["key_fingerprint"])
        self.assertEqual(len(events[0]["key_fingerprint"]), 16)
        self.assertNotIn(key, json.dumps(events))

    async def test_rate_limited_requests_are_audited(self) -> None:
        """Un 429 de débit est journalisé avec l'outcome ``rate_limited``."""
        app = _memory_app(
            rate_limit_per_key=1,
            rate_limit_per_peer=100,
            rate_limit_global=100,
        )
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        async with _client(app) as client:
            first = await client.get(
                "/api/v1/secrets/demo/dev/TOKEN",
                headers={"X-Heimdall-API-Key": key},
            )
            limited = await client.get(
                "/api/v1/secrets/demo/dev/TOKEN",
                headers={"X-Heimdall-API-Key": key},
            )
        self.assertEqual(first.status_code, 404)
        self.assertEqual(limited.status_code, 429)
        retry_after = int(limited.headers["Retry-After"])
        self.assertGreaterEqual(retry_after, 1)
        self.assertLessEqual(retry_after, 3600)
        events = app.state.audit_log.list_events(limit=10)
        self.assertEqual([event["status_code"] for event in events], [404, 429])
        self.assertEqual(events[1]["outcome"], "rate_limited")

    async def test_audit_never_contains_a_secret_value_or_raw_key(self) -> None:
        """Le corps POST et la clé brute ne sont jamais persistés dans l'audit."""
        with tempfile.TemporaryDirectory() as tmp:
            app = _sqlite_app(tmp)
            key = generate_api_key()
            app.state.register_api_key(key, "demo")
            async with _client(app) as client:
                created = await client.post(
                    "/api/v1/secrets",
                    json={
                        "project": "demo",
                        "env": "dev",
                        "name": "AUDITED_TOKEN",
                        "value": CANARY_VALUE,
                    },
                    headers={"X-Heimdall-API-Key": key},
                )
                self.assertEqual(created.status_code, 201, created.text)
                read = await client.get(
                    "/api/v1/secrets/demo/dev/AUDITED_TOKEN",
                    headers={"X-Heimdall-API-Key": key},
                )
                self.assertEqual(read.status_code, 200, read.text)
            serialized = json.dumps(app.state.audit_log.list_events(limit=100))
        self.assertNotIn(CANARY_VALUE, serialized)
        self.assertNotIn(key, serialized)
        self.assertIn("AUDITED_TOKEN", serialized)

    async def test_sqlite_chain_detects_tampering(self) -> None:
        """Modifier une ligne casse la chaîne et localise l'événement altéré."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            app = _sqlite_app(tmp)
            async with _client(app) as client:
                for _ in range(3):
                    self.assertEqual((await client.get("/api/v1/health")).status_code, 200)
            self.assertEqual(app.state.audit_log.verify_chain(), (True, None))
            with db_session(db_path) as conn:
                conn.execute("UPDATE audit_events SET status_code = 500 WHERE id = 2")
            self.assertEqual(app.state.audit_log.verify_chain(), (False, 2))

    async def test_audit_failure_is_fail_closed(self) -> None:
        """Si l'audit échoue, l'accès n'est pas servi : 503 générique."""
        app = _memory_app()

        async def failing_record(**kwargs: object) -> None:
            raise RuntimeError("journal indisponible")

        with patch.object(app.state.audit_log, "record", failing_record):
            async with _client(app) as client:
                response = await client.get("/api/v1/health")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"code": "unavailable", "message": "Service indisponible"},
        )
        self.assertEqual(response.headers["Retry-After"], "1")
        self.assertEqual(response.headers["Connection"], "close")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    async def test_audit_database_unavailable_is_503_not_500(self) -> None:
        """Une panne SQLite du journal est un 503 contractuel, jamais un 500."""
        app = _memory_app()

        async def failing_record(**kwargs: object) -> None:
            raise DatabaseUnavailableError("stockage indisponible")

        with patch.object(app.state.audit_log, "record", failing_record):
            async with _client(app) as client:
                response = await client.get("/api/v1/health")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"code": "unavailable", "message": "Service indisponible"},
        )
        self.assertEqual(response.headers["Retry-After"], "1")

    async def test_inner_database_unavailable_is_503_not_500(self) -> None:
        """Une panne du rate-limiter est traduite en 503 par la couche disponibilité."""
        app = _memory_app()

        def failing_peek(peer: str) -> tuple[bool, int]:
            raise DatabaseUnavailableError("stockage indisponible")

        with patch.object(app.state.rate_limiter, "peek", failing_peek):
            async with _client(app) as client:
                response = await client.get("/api/v1/health")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"code": "unavailable", "message": "Service indisponible"},
        )
        events = app.state.audit_log.list_events(limit=1)
        self.assertEqual(events[0]["status_code"], 503)

    async def test_sqlite_audit_log_is_shared_between_workers(self) -> None:
        """Deux instances sur la même base partagent le journal et sa chaîne."""
        with tempfile.TemporaryDirectory() as tmp:
            first = _sqlite_app(tmp, name="shared.db")
            second = _sqlite_app(tmp, name="shared.db")
            async with _client(first) as client:
                self.assertEqual((await client.get("/api/v1/health")).status_code, 200)
            async with _client(second) as client:
                self.assertEqual((await client.get("/api/v1/health")).status_code, 200)
            events = first.state.audit_log.list_events(limit=10)
            self.assertEqual(len(events), 2)
            self.assertEqual(first.state.audit_log.verify_chain(), (True, None))

    async def test_audit_sanitizes_control_characters(self) -> None:
        """Les retours à la ligne et contrôles ne peuvent pas injecter de lignes."""
        app = _memory_app()
        await app.state.audit_log.record(
            peer="127.0.0.1\nINJECTED",
            action="GET /x\r\nINJECTED",
            target="a\nb",
            status_code=200,
            key_fingerprint_value="0123456789abcdef",
            key_id="key_0123456789abcdef0123456789abcdef\nINJECTED",
            project="p\r\nq",
        )
        event = app.state.audit_log.list_events(limit=1)[0]
        for field in ("peer", "action", "target", "project", "key_id"):
            value = event[field]
            if value is not None:
                self.assertNotIn("\n", value)
                self.assertNotIn("\r", value)
        self.assertEqual(event["key_fingerprint"], "0123456789abcdef")
        self.assertEqual(event["key_id"], "key_0123456789abcdef0123456789abcdef")

    async def test_list_events_filters_and_bounds(self) -> None:
        """Le listage borne le nombre d'événements et filtre par projet."""
        app = _memory_app()
        for index in range(5):
            await app.state.audit_log.record(
                peer="127.0.0.1",
                action=f"GET /{index}",
                target=None,
                status_code=200,
                project="demo" if index % 2 == 0 else "other",
            )
        self.assertEqual(len(app.state.audit_log.list_events(limit=2)), 2)
        demo = app.state.audit_log.list_events(limit=10, project="demo")
        self.assertEqual([event["action"] for event in demo], ["GET /0", "GET /2", "GET /4"])

    async def test_list_events_limit_is_bounded_like_sqlite(self) -> None:
        """Mémoire : >MAX_LIST_LIMIT borné, <=0 normalisé à 1 (parité SQLite)."""
        app = _memory_app()
        for index in range(audit_module.MAX_LIST_LIMIT + 5):
            await app.state.audit_log.record(
                peer="127.0.0.1",
                action=f"GET /{index}",
                target=None,
                status_code=200,
            )
        events = app.state.audit_log.list_events(limit=100_000)
        self.assertEqual(len(events), audit_module.MAX_LIST_LIMIT)
        self.assertEqual(events[-1]["action"], f"GET /{audit_module.MAX_LIST_LIMIT + 4}")
        for limit in (0, -5):
            with self.subTest(limit=limit):
                bounded = app.state.audit_log.list_events(limit=limit)
                self.assertEqual(len(bounded), 1)
                self.assertEqual(bounded[0]["action"], f"GET /{audit_module.MAX_LIST_LIMIT + 4}")

    async def test_list_events_limit_parity_between_memory_and_sqlite(self) -> None:
        """Le bornage mémoire et SQLite reste identique, y compris aux extrêmes."""
        with tempfile.TemporaryDirectory() as tmp:
            memory = _memory_app()
            sqlite = _sqlite_app(tmp)
            for index in range(5):
                for app in (memory, sqlite):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /{index}",
                        target=None,
                        status_code=200,
                    )
            with patch.object(audit_module, "MAX_LIST_LIMIT", 3):
                for limit in (100, 3, 1, 0, -2):
                    with self.subTest(limit=limit):
                        memory_events = memory.state.audit_log.list_events(limit=limit)
                        sqlite_events = sqlite.state.audit_log.list_events(limit=limit)
                        self.assertEqual(
                            [event["action"] for event in memory_events],
                            [event["action"] for event in sqlite_events],
                        )
                        self.assertLessEqual(len(memory_events), 3)


class AuditRetentionTests(unittest.IsolatedAsyncioTestCase):
    async def test_memory_retention_bounds_growth_and_preserves_chain(self) -> None:
        """Au-delà du seuil, les plus anciens événements sont purgés, chaîne valide."""
        app = _memory_app()
        with patch.object(audit_module, "MAX_AUDIT_EVENTS", 5):
            for index in range(8):
                await app.state.audit_log.record(
                    peer="127.0.0.1",
                    action=f"GET /{index}",
                    target=None,
                    status_code=200,
                    key_id="key_test",
                )
        events = app.state.audit_log.list_events(limit=100)
        self.assertEqual([event["action"] for event in events], [f"GET /{i}" for i in range(3, 8)])
        self.assertEqual(app.state.audit_log.pruned_count(), 3)
        self.assertEqual(app.state.audit_log.verify_chain(), (True, None))
        self.assertNotEqual(events[0]["previous_hash"], audit_module.GENESIS_HASH)

    async def test_memory_ids_stay_unique_and_monotonic_after_prune(self) -> None:
        """Après purge, les nouveaux ids ne réutilisent jamais un id déjà attribué."""
        app = _memory_app()
        with patch.object(audit_module, "MAX_AUDIT_EVENTS", 5):
            for index in range(8):
                await app.state.audit_log.record(
                    peer="127.0.0.1",
                    action=f"GET /{index}",
                    target=None,
                    status_code=200,
                    key_id="key_test",
                )
        ids = [event["id"] for event in app.state.audit_log.list_events(limit=100)]
        self.assertEqual(ids, [4, 5, 6, 7, 8])
        self.assertEqual(app.state.audit_log.verify_chain(), (True, None))

    async def test_sqlite_retention_bounds_growth_and_preserves_chain(self) -> None:
        """La purge SQLite avance un point de contrôle et garde la chaîne vérifiable."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            app = _sqlite_app(tmp)
            with patch.object(audit_module, "MAX_AUDIT_EVENTS", 5):
                for index in range(8):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /{index}",
                        target=None,
                        status_code=200,
                        key_id="key_test",
                    )
            events = app.state.audit_log.list_events(limit=100)
            self.assertEqual(
                [event["action"] for event in events],
                [f"GET /{i}" for i in range(3, 8)],
            )
            self.assertEqual(app.state.audit_log.count(), 5)
            self.assertEqual(app.state.audit_log.pruned_count(), 3)
            self.assertEqual(app.state.audit_log.verify_chain(), (True, None))
            self.assertNotEqual(events[0]["previous_hash"], audit_module.GENESIS_HASH)
            with db_session(db_path) as conn:
                conn.execute("UPDATE audit_events SET status_code = 500 WHERE id = 5")
            self.assertEqual(app.state.audit_log.verify_chain(), (False, 5))

    async def test_sqlite_prune_handles_large_excess_in_batches(self) -> None:
        """Une purge avec ``excess >> 1`` reste bornée et préserve la chaîne."""
        with tempfile.TemporaryDirectory() as tmp:
            app = _sqlite_app(tmp)
            with patch.object(audit_module, "MAX_AUDIT_EVENTS", 1_000):
                for index in range(50):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /{index}",
                        target=None,
                        status_code=200,
                        key_id="key_test",
                    )
            with (
                patch.object(audit_module, "MAX_AUDIT_EVENTS", 5),
                patch.object(audit_module, "_PRUNE_BATCH_SIZE", 7),
            ):
                await app.state.audit_log.record(
                    peer="127.0.0.1",
                    action="GET /final",
                    target=None,
                    status_code=200,
                    key_id="key_test",
                )
            self.assertEqual(app.state.audit_log.count(), 5)
            self.assertEqual(app.state.audit_log.verify_chain(), (True, None))

    async def test_sqlite_tampering_first_retained_row_is_located_after_prune(self) -> None:
        """Après purge, le premier événement retenu est ancré au point de contrôle."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            app = _sqlite_app(tmp)
            with patch.object(audit_module, "MAX_AUDIT_EVENTS", 5):
                for index in range(8):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /{index}",
                        target=None,
                        status_code=200,
                        key_id="key_test",
                    )
            with db_session(db_path) as conn:
                checkpoint = conn.execute(
                    "SELECT checkpoint_hash, pruned_events FROM audit_chain_state WHERE id = 1"
                ).fetchone()
                first_retained = conn.execute(
                    "SELECT id FROM audit_events ORDER BY id ASC LIMIT 1"
                ).fetchone()
            self.assertEqual(int(checkpoint["pruned_events"]), 3)
            self.assertNotEqual(checkpoint["checkpoint_hash"], audit_module.GENESIS_HASH)
            self.assertEqual(first_retained["id"], 4)
            self.assertEqual(app.state.audit_log.verify_chain(), (True, None))
            with db_session(db_path) as conn:
                conn.execute(
                    "UPDATE audit_events SET previous_hash = ? WHERE id = 4",
                    (audit_module.GENESIS_HASH,),
                )
            self.assertEqual(app.state.audit_log.verify_chain(), (False, 4))

    async def test_rejection_flood_does_not_prune_authenticated_events(self) -> None:
        """Audit M-03 : les 401/429 ont leur rétention et ne purgent pas les accès."""
        app = _memory_app()
        with (
            patch.object(audit_module, "MAX_AUDIT_EVENTS", 2),
            patch.object(audit_module, "MAX_REJECTION_EVENTS", 2),
        ):
            for index in range(2):
                await app.state.audit_log.record(
                    peer="127.0.0.1",
                    action=f"GET /auth/{index}",
                    target=None,
                    status_code=200,
                    key_id="key_test",
                )
            for index in range(10):
                await app.state.audit_log.record(
                    peer="127.0.0.1",
                    action=f"GET /rejection/{index}",
                    target=None,
                    status_code=401,
                )
        actions = [event["action"] for event in app.state.audit_log.list_events(limit=100)]
        self.assertIn("GET /auth/0", actions)
        self.assertIn("GET /auth/1", actions)
        self.assertNotIn("GET /rejection/0", actions)
        self.assertEqual(app.state.audit_log.verify_chain(), (True, None))

    async def test_sqlite_rejection_flood_does_not_prune_authenticated_events(self) -> None:
        """Même séparation de rétention sur le backend SQLite."""
        with tempfile.TemporaryDirectory() as tmp:
            app = _sqlite_app(tmp)
            with (
                patch.object(audit_module, "MAX_AUDIT_EVENTS", 2),
                patch.object(audit_module, "MAX_REJECTION_EVENTS", 2),
            ):
                for index in range(2):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /auth/{index}",
                        target=None,
                        status_code=200,
                        key_id="key_test",
                    )
                for index in range(10):
                    await app.state.audit_log.record(
                        peer="127.0.0.1",
                        action=f"GET /rejection/{index}",
                        target=None,
                        status_code=401,
                    )
            actions = [
                event["action"] for event in app.state.audit_log.list_events(limit=100)
            ]
            self.assertIn("GET /auth/0", actions)
            self.assertIn("GET /auth/1", actions)
            self.assertNotIn("GET /rejection/0", actions)
            self.assertEqual(app.state.audit_log.verify_chain(), (True, None))

    async def test_sqlite_chain_is_hmac_keyed(self) -> None:
        """Audit F-16 : une autre clé HMAC invalide la vérification de chaîne."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            app = _sqlite_app(tmp)
            await app.state.audit_log.record(
                peer="127.0.0.1",
                action="GET /auth",
                target=None,
                status_code=200,
            )
            other = SqliteAuditLog(
                db_path, create=False, hmac_key=b"x" * 32
            )
            self.assertEqual(other.verify_chain(), (False, 1))

    def test_init_db_recreates_audit_tables_on_pre_t39_database(self) -> None:
        """Une base antérieure à #39 reçoit les tables de débit, d'audit et d'état."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            with db_session(db_path) as conn:
                conn.execute("DROP TABLE audit_chain_state")
                conn.execute("DROP TABLE audit_events")
                conn.execute("DROP TABLE rate_limit_hits")
            init_db(db_path)
            with db_session(db_path) as conn:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
        self.assertTrue(
            {"rate_limit_hits", "audit_events", "audit_chain_state"}.issubset(tables)
        )


class AuditCliTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "vault.db"
        self.app = _sqlite_app(self._tmp.name)
        self.key = generate_api_key()
        self.app.state.register_api_key(self.key, "demo")
        async with _client(self.app) as client:
            self.assertEqual((await client.get("/api/v1/health")).status_code, 200)
            self.assertEqual(
                (
                    await client.get(
                        "/api/v1/secrets/demo/dev/TOKEN",
                        headers={"X-Heimdall-API-Key": self.key},
                    )
                ).status_code,
                404,
            )
            self.assertEqual(
                (await client.get("/api/v1/secrets/demo/dev/TOKEN")).status_code,
                401,
            )
        self.runner = CliRunner()

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    def test_list_displays_events_without_secret_or_raw_key(self) -> None:
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "list", "--db-path", str(self.db_path), "--limit", "10"],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("allowed", result.output)
        self.assertIn("unauthenticated", result.output)
        self.assertIn("cle_id=key_", result.output)
        self.assertNotIn(self.key, result.output)

    def test_list_json_is_machine_readable(self) -> None:
        result = self.runner.invoke(
            cli_app,
            [
                "vault",
                "audit",
                "list",
                "--db-path",
                str(self.db_path),
                "--json",
            ],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        events = json.loads(result.output)
        self.assertEqual([event["status_code"] for event in events], [200, 404, 401])
        self.assertNotIn(self.key, result.output)

    def test_verify_reports_a_valid_chain(self) -> None:
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "verify", "--db-path", str(self.db_path)],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("valide", result.output)

    def test_verify_without_resolvable_key_exits_2_explicitly(self) -> None:
        """Sans clé d'audit résolvable : code 2 explicite, jamais « chaîne invalide »."""
        env = {
            "HEIMDALL_VAULT_AUDIT_HMAC_KEY": None,
            "HEIMDALL_VAULT_KEK": None,
            "HEIMDALL_VAULT_MASTER_KEY": None,
            "HEIMDALL_VAULT_KEK_SALT": None,
        }
        for command in ("verify", "list"):
            with self.subTest(command=command):
                result = self.runner.invoke(
                    cli_app,
                    ["vault", "audit", command, "--db-path", str(self.db_path)],
                    env=env,
                )
                self.assertEqual(result.exit_code, 2, result.output)
                self.assertIn("clé HMAC d'audit indisponible", result.output)
                self.assertNotIn("invalide", result.output.replace("indisponible", ""))

    def test_empty_audit_key_env_is_explicit_error_not_derived_fallback(self) -> None:
        """HEIMDALL_VAULT_AUDIT_HMAC_KEY vide : code 2, jamais repli sur la clé dérivée."""
        for command in ("verify", "list"):
            with self.subTest(command=command):
                result = self.runner.invoke(
                    cli_app,
                    ["vault", "audit", command, "--db-path", str(self.db_path)],
                    env={"HEIMDALL_VAULT_AUDIT_HMAC_KEY": ""},
                )
                self.assertEqual(result.exit_code, 2, result.output)
                self.assertIn("clé HMAC d'audit indisponible", result.output)

    def test_verify_reports_tampering(self) -> None:
        with db_session(self.db_path) as conn:
            conn.execute("UPDATE audit_events SET status_code = 500 WHERE id = 1")
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "verify", "--db-path", str(self.db_path)],
        )
        self.assertEqual(result.exit_code, 1)
        self.assertIn("invalide", result.output)

    def test_missing_database_fails_without_creating_it(self) -> None:
        missing = Path(self._tmp.name) / "absent.db"
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "list", "--db-path", str(missing)],
        )
        self.assertEqual(result.exit_code, 1)
        self.assertIn("introuvable", result.output)
        self.assertFalse(missing.exists())

    def test_verify_on_deleted_database_fails_without_creating_it(self) -> None:
        missing = Path(self._tmp.name) / "absent.db"
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "verify", "--db-path", str(missing)],
        )
        self.assertEqual(result.exit_code, 1)
        self.assertIn("introuvable", result.output)
        self.assertFalse(missing.exists())

    def test_verify_on_corrupt_database_fails_generically(self) -> None:
        corrupt = Path(self._tmp.name) / "corrupt.db"
        corrupt.write_bytes(b"corrupt-audit-canary" * 50)
        result = self.runner.invoke(
            cli_app,
            ["vault", "audit", "verify", "--db-path", str(corrupt)],
        )
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("échec de la vérification", result.output)
        self.assertNotIn("corrupt-audit-canary", result.output)
        self.assertNotIn(str(corrupt), result.output)
        self.assertNotIn("sqlite", result.output.lower())
        self.assertNotIn(self.key, result.output)

    def test_invalid_project_filter_is_a_usage_error(self) -> None:
        result = self.runner.invoke(
            cli_app,
            [
                "vault",
                "audit",
                "list",
                "--db-path",
                str(self.db_path),
                "--project",
                "INVALID!",
            ],
        )
        self.assertEqual(result.exit_code, 2)


class LegacyAuditChainTests(unittest.IsolatedAsyncioTestCase):
    """Base pré-F-16 (SHA-256 nu) : « migration requise », pas « chaîne invalide »."""

    async def test_legacy_sha256_chain_reports_migration_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            legacy = SqliteAuditLog(db_path, hmac_key=None)
            await legacy.record(peer="cli", action="GET", target=None, status_code=200)
            await legacy.record(peer="cli", action="GET", target=None, status_code=401)
            key = generate_server_hmac_key()
            current = SqliteAuditLog(db_path, create=False, hmac_key=key.encode())
            self.assertFalse(current.verify_chain()[0])
            self.assertTrue(current.is_legacy_sha256_chain())
            result = CliRunner().invoke(
                cli_app,
                ["vault", "audit", "verify", "--db-path", str(db_path)],
                env={"HEIMDALL_VAULT_AUDIT_HMAC_KEY": key},
            )
            self.assertEqual(result.exit_code, 1, result.output)
            self.assertIn("migration requise", result.output)
            self.assertNotIn("chaîne d'audit invalide", result.output)

    async def test_tampered_legacy_chain_is_still_reported_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            legacy = SqliteAuditLog(db_path, hmac_key=None)
            await legacy.record(peer="cli", action="GET", target=None, status_code=200)
            with db_session(db_path) as conn:
                conn.execute("UPDATE audit_events SET status_code = 500 WHERE id = 1")
            current = SqliteAuditLog(
                db_path, create=False, hmac_key=generate_server_hmac_key().encode()
            )
            self.assertFalse(current.is_legacy_sha256_chain())


class StoreLeastPrivilegeTests(unittest.TestCase):
    """Le store expose la sous-clé d'audit, jamais le chiffreur porteur de la KEK."""

    def test_stores_expose_audit_key_not_cipher(self) -> None:
        cipher = VaultCipher(os.urandom(32))
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            for store in (InMemorySecretStore(cipher=cipher), SqliteSecretStore(db_path, cipher)):
                with self.subTest(store=type(store).__name__):
                    self.assertFalse(hasattr(store, "cipher"))
                    self.assertEqual(store.audit_hmac_key(), cipher.audit_hmac_key())


class PreM03SchemaTests(unittest.TestCase):
    """Base sans colonne ``stream`` : « migration requise », pas un échec générique."""

    def test_cli_reports_schema_migration_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            with db_session(db_path) as conn:
                conn.execute("DROP INDEX IF EXISTS idx_audit_events_stream_id")
                conn.execute("ALTER TABLE audit_events DROP COLUMN stream")
            log = SqliteAuditLog(db_path, create=False, hmac_key=None)
            self.assertTrue(log.needs_schema_migration())
            for command in ("verify", "list"):
                with self.subTest(command=command):
                    result = CliRunner().invoke(
                        cli_app, ["vault", "audit", command, "--db-path", str(db_path)]
                    )
                    self.assertEqual(result.exit_code, 1, result.output)
                    self.assertIn("migration requise", result.output)
                    self.assertNotIn("échec", result.output)

    def test_missing_audit_table_reports_migration_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            with db_session(db_path) as conn:
                conn.execute("DROP TABLE audit_events")
            log = SqliteAuditLog(db_path, create=False, hmac_key=None)
            self.assertTrue(log.needs_schema_migration())
            result = CliRunner().invoke(
                cli_app, ["vault", "audit", "verify", "--db-path", str(db_path)]
            )
            self.assertEqual(result.exit_code, 1, result.output)
            self.assertIn("migration requise", result.output)

    def test_missing_rejection_state_table_reports_migration_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            with db_session(db_path) as conn:
                conn.execute("DROP TABLE audit_rejection_chain_state")
            log = SqliteAuditLog(db_path, create=False, hmac_key=None)
            self.assertTrue(log.needs_schema_migration())
            for command in ("verify", "list"):
                with self.subTest(command=command):
                    result = CliRunner().invoke(
                        cli_app, ["vault", "audit", command, "--db-path", str(db_path)]
                    )
                    self.assertEqual(result.exit_code, 1, result.output)
                    self.assertIn("migration requise", result.output)
                    self.assertNotIn("échec", result.output)


class AuditListStreamTests(unittest.IsolatedAsyncioTestCase):
    """Une inondation de rejets ne masque pas les accès (``--stream access``)."""

    async def test_rejection_flood_does_not_hide_access_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            key = generate_server_hmac_key()
            log = SqliteAuditLog(db_path, hmac_key=key.encode())
            for status in (200, 200):
                await log.record(
                    peer="cli",
                    action="GET",
                    target=None,
                    status_code=status,
                    key_id="key_test",
                )
            for _ in range(10):
                await log.record(peer="cli", action="GET", target=None, status_code=401)
            base = ["vault", "audit", "list", "--db-path", str(db_path), "--limit", "2", "--json"]
            env = {"HEIMDALL_VAULT_AUDIT_HMAC_KEY": key}
            flooded = CliRunner().invoke(cli_app, base, env=env)
            self.assertEqual(flooded.exit_code, 0, flooded.output)
            self.assertEqual({e["status_code"] for e in json.loads(flooded.output)}, {401})
            access = CliRunner().invoke(cli_app, [*base, "--stream", "access"], env=env)
            self.assertEqual(access.exit_code, 0, access.output)
            self.assertEqual([e["status_code"] for e in json.loads(access.output)], [200, 200])
            bad = CliRunner().invoke(cli_app, [*base, "--stream", "other"], env=env)
            self.assertEqual(bad.exit_code, 2, bad.output)


class InMemoryAuditListStreamTests(unittest.IsolatedAsyncioTestCase):
    """Parité mémoire/SQLite : filtre ``stream`` sous inondation de rejets."""

    async def test_rejection_flood_does_not_hide_access_events_in_memory(self) -> None:
        log = InMemoryAuditLog(hmac_key=generate_server_hmac_key().encode())
        for _ in range(2):
            await log.record(
                peer="cli",
                action="GET",
                target=None,
                status_code=200,
                key_id="key_test",
            )
        for _ in range(10):
            await log.record(peer="cli", action="GET", target=None, status_code=401)
        flooded = log.list_events(limit=2)
        self.assertEqual({e["status_code"] for e in flooded}, {401})
        access = log.list_events(limit=2, stream="access")
        self.assertEqual([e["status_code"] for e in access], [200, 200])
        rejection = log.list_events(limit=2, stream="rejection")
        self.assertEqual({e["status_code"] for e in rejection}, {401})
        with self.assertRaises(ValueError):
            log.list_events(stream="other")


class PreM03HistoryStreamTests(unittest.IsolatedAsyncioTestCase):
    """Historique pré-M-03 : chaîne unique conservée dans ``access``, sans backfill."""

    async def test_legacy_single_chain_stays_verifiable_after_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "vault.db"
            init_db(db_path)
            key = generate_server_hmac_key().encode()
            log = SqliteAuditLog(db_path, hmac_key=key)
            # Avant M-03 : une seule chaîne, rejets compris.
            with patch.object(audit_module, "_REJECTION_STATUS_CODES", frozenset()):
                for status in (200, 401, 200, 429, 200):
                    await log.record(
                        peer="cli",
                        action="GET",
                        target=None,
                        status_code=status,
                        key_id="key_test",
                    )
            with db_session(db_path) as conn:
                SqliteAuditLog._ensure_stream_column(conn)
                streams = {
                    str(row[0])
                    for row in conn.execute("SELECT DISTINCT stream FROM audit_events")
                }
            self.assertEqual(streams, {"access"})
            self.assertEqual(log.verify_chain(), (True, None))
            # Un reclassement des anciens rejets casserait la chaîne : preuve
            # que l'absence de backfill est le seul choix sûr.
            with db_session(db_path) as conn:
                conn.execute(
                    "UPDATE audit_events SET stream = 'rejection' WHERE status_code IN (401, 429)"
                )
            self.assertFalse(log.verify_chain()[0])


class UnauthenticatedEvictionTests(unittest.IsolatedAsyncioTestCase):
    """V-08 : seul un événement authentifié (ou interne) entre dans ``access``."""

    @staticmethod
    def _stream(app, name: str) -> list[dict]:
        return app.state.audit_log.list_events(limit=1000, stream=name)

    async def _flood_keeps_authenticated_events(self, app) -> None:
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        auth = {"X-Heimdall-API-Key": key}
        secret = {"project": "demo", "env": "dev", "name": "TOKEN", "value": CANARY_VALUE}
        fake = {"X-Heimdall-API-Key": generate_api_key()}
        # (statut attendu, méthode, chemin, en-têtes) : aucune de ces requêtes
        # n'est authentifiée, une clé inconnue ne vaut pas authentification.
        floods = [
            (400, "GET", "/api/v1/health", {"Host": "evil.example"}),
            (404, "GET", "/nope", {}),
            (404, "GET", "/nope", fake),
            (405, "PATCH", "/api/v1/health", {}),
            (200, "GET", "/api/v1/health", fake),
            (401, "GET", "/api/v1/secrets/demo/dev/TOKEN", fake),
        ]
        with (
            patch.object(audit_module, "MAX_AUDIT_EVENTS", 50),
            patch.object(audit_module, "MAX_REJECTION_EVENTS", 50),
            patch.object(audit_module, "_PRUNE_BATCH_SIZE", 10),
        ):
            async with _client(app) as client:
                created = await client.post("/api/v1/secrets", json=secret, headers=auth)
                read = await client.get("/api/v1/secrets/demo/dev/TOKEN", headers=auth)
                self.assertEqual([created.status_code, read.status_code], [201, 200])
                for _ in range(200):
                    await client.get("/api/v1/health", headers={"Host": "evil.example"})
                for status, method, path, headers in floods:
                    for _ in range(60):
                        response = await client.request(method, path, headers=headers)
                    self.assertEqual(response.status_code, status, (method, path))
        self.assertEqual(
            [event["status_code"] for event in self._stream(app, "access")], [201, 200]
        )
        self.assertEqual(len(self._stream(app, "rejection")), 50)
        self.assertEqual(app.state.audit_log.verify_chain(), (True, None))

    async def test_memory_flood_never_evicts_authenticated_events(self) -> None:
        await self._flood_keeps_authenticated_events(
            _memory_app(rate_limit_per_peer=100_000, rate_limit_global=100_000)
        )

    async def test_sqlite_flood_never_evicts_authenticated_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            await self._flood_keeps_authenticated_events(
                _sqlite_app(tmp, rate_limit_per_peer=100_000, rate_limit_global=100_000)
            )

    async def test_authenticated_refusals_stay_in_access(self) -> None:
        app = _memory_app()
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        auth = {"X-Heimdall-API-Key": key}
        secret = {"project": "demo", "env": "dev", "name": "TOKEN", "value": CANARY_VALUE}
        async with _client(app) as client:
            responses = [
                await client.post("/api/v1/secrets", json=secret, headers=auth),
                await client.post("/api/v1/secrets", json=secret, headers=auth),
                await client.get("/api/v1/secrets/demo/dev/ABSENT", headers=auth),
                await client.get("/api/v1/secrets/other/dev/TOKEN", headers=auth),
                await client.post("/api/v1/secrets", json={}, headers=auth),
            ]
        statuses = [response.status_code for response in responses]
        self.assertEqual(statuses, [201, 409, 404, 403, 400])
        self.assertEqual(
            [event["status_code"] for event in self._stream(app, "access")], statuses
        )
        self.assertEqual(self._stream(app, "rejection"), [])

    async def test_forged_host_flood_is_limited_without_hurting_authenticated(self) -> None:
        app = _memory_app(rate_limit_per_peer=3)
        key = generate_api_key()
        app.state.register_api_key(key, "demo")
        async with _client(app) as client:
            flood = [
                (
                    await client.get("/api/v1/health", headers={"Host": "evil.example"})
                ).status_code
                for _ in range(10)
            ]
            legit = await client.get(
                "/api/v1/secrets", params={"project": "demo"}, headers={"X-Heimdall-API-Key": key}
            )
        self.assertEqual(flood, [400] * 3 + [429] * 7)
        self.assertEqual(legit.status_code, 200)
        self.assertEqual(
            [event["status_code"] for event in self._stream(app, "access")], [200]
        )


class ChainStateSignatureTests(unittest.IsolatedAsyncioTestCase):
    """Constat V-21 (#287) : l'état des chaînes est signé et ancre la queue."""

    KEY = b"state-signature-test-key-0123456"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "vault.db"
        init_db(self.db_path)
        self.log = SqliteAuditLog(self.db_path, hmac_key=self.KEY)

    async def _record(self, count: int, status_code: int = 200) -> None:
        for index in range(count):
            await self.log.record(
                peer="127.0.0.1",
                action=f"GET /{index}",
                target=None,
                status_code=status_code,
                key_id="key_test",
            )

    def _sql(self, statement: str) -> None:
        with db_session(self.db_path) as conn:
            conn.execute(statement)

    def _unsign(self) -> None:
        """Ramène la base à l'état d'avant #287 : aucun tag d'état."""
        for table in ("audit_chain_state", "audit_rejection_chain_state"):
            # Constantes de test uniquement.
            self._sql(f"UPDATE {table} SET state_hmac = NULL, last_event_id = NULL")  # noqa: S608

    async def test_tail_truncation_is_detected_and_not_laundered_by_new_events(self) -> None:
        await self._record(10)
        self._sql("DELETE FROM audit_events WHERE id > 4")
        self.assertEqual(self.log.verify_chain()[0], False)
        await self._record(3)
        self.assertEqual(self.log.verify_chain()[0], False)

    async def test_emptied_stream_and_removed_state_are_detected(self) -> None:
        for statements in (
            ("DELETE FROM audit_events",),
            ("DELETE FROM audit_chain_state",),
            ("DELETE FROM audit_events", "DELETE FROM audit_chain_state"),
            ("UPDATE audit_chain_state SET state_hmac = NULL",),
        ):
            with self.subTest(statements=statements):
                self.log.clear()
                await self._record(3)
                await self._record(2, status_code=401)
                for statement in statements:
                    self._sql(statement)
                self.assertEqual(self.log.verify_chain()[0], False)
                await self._record(1)
                self.assertEqual(self.log.verify_chain()[0], False)

    async def test_forged_state_fields_are_detected(self) -> None:
        for column, value in (
            ("checkpoint_hash", "'" + "a" * 64 + "'"),
            ("pruned_events", "7"),
            ("last_event_id", "999"),
            ("last_event_hash", "'" + "b" * 64 + "'"),
            ("state_hmac", "'é'"),
        ):
            for table, status in (
                ("audit_chain_state", 200),
                ("audit_rejection_chain_state", 401),
            ):
                with self.subTest(table=table, column=column):
                    self.log.clear()
                    await self._record(3, status_code=status)
                    self._sql(f"UPDATE {table} SET {column} = {value}")  # noqa: S608
                    self.assertEqual(self.log.verify_chain()[0], False)

    async def test_prefix_truncation_with_moved_checkpoint_is_detected(self) -> None:
        await self._record(6)
        self._sql(
            "UPDATE audit_chain_state SET checkpoint_hash = "
            "(SELECT entry_hash FROM audit_events WHERE id = 3), pruned_events = 3"
        )
        self._sql("DELETE FROM audit_events WHERE id <= 3")
        self.assertEqual(self.log.verify_chain()[0], False)

    async def test_rotation_keeps_the_signed_state_valid(self) -> None:
        with patch.object(audit_module, "MAX_AUDIT_EVENTS", 5):
            await self._record(12)
            self.assertEqual(self.log.verify_chain(), (True, None))
            self.assertEqual(self.log.pruned_count(), 7)

    async def test_retention_never_launders_a_removed_row(self) -> None:
        await self._record(4)
        self._sql("DELETE FROM audit_events WHERE id = 2")
        with patch.object(audit_module, "MAX_AUDIT_EVENTS", 2):
            await self._record(5)
        self.assertEqual(self.log.verify_chain()[0], False)

    async def test_resign_updates_the_state_tag(self) -> None:
        await self._record(3)
        new_key = b"another-state-signature-key-6543"
        self.assertEqual(self.log.resign_chain(new_key), 3)
        reader = SqliteAuditLog(self.db_path, create=False, hmac_key=new_key)
        self.assertEqual(reader.verify_chain(), (True, None))
        old = SqliteAuditLog(self.db_path, create=False, hmac_key=self.KEY)
        self.assertEqual(old.verify_chain()[0], False)

    async def test_resign_refuses_a_truncated_log(self) -> None:
        await self._record(3)
        self._sql("DELETE FROM audit_events WHERE id = 3")
        with self.assertRaises(ValueError):
            self.log.resign_chain(b"another-state-signature-key-6543")

    async def test_existing_database_is_migrated_then_sealed_explicitly(self) -> None:
        await self._record(3)
        with db_session(self.db_path) as conn:
            for table in ("audit_chain_state", "audit_rejection_chain_state"):
                for column in ("last_event_id", "last_event_hash", "state_hmac"):
                    conn.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
        reader = SqliteAuditLog(self.db_path, create=False, hmac_key=self.KEY)
        self.assertTrue(reader.needs_schema_migration())

        init_db(self.db_path)
        self.log = SqliteAuditLog(self.db_path, hmac_key=self.KEY)
        self.assertFalse(self.log.needs_schema_migration())
        # Un redémarrage ne signe jamais de lui-même un historique non signé.
        await self._record(1)
        self.assertEqual(self.log.verify_chain()[0], False)
        self.assertTrue(self.log.is_unsealed())

        self.assertEqual(self.log.seal_chain_state(), 4)
        self.assertEqual(self.log.verify_chain(), (True, None))
        await self._record(2)
        self.assertEqual(self.log.verify_chain(), (True, None))

    async def test_seal_refuses_to_bless_a_tampered_log(self) -> None:
        await self._record(4)
        self._sql("DELETE FROM audit_events WHERE id = 4")
        with self.assertRaises(ValueError):
            self.log.seal_chain_state()

        # Un seul flux dé-signé : ce n'est pas une base ancienne.
        self.log.clear()
        await self._record(3)
        self._sql("UPDATE audit_chain_state SET state_hmac = NULL")
        with self.assertRaises(ValueError):
            self.log.seal_chain_state()

        # Chaîne cassée au milieu d'une base ancienne.
        self.log.clear()
        await self._record(3)
        self._unsign()
        self._sql("DELETE FROM audit_events WHERE id = (SELECT MIN(id) + 1 FROM audit_events)")
        with self.assertRaises(ValueError):
            self.log.seal_chain_state()

    def test_sealing_an_empty_log_is_a_no_op(self) -> None:
        self.assertEqual(self.log.seal_chain_state(), 0)
        self.assertEqual(self.log.verify_chain(), (True, None))

    async def test_cli_seal_then_verify(self) -> None:
        await self._record(3)
        self._unsign()
        env = {"HEIMDALL_VAULT_AUDIT_HMAC_KEY": self.KEY.decode("ascii")}
        args = ["vault", "audit", "verify", "--db-path", str(self.db_path)]
        runner = CliRunner()
        with patch("heimdall.cli.vault_keys.validate_server_hmac_key", return_value=self.KEY):
            unsealed = runner.invoke(cli_app, args, env=env)
            self.assertEqual(unsealed.exit_code, 1, unsealed.output)
            self.assertIn("audit seal", unsealed.output)
            sealed = runner.invoke(
                cli_app, ["vault", "audit", "seal", "--db-path", str(self.db_path)], env=env
            )
            self.assertEqual(sealed.exit_code, 0, sealed.output)
            self.assertIn("3 événements", sealed.output)
            verified = runner.invoke(cli_app, args, env=env)
            self.assertEqual(verified.exit_code, 0, verified.output)
