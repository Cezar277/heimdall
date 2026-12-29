"""Durcissement du serveur MCP — preuves que l'audit adverse échouerait.

Chaque classe part d'une attaque réaliste (ce que l'équipe adverse tentera
à partir du 25/11) et prouve la mitigation par l'exécution, jamais par la
doc. Toutes les valeurs sensibles ci-dessous sont des **factices** (préfixe
réel + charge aléatoire déterministe, jamais une clé fonctionnelle).
"""

import random
import time
import unittest
from typing import Any
from unittest import mock

import pytest
from support import mcp_contract
from support.fake_secrets import fake_pem_body, fake_token
from support.git_repo import GitRepo
from support.mcp_client import call_tool, tool_payload

from heimdall.mcp import gitdiff, masking, server
from heimdall.mcp.errors import ToolFailure
from heimdall.mcp.paths import is_rel_path


class RequiredParametersTests(unittest.TestCase):
    """Sans `path`, le SDK répondait « Field required » hors enveloppe."""

    def test_missing_path_returns_our_envelope(self) -> None:
        payload = tool_payload(call_tool("sanitize_file", {}))
        self.assertEqual(payload["error"]["code"], "INVALID_INPUT")
        self.assertEqual(mcp_contract.errors("SanitizeFileResult", payload), [])

    def test_tools_without_required_params_still_answer(self) -> None:
        self.assertEqual(tool_payload(call_tool("ping", {})), {"pong": True})
        payload = tool_payload(call_tool("read_diff", {}))
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])


class TruncationInvariantTests(unittest.TestCase):
    """Une coupe ne doit jamais laisser un compteur sans marqueur."""

    def setUp(self) -> None:
        self.repo = GitRepo("heimdall-durcissement-", self)

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return tool_payload(call_tool(name, arguments, root=self.repo.root))

    def test_long_line_with_secret_at_the_end_stays_valid(self) -> None:
        """Le marqueur au-delà de 2000 caractères : compteur recompté."""
        token = fake_token("ghp_")
        self.repo.write("evil.py", "y" * 5000 + f'TOKEN = "{token}"\n')
        self.repo.stage("evil.py")
        payload = self.call("read_diff", {})
        self.assertTrue(payload["truncated"])
        self.assertNotIn(token, str(payload))
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])

    def test_long_line_with_secret_before_the_cut_keeps_its_marker(self) -> None:
        token = fake_token("ghp_")
        self.repo.write("evil.py", f'TOKEN = "{token}"\n' + "y" * 5000 + "\n")
        self.repo.stage("evil.py")
        payload = self.call("read_diff", {})
        entry = payload["files"][0]
        self.assertIn("<REDACTED:github:", entry["added_lines"][0]["text"])
        self.assertNotIn(token, str(payload))
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])

    def test_huge_content_with_secret_at_the_end_stays_valid(self) -> None:
        """Même invariant côté sanitize_file (borne 100 000 caractères)."""
        token = fake_token("sk_live_")
        self.repo.write("gros.txt", "z" * 120_000 + f'\nTOKEN = "{token}"\n')
        payload = self.call("sanitize_file", {"path": "gros.txt"})
        self.assertTrue(payload["truncated"])
        self.assertLessEqual(len(payload["content"]), 100_000)
        self.assertNotIn(token, str(payload))
        self.assertEqual(mcp_contract.errors("SanitizeFileResult", payload), [])


class BareTokenMaskingTests(unittest.TestCase):
    """Un jeton sans `clé =` devant lui sortait en clair."""

    def test_bare_known_tokens_are_masked(self) -> None:
        for prefix, expected in (("ghp_", "github"), ("AKIA", "aws"), ("sk_live_", "stripe")):
            token = fake_token(prefix)
            with self.subTest(prefix=prefix):
                masked, count = masking.mask_text(token)
                self.assertEqual(count, 1)
                self.assertNotIn(token, masked)
                self.assertIn(f"<REDACTED:{expected}:len={len(token)}>", masked)

    def test_token_inside_a_json_array_is_masked(self) -> None:
        token = fake_token("ghp_")
        masked, _ = masking.mask_text(f'    "{token}",')
        self.assertNotIn(token, masked)
        self.assertIn("<REDACTED:github:", masked)

    def test_full_pem_block_is_masked_end_to_end(self) -> None:
        """En-tête, corps ET pied : rien d'une fausse clé ne sort."""
        body = [
            "Proc-Type: 4,ENCRYPTED",
            "DEK-Info: AES-256-CBC," + fake_token("metadata:", 16).removeprefix("metadata:"),
            *fake_pem_body().splitlines(),
            fake_pem_body(1, width=22) + "==",
        ]
        lines = ["-----BEGIN RSA PRIVATE KEY-----", *body, "-----END RSA PRIVATE KEY-----"]
        block = "\n".join(lines) + "\n"
        masked, count = masking.mask_text(block)
        expected = [f"<REDACTED:private_key:len={len(line)}>" for line in lines]
        self.assertEqual(count, len(lines))
        self.assertEqual(masked.splitlines(), expected)
        self.assertEqual(masking.mask_lines(lines), expected)
        for line in body:
            for index in range(len(line) - 7):
                self.assertNotIn(line[index : index + 8], masked)

    def test_ordinary_code_is_left_untouched(self) -> None:
        """Pas de bruit : le code normal repart inchangé, compteur nul.

        Note : un UUID *entre guillemets après `=`* est masqué par la règle
        d'entropie historique (pré-existant) ; seul l'UUID nu (tirets exclus
        de la classe des jetons denses) reste en clair, prouvé ici.
        """
        for line in (
            "print('bonjour')",
            'version = "1.2.3"',
            "port = 8080",
            'region = "eu-west"',
            "# voir 123e4567-e89b-12d3-a456-426614174000 ci-dessus",
            "def compute_total(items):",
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_short_neutral_value_is_left_visible_by_design(self) -> None:
        """Borne documentée (ADR-003 §7), pas un oubli : sans indice (nom
        neutre, < 16 caractères), le filet ne masque pas — la détection de
        précision appartient au scanner #22 mesuré en #21. Ce test épingle
        la frontière pour que personne ne la déplace en silence."""
        line = 'MY_DATA = "motdepasse12"'
        self.assertEqual(masking.mask_text(line), (line, 0))

    def test_short_lookalikes_are_not_masked(self) -> None:
        """`ghp_abc` isolé : trop court pour être exploitable, on le laisse."""
        self.assertEqual(masking.mask_text("voir ghp_abc ci-dessus"), ("voir ghp_abc ci-dessus", 0))


class AmbiguousBinaryNameTests(unittest.TestCase):
    """`Binary files … and …` : le nom avec `and` dedans était écorché."""

    def setUp(self) -> None:
        self.repo = GitRepo("heimdall-durcissement-", self)

    def test_binary_with_and_in_its_name_is_listed_whole(self) -> None:
        self.repo.write_bytes("x and y.bin", b"\x00\x01binaire")
        self.repo.stage("x and y.bin")
        payload = tool_payload(call_tool("read_diff", {}, root=self.repo.root))
        self.assertEqual([item["file"] for item in payload["files"]], ["x and y.bin"])
        self.assertTrue(payload["files"][0]["binary"])
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])

    def test_quoted_non_ascii_path_is_decoded(self) -> None:
        """Git cite en C (`"caf\\303\\251.py"`) : le parseur décode en `café.py`."""
        self.repo.write("café.py", "q\n")
        self.repo.stage("café.py")
        payload = tool_payload(call_tool("read_diff", {}, root=self.repo.root))
        self.assertEqual([item["file"] for item in payload["files"]], ["café.py"])
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])

    def test_unrepresentable_path_is_skipped_never_silent(self) -> None:
        """Nom non représentable : le FICHIER est sauté, `truncated` le dit.

        Cohérence avec tous les plafonds (`MAX_FILES`, budget, binaire
        innommable) : l'incomplet est signalé, et un seul nom piégé
        n'aveugle plus le tri des autres fichiers. Le nom (à octet de
        contrôle) ne peut pas être montré : le contrat l'interdit.
        """
        self.repo.write("sain.py", "x = 1\n")
        self.repo.write("ta\tb.txt", "q\n")
        self.repo.stage("sain.py", "ta\tb.txt")
        payload = tool_payload(call_tool("read_diff", {}, root=self.repo.root))
        self.assertEqual([item["file"] for item in payload["files"]], ["sain.py"])
        self.assertTrue(payload["truncated"])
        self.assertNotIn("ta\tb", str(payload))
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])

    def test_newline_path_is_skipped_without_partial_silence(self) -> None:
        """Nom à `\n` stagé : sauté + `truncated`, jamais de partiel silencieux.

        Décision actée en ADR-003 §10 : comme pour tout plafond, l'incomplet
        est signalé et la réponse survit — les autres fichiers restent triés,
        et le secret du fichier sauté ne fuit pas.
        """
        self.repo.write("sain.py", "x = 1\n")
        self.repo.write("a\nb.py", "SECRET=hunter2\n")
        self.repo.stage("sain.py", "a\nb.py")
        payload = tool_payload(call_tool("read_diff", {}, root=self.repo.root))
        self.assertEqual([item["file"] for item in payload["files"]], ["sain.py"])
        self.assertTrue(payload["truncated"])
        self.assertNotIn("hunter2", str(payload))
        self.assertEqual(mcp_contract.errors("ReadDiffResult", payload), [])


class CaseInsensitiveForbiddenTests(unittest.TestCase):
    """`.GIT` ouvre le même dossier que `.git` sur FS insensible à la casse."""

    def setUp(self) -> None:
        self.repo = GitRepo("heimdall-durcissement-", self)
        self.repo.write("ok.py", "x = 1\n")

    def read(self, path: str) -> dict[str, Any]:
        return tool_payload(call_tool("sanitize_file", {"path": path}, root=self.repo.root))

    def test_uppercase_variants_are_forbidden(self) -> None:
        (self.repo.root / ".GIT").mkdir(exist_ok=True)
        (self.repo.root / ".GIT" / "config").write_text("x\n", encoding="utf-8")
        self.repo.write(".ENV", "X=1\n")
        self.repo.write("sub/.Env.local", "X=1\n")
        for path in (".GIT/config", ".ENV", "sub/.Env.local"):
            with self.subTest(path=path):
                self.assertEqual(self.read(path)["error"]["code"], "FORBIDDEN_PATH")

    def test_lookalikes_stay_readable(self) -> None:
        """`.gitignore`, `.github/`, `git/` ne sont pas `.git/`."""
        self.repo.write(".gitignore", "*.log\n")
        self.repo.write(".github/workflows/ci.yml", "x\n")
        self.repo.write("git/notes.txt", "x\n")
        for path in (".gitignore", ".github/workflows/ci.yml", "git/notes.txt"):
            with self.subTest(path=path):
                self.assertIn("content", self.read(path))


def test_forbidden_diff_content_never_reaches_masking() -> None:
    entry = gitdiff.DiffEntry(".git-credentials", False, ((1, "illustration interne"),))
    with mock.patch.object(masking, "mask_lines") as mask_lines:
        files, truncated = server._masked_files([entry])
    mask_lines.assert_not_called()
    assert not truncated
    assert files == [
        {
            "file": ".git-credentials",
            "binary": False,
            "redactions": 0,
            "added_lines": [],
            "omitted": "FORBIDDEN_PATH",
        }
    ]


class DiffParserFuzzTests(unittest.TestCase):
    """Le parseur ne doit jamais planter sur une entrée difforme.

    Frontière de confiance honnête : le CADRE (`diff --git`, `@@`) vient de
    notre propre appel git ; le CONTENU (noms, lignes) vient du dépôt donc
    est hostile. Le fuzz mélange les deux : aucune exception hors
    `ToolFailure`, et tout chemin renvoyé respecte la grammaire du contrat.
    """

    def test_seeded_corpus_never_crashes_and_stays_in_contract(self) -> None:
        rng = random.Random(0x27)  # noqa: S311 - graine fixe, fuzz déterministe, aucun usage crypto.
        pieces = [
            "+",
            "-",
            " ",
            "\\",
            "@",
            "diff --git a/x b/x",
            "diff --cc x",
            "+++ b/y",
            "--- a/y",
            "rename to z",
            "@@ -1,0 +1 @@",
            "@@ -12,3 +45,6 @@ func",
            "@@ garbage",
            "Binary files a/b and b/c differ",
            "GIT binary patch",
            "/dev/null",
            "..",
            "/etc/passwd",
            "é",
            "\t",
            "\x00",
            "x" * 3000,
            "A" * 40,
            '"b/quoted\\tname"',
        ]
        for iteration in range(500):
            text = "\n".join(rng.choice(pieces) for _ in range(rng.randint(1, 12)))
            with self.subTest(iteration=iteration):
                try:
                    entries, _ = gitdiff.parse_diff(text)
                except ToolFailure:
                    continue  # refus fail-closed : comportement correct.
                for entry in entries:
                    self.assertTrue(
                        is_rel_path(entry.path), f"chemin hors contrat : {entry.path!r}"
                    )
                    for number, _ in entry.lines:
                        self.assertIsInstance(number, int)


@pytest.mark.chrono
class MaskingPerformanceTests(unittest.TestCase):
    """Garde-fous temporels pour le masquage et la lecture de diff."""

    def test_large_pem_body_stays_masked_in_time(self) -> None:
        body = fake_pem_body(lines=1024)
        for value in (body, body.replace("\n", "")):
            with self.subTest(wrapped="\n" in value):
                block = f"-----BEGIN PRIVATE KEY-----\n{value}"
                started = time.process_time()
                masked, count = masking.mask_text(block)
                elapsed = time.process_time() - started
                self.assertLess(elapsed, 0.5, f"masquage PEM trop lent : {elapsed:.3f}s CPU")
                body_lines = value.splitlines()
                self.assertEqual(count, len(body_lines) + 1)
                self.assertEqual(
                    masked.splitlines()[1:],
                    [f"<REDACTED:private_key:len={len(line)}>" for line in body_lines],
                )

    def test_many_dense_slash_tokens_are_masked_in_time(self) -> None:
        token = fake_pem_body(2).splitlines()[1]
        repetitions = 10_000
        text = "\n".join([token] * repetitions)
        started = time.process_time()
        masked, count = masking.mask_text(text)
        elapsed = time.process_time() - started
        self.assertLess(elapsed, 4.0, f"masquage des jetons trop lent : {elapsed:.3f}s CPU")
        self.assertEqual(count, repetitions)
        self.assertNotIn(token, masked)

    def test_masking_cost_grows_linearly(self) -> None:
        """Doubler l'entrée double le coût : vrai quelle que soit la machine."""

        def cost(text: str) -> float:
            samples = []
            for _ in range(3):
                started = time.process_time()
                masking.mask_text(text)
                samples.append(time.process_time() - started)
            return min(samples)

        value = "EXEMPLE_0123456789_ABCDE"
        nested = "define(Z, 'x' . formatter(" + " " * 128 + "\n"
        for name, unit, repeats in (
            ("jetons", fake_pem_body(2).splitlines()[1] + "\n", 2000),
            ("bare", f"define(API_KEY, formatter(true) . define(S, 'e', true) . '{value}');", 700),
            ("nested", nested + f"define(CONFIG, 'x' . define(B, y) . '{value}')));\n", 350),
        ):
            with self.subTest(corpus=name):
                ratio = cost(unit * repeats * 2) / cost(unit * repeats)
                self.assertLess(ratio, 3.0, f"coût non linéaire : x{ratio:.1f} pour x2")

    def test_define_calls_on_a_64k_line_complete_in_time(self) -> None:
        for call, prefix in (
            ("define(a, b);", "define(a, "),
            ("define('a', 'b');", "define('a', '"),
        ):
            with self.subTest(call=call):
                line = (call * 3000 + prefix).ljust(65_536, "a")
                started = time.process_time()
                result = masking.mask_text(line)
                elapsed = time.process_time() - started
                self.assertLess(elapsed, 0.2, f"masquage trop lent : {elapsed:.3f}s")
                self.assertEqual(result, (line, 0))

    def test_sensitive_define_values_on_a_64k_line_are_masked_in_time(self) -> None:
        for leading, trailing in (
            ("define(DB_PASSWORD, ", ");"),
            ("define('DB_PASSWORD', '", "');"),
            ("define('DB_PASSWORD', 'exemple' /* , */ . ['", "', 'a'][0]);"),
        ):
            with self.subTest(leading=leading):
                value = "x" * (65_536 - len(leading) - len(trailing))
                line = leading + value + trailing
                started = time.process_time()
                masked, count = masking.mask_text(line)
                elapsed = time.process_time() - started
                self.assertLess(elapsed, 0.2, f"masquage trop lent : {elapsed:.3f}s CPU")
                self.assertEqual(count, 1)
                self.assertNotIn("x" * 100, masked)
                self.assertTrue(masked.endswith(");"))

    def test_mixed_assignments_on_a_64k_line_complete_in_time(self) -> None:
        prefix = """enabled = "true"; region: 'eu'; mode => "dev"; """ * 1250
        line = prefix.ljust(65_536)
        started = time.process_time()
        result = masking.mask_text(line)
        elapsed = time.process_time() - started
        # Ce corpus sollicite plusieurs règles et dépasse 0,2 s CPU sous
        # couverture sur les runners CI. Les cas ciblés ont leurs budgets propres.
        self.assertLess(elapsed, 0.35, f"masquage trop lent : {elapsed:.3f}s CPU")
        self.assertEqual(result, (line, 0))

    def test_repeated_sensitive_define_calls_on_a_64k_line_are_masked_in_time(self) -> None:
        call = "define(DB_PASSWORD, exemple);"
        repeats = 65_536 // len(call)
        line = (call * repeats).ljust(65_536)
        started = time.process_time()
        masked, count = masking.mask_text(line)
        elapsed = time.process_time() - started
        self.assertLess(elapsed, 0.2, f"masquage trop lent : {elapsed:.3f}s CPU")
        self.assertEqual(count, repeats)
        self.assertNotIn("exemple", masked)

    def test_nested_define_expressions_on_64k_are_masked_in_time(self) -> None:
        value = "EXEMPLE_0123456789_ABCDE"
        outer = "define(Z, 'x' . formatter(" + " " * 128 + "\n"
        call = outer + f"define(CONFIG, 'x' . define(B, y) . '{value}')));\n"
        repeats = 65_536 // len(call)
        text = (call * repeats).ljust(65_536)
        started = time.process_time()
        masked, count = masking.mask_text(text)
        elapsed = time.process_time() - started
        self.assertLess(elapsed, 0.6, f"masquage trop lent : {elapsed:.3f}s CPU")
        self.assertEqual(count, repeats)
        self.assertNotIn(value, masked)

    def test_bare_define_expressions_on_64k_are_masked_in_time(self) -> None:
        value = "EXEMPLE_0123456789_ABCDE"
        call = f"define(API_KEY, formatter(true) . define(SITE_NAME, 'exemple', true) . '{value}');"
        repeats = 65_536 // len(call)
        line = (call * repeats).ljust(65_536)
        started = time.process_time()
        masked, count = masking.mask_text(line)
        elapsed = time.process_time() - started
        # Runners partagés : environ 2,5 fois plus lents qu'un poste. La borne reste
        # large ; `test_masking_cost_grows_linearly` porte le garde-fou quadratique.
        self.assertLess(elapsed, 0.9, f"masquage trop lent : {elapsed:.3f}s CPU")
        self.assertEqual(count, repeats)
        self.assertNotIn(value, masked)

    def test_huge_minified_line_completes_in_time(self) -> None:
        """Anti-ReDoS : 120 Ko d'une traite, temps borné, inchangé."""
        line = "a" * 120_000
        started = time.monotonic()
        masked, count = masking.mask_text(line)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, f"masquage trop lent : {elapsed:.1f}s")
        self.assertEqual((masked, count), (line, 0))

    def test_evocative_key_on_huge_line_completes_in_time(self) -> None:
        """Revue (LOW) : une clé évocatrice ne doit pas ralentir un fichier minifié.

        `password = ` + 120 Ko déclenchait un balayage de la valeur par
        chaque motif d'affectation (~0,45 s mesuré ici, ~1,1 s en revue).
        Le préfixe `(?<![A-Za-z])` empêche de relancer les motifs au milieu
        d'une suite de lettres : coût mesuré ~0,05 s. La borne de 5 s est
        celle des autres tests de performance du module.
        """
        line = "password = " + "a" * 120_000
        started = time.monotonic()
        masked, count = masking.mask_text(line)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, f"masquage trop lent : {elapsed:.1f}s")
        self.assertEqual(count, 1)
        self.assertNotIn("a" * 100, masked)

    def test_diluted_secret_is_caught_by_its_prefix(self) -> None:
        """Un jeton noyé dans du remplissage : l'entropie locale est diluée,
        seul son préfixe le trahit — d'où les règles nues (faille corrigée).

        Limite honnête : un jeton SANS préfixe connu, noyé dans 100 Ko de
        remplissage, reste indétectable par fenêtre (consigné en ADR-003).
        """
        token = fake_token("ghp_")
        line = 'x = "' + "a" * 1000 + token + "b" * 1000 + '"'
        masked, count = masking.mask_text(line)
        self.assertNotIn(token, masked)
        self.assertIn("<REDACTED:github:", masked)
        self.assertEqual(count, 1)

    @pytest.mark.chrono
    def test_many_files_parse_in_time(self) -> None:
        chunks = []
        for index in range(300):
            chunks.append(f"diff --git a/f{index}.txt b/f{index}.txt")
            chunks.append("new file mode 100644")
            chunks.append("--- /dev/null")
            chunks.append(f"+++ b/f{index}.txt")
            chunks.append("@@ -0,0 +1 @@")
            chunks.append("+contenu")
        started = time.monotonic()
        entries, truncated = gitdiff.parse_diff("\n".join(chunks))
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, f"parse trop lent : {elapsed:.1f}s")
        self.assertTrue(truncated)
        self.assertLessEqual(len(entries), 200)

    @pytest.mark.chrono
    def test_hostile_combined_hunk_header_is_fast_and_flagged(self) -> None:
        """Ligne `@@@ ` hostile de ~100 Ko : temps borné, `truncated`, pas de ReDoS.

        Au-delà de 512 caractères, la regex imbriquée ne tourne même pas
        (garde-fou structurel `_MAX_HUNK_HEADER_CHARS`, fail-closed) ; en
        dessous, le motif est mesuré linéaire (partition déterministe).
        Les deux chemins sont épinglés en temps borné.
        """
        for tail in ("X", ""):
            with self.subTest(tail=tail or "vide"):
                hostile = "@@@ " + "-1,1 " * 20_000 + tail
                started = time.monotonic()
                entries, truncated = gitdiff.parse_diff(
                    "diff --git a/x b/x\n--- a/x\n+++ b/x\n" + hostile + "\n+y\n"
                )
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, 5.0, f"parse trop lent : {elapsed:.1f}s")
                self.assertEqual(entries, [])
                self.assertTrue(truncated)

    @pytest.mark.chrono
    def test_sub_bound_hostile_combined_header_runs_the_regex_fast(self) -> None:
        """Sous la borne (400 car.), c'est la regex imbriquée qui tourne : rapide aussi.

        Sans ce test, la borne masquerait une imbrication ambiguë introduite
        par un remaniement du motif — le garde-fou deviendrait le cache-misère.
        """
        hostile = "@@@ " + "-1,1 " * 65 + "X"
        self.assertLessEqual(len(hostile), gitdiff._MAX_HUNK_HEADER_CHARS)
        started = time.monotonic()
        entries, truncated = gitdiff.parse_diff(
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n" + hostile + "\n+y\n"
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, f"parse trop lent : {elapsed:.1f}s")
        self.assertEqual(entries, [])
        self.assertTrue(truncated)

    def test_quoted_assignment_above_20k_chars_is_masked_whole(self) -> None:
        """Plus de borne haute : `SECRET="` + 50000 car + `"` est masqué en entier.

        L'ancienne borne `{4,20000}` coupait le match et laissait la queue en
        clair après le marqueur, puis `_masked_line` laissait le préfixe de
        2000 caractères en clair. La borne ne protégeait de rien (motif
        linéaire, valeur bornée par sa ligne) : supprimée.
        """
        value = "a" * 50_000
        line = f'SECRET = "{value}"'
        masked, count = masking.mask_text(line)
        self.assertEqual(count, 1)
        self.assertEqual(masked, 'SECRET = "<REDACTED:generic_secret:len=50000>"')
        self.assertNotIn("a" * 60, masked)
        cut, truncated = server._masked_line(line)
        self.assertFalse(truncated, "une valeur masquée ne doit plus être coupée")
        self.assertNotIn('SECRET = "aaa', cut)

    @pytest.mark.chrono
    def test_fit_budget_with_200_files_is_bounded_in_time(self) -> None:
        """200 fichiers au plafond + max_bytes=1024 : borné en temps ET en taille.

        Avant correctif, chaque `pop` resérialisait toute la liste (jusqu'à
        200 `dumps` complets, sur le canal stdio synchrone, avec un contenu
        pilotable par le dépôt scanné). Le test borne les deux : le temps
        reste sous 2 s, et la réponse sérialisée respecte le budget — donc
        les fichiers retirés le sont RÉELLEMENT, pas seulement comptés.
        """
        files = [
            {
                "file": f"f{i}.py",
                "binary": False,
                "redactions": 0,
                "added_lines": [{"line": 1, "text": "x" * 200}],
            }
            for i in range(200)
        ]
        started = time.monotonic()
        truncated = server._fit_budget(files, 1024)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0, f"_fit_budget trop lent : {elapsed:.2f}s")
        self.assertTrue(truncated)
        self.assertLessEqual(len(files), 10)
        response = server.errors.dumps({"files": files, "truncated": True}).encode("utf-8")
        self.assertLessEqual(len(response), 1024)
        # Le retrait est bien « les derniers d'abord » (le préfixe survit).
        self.assertEqual([item["file"] for item in files], [f"f{i}.py" for i in range(len(files))])


if __name__ == "__main__":
    unittest.main()
