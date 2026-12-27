"""Preuves de l'audit E-03 : le masquage avant envoi au LLM.

Les onze lignes de l'audit sont rejouées telles quelles. Elles partaient
toutes **en clair** vers Ollama avant le correctif : clés JSON/YAML entre
guillemets, apostrophe interne, phrase de passe avec espaces, ponctuation
non quotée, balise XML, `define`, `.netrc`, `-u user:pass` et `--password`.
"""

import unittest

from support.fake_secrets import fake_pem_body

from heimdall.mcp import masking


class PemMaskingTests(unittest.TestCase):
    def test_private_armor_labels_and_short_lines(self) -> None:
        body = fake_pem_body(1, width=6) + "=="
        for label in (
            "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "EC PRIVATE KEY",
            "RSA PRIVATE KEY",
            "DSA PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ):
            with self.subTest(label=label):
                lines = [f"-----BEGIN {label}-----", body, f"-----END {label}-----"]
                expected = [f"<REDACTED:private_key:len={len(line)}>" for line in lines]
                self.assertEqual(masking.mask_lines(lines), expected)
                self.assertEqual(masking.mask_text("\r\n".join(lines)), ("\r\n".join(expected), 3))

    def test_private_armor_truncated_on_either_side(self) -> None:
        body = [*fake_pem_body(2).splitlines(), "", fake_pem_body(1, width=6) + "=="]
        expected = [f"<REDACTED:private_key:len={len(line)}>" if line else "" for line in body]
        prose = "note: conserver cette ligne"
        begin = "-----BEGIN PRIVATE KEY-----"
        end = "-----END PRIVATE KEY-----"
        for lines, result in (
            ([begin, *body, prose], [f"<REDACTED:private_key:len={len(begin)}>", *expected, prose]),
            ([prose, *body, end], [prose, *expected, f"<REDACTED:private_key:len={len(end)}>"]),
        ):
            with self.subTest(boundary=lines[0]):
                self.assertEqual(masking.mask_lines(lines), result)
                self.assertEqual(masking.mask_text("\n".join(lines))[0], "\n".join(result))

    def test_pgp_metadata_does_not_close_the_private_block(self) -> None:
        for marker in ("BEGIN", "END"):
            with self.subTest(marker=marker):
                lines = [
                    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                    f"Comment: exemple -----{marker} CERTIFICATE-----",
                    fake_pem_body(1, width=8),
                    "-----END PGP PRIVATE KEY BLOCK-----",
                ]
                expected = [f"<REDACTED:private_key:len={len(line)}>" for line in lines]
                self.assertEqual(masking.mask_lines(lines), expected)
                self.assertEqual(
                    masking.mask_text("\n".join(lines)), ("\n".join(expected), len(lines))
                )

    def test_public_certificate_is_not_treated_as_private_armor(self) -> None:
        body = fake_pem_body(1, width=12)
        certificate = ["-----BEGIN CERTIFICATE-----", body, "-----END CERTIFICATE-----"]
        self.assertEqual(masking.mask_lines(certificate), certificate)

    def test_public_armor_does_not_close_private_key(self) -> None:
        begin = "-----BEGIN PRIVATE KEY-----"
        end = "-----END PRIVATE KEY-----"
        public_begin = "-----BEGIN CERTIFICATE-----"
        public_end = "-----END CERTIFICATE-----"
        first, middle, last = fake_pem_body(lines=3, width=12).splitlines()
        for label, leading in (
            ("bloc public", [begin, first, public_begin]),
            ("même ligne", [begin + public_begin, first]),
            ("fin publique orpheline", [begin, first]),
        ):
            for trailing in ([], [end]):
                with self.subTest(label=label, complete=bool(trailing)):
                    lines = [*leading, middle, public_end, last, *trailing]
                    masked, _ = masking.mask_text("\n".join(lines))
                    masked_lines = masking.mask_lines(lines)
                    self.assertEqual(len(masked_lines), len(lines))
                    for output in (masked, "\n".join(masked_lines)):
                        for item in (first, middle, last, public_begin, public_end):
                            self.assertNotIn(item, output)

    def test_orphan_footer_masks_every_fragment_but_not_prose(self) -> None:
        first, last = fake_pem_body(lines=2, width=12).splitlines()
        prose = "note: conserver cette ligne"
        footer = "-----END PRIVATE KEY-----"
        lines = [first, prose, last, footer]
        # #275 : le fragment séparé du pied par de la prose fuyait en clair.
        expected = [
            f"<REDACTED:private_key:len={len(first)}>",
            prose,
            f"<REDACTED:private_key:len={len(last)}>",
            f"<REDACTED:private_key:len={len(footer)}>",
        ]
        self.assertEqual(masking.mask_lines(lines), expected)
        self.assertEqual(masking.mask_text("\n".join(lines)), ("\n".join(expected), 3))

    def test_slashes_in_bare_dense_tokens_and_paths(self) -> None:
        token = fake_pem_body(2).splitlines()[1]
        self.assertIn("/", token)
        self.assertEqual(
            masking.mask_text(token), (f"<REDACTED:generic_secret:len={len(token)}>", 1)
        )
        for line in (
            "/home/user/very/long/project/src/module.py",
            "/usr/local/share/example/toolkit/data/config",
            "/Home/User/Projects/MyApp/src/Component",
            "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z",
            "import './Source/Module/Transport/HttpClient.ts'",
            "https://example.com/a/b/c",
            "https://example.com/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a",
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_lowercase_slash_tokens_and_low_entropy_legacy_token(self) -> None:
        segments = [
            line.replace("/", "").replace("+", "").lower()[:18]
            for line in fake_pem_body(3).splitlines()
        ]
        token = "/".join(segments)
        self.assertEqual(
            masking.mask_text(token), (f"<REDACTED:generic_secret:len={len(token)}>", 1)
        )
        low_entropy = "a" * 40
        self.assertEqual(masking.mask_text(low_entropy), (low_entropy, 0))

    def test_base64_with_leading_slash_is_masked(self) -> None:
        body = fake_pem_body(1).replace("/", "").replace("+", "")
        token = f"/{body[:19]}/{body[19:39]}"
        marker = f"<REDACTED:generic_secret:len={len(token)}>"
        self.assertEqual(masking.mask_text(token), (marker, 1))
        self.assertEqual(masking.mask_lines([token]), [marker])

    def test_long_slash_sequence_preserves_preexisting_segment_masking(self) -> None:
        token = fake_pem_body(1).replace("/", "+")
        masked, count = masking.mask_text("/".join([token] * 10))
        self.assertEqual(count, 10)
        self.assertNotIn(token, masked)


class AuditE03MaskingProofTests(unittest.TestCase):
    """Les 11 cas de preuve de l'audit, plus les variantes de syntaxe."""

    def test_the_eleven_audit_cases_are_masked(self) -> None:
        cases = (
            ('{"password": "hunter2!hunter"}', "hunter2!hunter"),
            ("'api_key': 'abcd1234efgh'", "abcd1234efgh"),
            ('password = "it\'s-secret-123"', "it's-secret-123"),
            ("password = my secret pass phrase 42", "my secret pass phrase 42"),
            ("password=abc,defghijk99", "abc,defghijk99"),
            ("DB_PASSWORD: p@ss;word1234", "p@ss;word1234"),
            ("<password>Sup3rS3cret</password>", "Sup3rS3cret"),
            ("define('DB_PASSWORD', 'S3cr3tValue99');", "S3cr3tValue99"),
            ("machine github.com login bob password S3cretP4ss", "S3cretP4ss"),
            ("curl -u admin:Sup3rS3cret https://x", "Sup3rS3cret"),
            ("--password Sup3rS3cret99", "Sup3rS3cret99"),
        )
        for line, secret in cases:
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertGreaterEqual(redactions, 1)
                self.assertIn("<REDACTED:", masked)
                self.assertNotIn(secret, masked)

    def test_quoted_key_arrow_and_internal_quotes(self) -> None:
        """Guillemets de clé optionnels, `=>`, et quotes internes croisées."""
        cases = (
            ('"password": "hunter2!hunter"', "hunter2!hunter"),
            ("'db_password' => 'S3cr3tValue99'", "S3cr3tValue99"),
            ('password = "it\'s-secret-123"', "it's-secret-123"),
            ("password = 'say \"hi\" now'", 'say "hi" now'),
        )
        for line, secret in cases:
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:generic_secret:", masked)

    def test_unclosed_quoted_value_is_masked_to_end_of_line(self) -> None:
        """Revue (MEDIUM) : `password="hunter2!hunter` fuyait sans guillemet final.

        Une ligne de diff tronquée, une coquille ou une valeur multiligne
        suffisait : les règles citées exigent le guillemet fermant et la
        règle non quotée refuse les valeurs commençant par un guillemet.
        Le rattrapage masque jusqu'à la fin de ligne (commentaire ` #` exclu).
        """
        for line, secret in (
            ('password="hunter2!hunter', "hunter2!hunter"),
            ("password = 'abc12345", "abc12345"),
            ("api_key = 'abcd1234efgh", "abcd1234efgh"),
            ('password="hunter2!hunter # rotation', "hunter2!hunter"),
            ('DB_PASSWORD="p@ss;word1234', "p@ss;word1234"),
            ('TOKEN="x1', "x1"),
            ('--password "hunter2!hunter', "hunter2!hunter"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)

    def test_unclosed_quoted_ordinary_code_stays_readable(self) -> None:
        """Le rattrapage ne masque pas un type, un littéral ou une valeur vide."""
        for line in (
            "api_key: str",
            "session = None",
            'password=""',
            "password='",
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_case_insensitive_netrc_and_define_are_masked(self) -> None:
        """Revue (LOW) : `Password` et `DEFINE` sont valides, donc masqués."""
        for line, secret in (
            ("machine x login bob Password S3cretP4ss", "S3cretP4ss"),
            ("machine x login bob PASSWORD S3cretP4ss", "S3cretP4ss"),
            ("DEFINE('DB_PASSWORD', 'S3cr3tValue99');", "S3cr3tValue99"),
            ('Define("DB_PASSWORD", "S3cr3tValue99");', "S3cr3tValue99"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)

    def test_function_call_partial_mask_is_pinned(self) -> None:
        """Comportement préexistant figé (revue), hors périmètre de ce ticket.

        `_UNQUOTED_ASSIGNMENT` masque le nom de la fonction évocatrice
        (`get_password`) mais laisse la parenthèse fermante. L'ADR affirmait
        que les appels de fonction restaient lisibles : c'est faux pour un
        nom évocateur, et ce test évite une régression silencieuse dans un
        sens ou dans l'autre.
        """
        masked, redactions = masking.mask_text("password = get_password()")
        self.assertEqual(redactions, 1)
        self.assertNotIn("get_password", masked)
        self.assertTrue(masked.endswith(")"))

    def test_multiline_xml_sensitive_element_is_masked(self) -> None:
        """Revue (LOW) : un XML indenté laissait la valeur en clair."""
        for line, secret in (
            ("<password>\nS3cretP4ss99\n</password>", "S3cretP4ss99"),
            ("<password>\n  S3cretP4ss99\n</password>", "S3cretP4ss99"),
            ("<api_key>\n  abcd1234efgh\n</api_key>", "abcd1234efgh"),
            ("<password>\n  my secret\n  phrase 42\n</password>", "my secret\n  phrase 42"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)
                self.assertIn("\n", masked, "la mise en forme XML est préservée")

    def test_multiline_xml_ordinary_element_stays_readable(self) -> None:
        line = "<name>\n  Martin\n</name>"
        self.assertEqual(masking.mask_text(line), (line, 0))

    def test_xml_attribute_is_not_taken_for_netrc(self) -> None:
        """Revue (LOW) : `<password lang="en">` ne doit pas masquer `lang=`."""
        line = '<password lang="en">S3cretP4ss99</password>'
        masked, redactions = masking.mask_text(line)
        self.assertEqual(redactions, 1, "seule la valeur est masquée")
        self.assertIn('lang="en"', masked)
        self.assertNotIn("S3cretP4ss99", masked)

    def test_passphrase_with_parens_is_pinned_readable(self) -> None:
        """Arbitrage bruit/fuite assumé (revue), sans mesure de bruit.

        `_evocative_unquoted_looks_secret` refuse `()[]{}` pour épargner le
        code ; `password = my secret (test) 99` reste donc lisible. Le
        premier segment n'est masqué par `_UNQUOTED_ASSIGNMENT` que s'il fait
        au moins 6 caractères, ce qui n'est pas le cas ici. Comportement figé
        pour éviter une régression silencieuse dans un sens ou dans l'autre.
        """
        for line in (
            "password = my secret (test) 99",
            "PASSWORD = my secret [test] 99",
            "password = my secret {test} 99",
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

        masked, redactions = masking.mask_text("password = abcdefgh (test) 99")
        self.assertEqual(redactions, 1)
        self.assertNotIn("abcdefgh", masked)

    def test_quoted_netrc_value_is_masked(self) -> None:
        """Revue (LOW) : `password "S3cr****"` (netrc quoté) partait en clair."""
        for line, secret in (
            ('password "S3cretP4ss"', "S3cretP4ss"),
            ("Password 'S3cretP4ss'", "S3cretP4ss"),
            ('machine x login bob password "S3cretP4ss"', "S3cretP4ss"),
            ('machine x login bob password "my secret phrase 42"', "my secret phrase 42"),
            ('password "my secret phrase 42', "my secret phrase 42"),
            ('password "my secret phrase 42 # note', "my secret phrase 42"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)

    def test_quoted_cli_user_password_is_masked(self) -> None:
        """Revue (LOW) : `-u "user:pass"` et `-u user:"pass"` sont usuels."""
        for line, secret in (
            ('curl -u "admin:S3cretP4ss" https://x', "S3cretP4ss"),
            ("curl -u 'admin:S3cretP4ss' https://x", "S3cretP4ss"),
            ('curl -u admin:"S3cretP4ss" https://x', "S3cretP4ss"),
            ("curl -u admin:'S3cretP4ss' https://x", "S3cretP4ss"),
            ('curl -u "admin:my secret phrase 42" https://x', "my secret phrase 42"),
            ('curl -u admin:"my secret phrase 42" https://x', "my secret phrase 42"),
            ('curl -u "admin:S3cretP4ss', "S3cretP4ss"),
            ('curl -u admin:"S3cretP4ss', "S3cretP4ss"),
            ('curl -u "admin:S3cretP4ss # rotation', "S3cretP4ss"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("admin", masked, "le nom d'utilisateur reste lisible")

    def test_define_with_space_before_parenthesis_is_masked(self) -> None:
        """Revue (LOW) : PHP autorise `define (` ; les formatters l'ajoutent."""
        for line, secret in (
            ("define ( 'DB_PASSWORD' , 'S3cr3tValue99' )", "S3cr3tValue99"),
            ('DEFINE ( "DB_PASSWORD" , "S3cr3tValue99" )', "S3cr3tValue99"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)

    def test_define_with_unquoted_arguments_is_masked(self) -> None:
        """`define(DB_PASSWORD, S3cr3tValue99)` : nom et valeur nus sont valides."""
        for line, secret in (
            ("define(DB_PASSWORD, 'S3cr3tValue99');", "S3cr3tValue99"),
            ('define(DB_PASSWORD, "S3cr3tValue99");', "S3cr3tValue99"),
            ("define(DB_PASSWORD, S3cr3tValue99);", "S3cr3tValue99"),
            ("define('DB_PASSWORD', S3cr3tValue99);", "S3cr3tValue99"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)

    def test_define_masks_only_the_value(self) -> None:
        cases = (
            ("define('DB_PASSWORD', '", "exemple", "');"),
            ('define("API_KEY", "', "exemple", '");'),
            ("define(TOKEN, ", "exemple", "  );"),
            ("define('DB_PASSWORD', '", r"exemple\'(suite)", "');"),
            ('define("API_KEY", "', r"exemple\"(suite)", '");'),
            ("define(TOKEN, ", r"exemple\)suite", ");"),
            ("define(DB_PASSWORD, ", r"\exemple", ");"),
            ("define(DB_PASSWORD, ", ",exemple", ");"),
        )
        for prefix, value, suffix in cases:
            with self.subTest(prefix=prefix, suffix=suffix):
                masked, redactions = masking.mask_text(prefix + value + suffix)
                self.assertEqual(redactions, 1)
                self.assertRegex(
                    masked.removeprefix(prefix).removesuffix(suffix),
                    rf"\A<REDACTED:[^:]+:len={len(value)}>\Z",
                )
                self.assertTrue(masked.startswith(prefix))
                self.assertTrue(masked.endswith(suffix))

    def test_define_masks_concatenated_values(self) -> None:
        for expression in (
            """'exemple' . formatter("suite)") . 'fin'""",
            "'exemple' /* commentaire, ici */ . 'suite'",
            "'exemple' /* commentaire ) ici */ . 'suite'",
            "'exemple' /* commentaire ; ici */ . 'suite'",
            "'exemple' /* commentaire\n, ici */ . 'suite'",
            "'exemple' // commentaire\n . 'suite'",
            "'exemple' . # commentaire\n 'suite'",
            "'exemple' . ['a', 'suite'][1]",
            "'exemple' . $élément->{'suite, ici'}",
        ):
            with self.subTest(expression=expression):
                line = f"define('DB_PASSWORD', {expression}); define(a, b);"
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn("exemple", masked)
                self.assertNotIn("suite", masked)
                self.assertTrue(masked.endswith("); define(a, b);"))
                lines = masking.mask_lines(line.split("\n"))
                self.assertEqual(len(lines), line.count("\n") + 1)
                self.assertNotIn("suite", "\n".join(lines))

    def test_define_masks_quoted_value_with_third_argument(self) -> None:
        line = "define('DB_PASSWORD', 'exemple', true);"
        masked, redactions = masking.mask_text(line)
        self.assertEqual(redactions, 1)
        self.assertNotIn("exemple", masked)
        self.assertTrue(masked.endswith("', true);"))

    def test_define_preserves_masking_with_boolean_flag_and_neutral_key(self) -> None:
        # Forme nominale dont le masquage est déjà présent dans 0838ee2.
        value = "AbCdEfGhIjKl"
        line = f"define(SITE_NAME, '{value}', true);"
        masked, redactions = masking.mask_text(line)
        self.assertEqual(redactions, 1)
        self.assertNotIn(value, masked)

    def test_define_after_an_incomplete_expression_remains_a_candidate(self) -> None:
        for key in ("SITE_NAME", "DB_PASSWORD"):
            for opening in ("formatter(", "[", "$value->{", "/*"):
                with self.subTest(key=key, opening=opening):
                    outer = f"define('{key}', 'exemple' . {opening}" + " " * 128
                    line = outer + "\ndefine('API_KEY', 'fragment');"
                    masked, redactions = masking.mask_text(line)
                    self.assertGreaterEqual(redactions, 1)
                    self.assertNotIn("fragment", masked)
                    if key == "SITE_NAME":
                        self.assertTrue(masked.startswith(outer))
                    else:
                        self.assertNotIn("exemple", masked)
                    masked_lines = masking.mask_lines(line.split("\n"))
                    self.assertEqual(len(masked_lines), 2)
                    self.assertNotIn("fragment", "\n".join(masked_lines))

    def test_define_overlap_preserves_masking_of_all_fragments(self) -> None:
        line = (
            """define('DB_PASSWORD', "password = 'interieur'" . formatter(\n"""
            "    define('API_KEY', 'fragment')\n"
            ") . 'suite'); define(a, b);"
        )
        masked, redactions = masking.mask_text(line)
        self.assertGreaterEqual(redactions, 2)
        self.assertTrue(masked.endswith("); define(a, b);"))
        masked_lines = masking.mask_lines(line.split("\n"))
        self.assertEqual(len(masked_lines), 3)
        for value in ("interieur", "fragment", "suite"):
            with self.subTest(value=value):
                self.assertNotIn(value, masked)
                self.assertNotIn(value, "\n".join(masked_lines))

    def test_nested_sensitive_expression_keeps_its_suffix_masked(self) -> None:
        outer = "define(SITE_NAME, 'exemple' . formatter(" + " " * 256
        line = (
            outer + "\ndefine(DB_PASSWORD, 'premier' . formatter("
            "define(API_KEY, 'fragment')) . 'dernier'));"
        )
        masked, _ = masking.mask_text(line)
        self.assertTrue(masked.startswith(outer))
        for value in ("premier", "fragment", "dernier"):
            self.assertNotIn(value, masked)

    def test_bounded_nested_define_keeps_its_suffix_masked(self) -> None:
        outer = "define(Z, 'x' . formatter(" + " " * 128 + "\n"
        suffix = "EXEMPLE_0123456789_ABCDE"
        for leading, nested, extra in (
            ("'x'", "define(B, y)", None),
            ("x", "define(B, y)", None),
            ("'ILLUSTRATION_9876_ABC'", "define(API_KEY, 'exemple')", "ILLUSTRATION_9876_ABC"),
        ):
            with self.subTest(leading=leading, nested=nested):
                line = outer + f"define(CONFIG, {leading} . {nested} . '{suffix}')));"
                masked, redactions = masking.mask_text(line)
                self.assertGreaterEqual(redactions, 1)
                self.assertTrue(masked.startswith(outer))
                lines = masking.mask_lines(line.split("\n"))
                self.assertEqual(len(lines), 2)
                for output in (masked, "\n".join(lines)):
                    self.assertNotIn(suffix, output)
                    if extra is not None:
                        self.assertNotIn(extra, output)
                        self.assertNotIn("'exemple'", output)

    def test_define_masks_entire_bare_concatenation(self) -> None:
        first = "ILLUSTRATION_9876_ABC"
        last = "EXEMPLE_0123456789_ABCDE"
        for key, expression in (
            ("'API_KEY'", f"foo(true) . define('SITE_NAME', '{first}', true) . '{last}'"),
            ("'API_KEY'", f"getenv('NOM') . '{last}'"),
            ("CONFIG", f"foo(y) . '{last}'"),
            ("CONFIG", f"foo([')', 'exemple']) /* parenthèse ) */ . '{last}'"),
        ):
            with self.subTest(key=key, expression=expression):
                prefix = f"define({key}, "
                suffix = "); define(a, b);"
                line = prefix + expression + suffix
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertTrue(masked.startswith(prefix))
                self.assertTrue(masked.endswith(suffix))
                self.assertRegex(
                    masked.removeprefix(prefix).removesuffix(suffix),
                    rf"\A<REDACTED:[^:]+:len={len(expression)}>\Z",
                )
                self.assertEqual(masking.mask_lines([line]), [masked])
                self.assertNotIn(first, masked)
                self.assertNotIn(last, masked)

    def test_define_masks_neutral_bare_expressions_conservatively(self) -> None:
        for key, expression in (
            ("CONFIG", "foo(y) . define(B, x)"),
            ("SITE_NAME", "foo(true) . 'exemple'"),
        ):
            with self.subTest(key=key):
                line = f"define({key}, {expression});"
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertEqual(
                    masked, f"define({key}, <REDACTED:generic_secret:len={len(expression)}>);"
                )
                self.assertEqual(masking.mask_lines([line]), [masked])

    def test_define_masks_multiline_bare_concatenation(self) -> None:
        prefix = "define('API_KEY', "
        expression = "foo(true) . define('SITE_NAME', 'x', true) .\n    'exemple'"
        suffix = "); define(a, b);"
        line = prefix + expression + suffix
        masked, redactions = masking.mask_text(line)
        self.assertEqual(redactions, 1)
        self.assertRegex(
            masked.removeprefix(prefix).removesuffix(suffix),
            rf"\A<REDACTED:[^:]+:len={len(expression)}>\Z",
        )
        self.assertEqual(
            masking.mask_lines(line.split("\n")), [masked.removesuffix(suffix), suffix]
        )

    def test_define_multiline_continuation_scope(self) -> None:
        for continuation in (
            "+ 'annotation'",
            "? 'annotation' : 'autre'",
            "?? 'annotation'",
            "&& 'annotation'",
        ):
            with self.subTest(continuation=continuation):
                line = f"define(DB_PASSWORD, 'exemple'\n {continuation});"
                masked, _ = masking.mask_text(line)
                lines = masking.mask_lines(line.split("\n"))
                self.assertNotIn("exemple", masked)
                self.assertTrue(masked.endswith(f"\n {continuation});"))
                self.assertEqual(lines[-1], f" {continuation});")

        line = "define(DB_PASSWORD, 'exemple\nannotation');"
        masked, _ = masking.mask_text(line)
        lines = masking.mask_lines(line.split("\n"))
        self.assertNotIn("exemple", masked)
        self.assertEqual(lines[-1], "annotation');")
        self.assertTrue(masked.endswith("\nannotation');"))

    def test_define_masks_unexpected_third_argument(self) -> None:
        for third in ("'suite'", "['a', 'suite']"):
            with self.subTest(third=third):
                line = f"define('DB_PASSWORD', 'exemple', {third}); define(a, b);"
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn("exemple", masked)
                self.assertNotIn("suite", masked)
                self.assertTrue(masked.endswith("); define(a, b);"))

    def test_define_masks_a_truncated_sensitive_string(self) -> None:
        line = "define('DB_PASSWORD', 'exemple)\ndefine(a, b);"
        masked, redactions = masking.mask_text(line)
        self.assertEqual(redactions, 1)
        self.assertNotIn("exemple", masked)
        self.assertTrue(masked.endswith("\ndefine(a, b);"))

    def test_define_masks_a_truncated_sensitive_bare_value(self) -> None:
        for following in ("", "\ndefine(a, b);"):
            with self.subTest(following=following):
                line = "define(DB_PASSWORD, exemple" + following
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn("exemple", masked)
                self.assertEqual(
                    masked, "define(DB_PASSWORD, <REDACTED:generic_secret:len=7>" + following
                )

    def test_define_ignores_benign_and_incomplete_calls(self) -> None:
        line = "define(a, b); define('a', 'b');\ndefine(a,\ndefine('a', '"
        self.assertEqual(masking.mask_text(line), (line, 0))

    def test_passphrase_without_digit_is_masked(self) -> None:
        """Un mot de passe multi-mots sans chiffre reste un secret."""
        for line in (
            "password = correct horse battery staple",
            "PASS=correct horse battery staple",
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn("correct horse battery staple", masked)

    def test_multiword_value_does_not_leave_its_tail(self) -> None:
        """La règle large passe AVANT la règle courte : pas de queue en clair."""
        for line in (
            "PASSWORD=1234 5678",
            "password = abc12 def34",
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn("5678", masked)
                self.assertNotIn("def34", masked)

    def test_trailing_comment_stays_readable(self) -> None:
        """La valeur s'arrête avant ` #`, le commentaire reste utile au tri."""
        masked, redactions = masking.mask_text("password = hunter2-long-value # rotation prévue")
        self.assertEqual(redactions, 1)
        self.assertNotIn("hunter2-long-value", masked)
        self.assertIn("# rotation prévue", masked)

    def test_cli_username_stays_readable(self) -> None:
        masked, _ = masking.mask_text("curl -u admin:Sup3rS3cret https://x")
        self.assertIn("admin", masked)
        self.assertNotIn("Sup3rS3cret", masked)

    def test_ordinary_code_and_json_stay_readable(self) -> None:
        """Pas de bruit : type, littéral et JSON ordinaire inchangés."""
        for line in (
            "api_key: str",
            "session = None",
            "password = None  # pas de secret",
            '{"author": "Martin"}',
            '{"key": "production"}',
            '{"version": "1.2.3"}',
            "define('DB_NAME', 'production');",
            "define ('DB_NAME', 'production');",
            "define('WP_DEBUG', true);",
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_json_quoted_key_without_credential_is_not_masked(self) -> None:
        """La clé citée ne suffit pas : le nom et la valeur doivent peser."""
        for line in (
            '{"name": "production"}',
            '{"key": "name"}',
            '{"tokenizer": "bert-base"}',
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_plural_token_keys_are_masked(self) -> None:
        """Régression de revue : `tokens`/`TOKENS` ne sont pas `tokenizer`.

        `token(?![a-z])`, introduit pour épargner `tokenizer`, excluait aussi
        le pluriel : `tokens = "hunter2!hunter"` repartait en clair vers le
        LLM (0 masquage vérifié par exécution). Seul `tokenizer` doit rester
        lisible.
        """
        for line, secret in (
            ('tokens = "hunter2!hunter"', "hunter2!hunter"),
            ("TOKENS = hunter2!hunter", "hunter2!hunter"),
            ("tokens = 'hunter2!hunter'", "hunter2!hunter"),
            ('{"tokens": "hunter2!hunter"}', "hunter2!hunter"),
            ("--tokens=abcd1234efgh", "abcd1234efgh"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)

    def test_author_lookalikes_stay_readable(self) -> None:
        """`author`/`authors`/`authority` ne sont pas des noms de credentials."""
        for line in (
            '{"author": "Martin"}',
            '{"authors": "Martin Dupont"}',
            '{"authority": "example.invalid"}',
        ):
            with self.subTest(line=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

    def test_cli_user_password_edge_lengths_are_pinned(self) -> None:
        """`-u user:a` masque dès 1 caractère ; `-u user:` n'a rien à masquer."""
        masked, redactions = masking.mask_text("curl -u admin:a https://x")
        self.assertEqual(redactions, 1)
        self.assertNotIn("-u admin:a", masked)
        self.assertIn("admin", masked)

        unchanged = "curl -u admin: https://x"
        self.assertEqual(masking.mask_text(unchanged), (unchanged, 0))

    def test_space_separated_secret_directives_are_masked(self) -> None:
        """Revue (LOW) : formes espace-séparées hors `password` (`api_key`, `secret`, `token`)."""
        for line, secret in (
            ("api_key mysecret123", "mysecret123"),
            ("api-key mysecret123", "mysecret123"),
            ("secret mysecret123", "mysecret123"),
            ("token mysecret123", "mysecret123"),
            ("tokens mysecret123", "mysecret123"),
            ("passwd S3cretP4ss", "S3cretP4ss"),
            ("pwd S3cretP4ss", "S3cretP4ss"),
            ("password hunter2,abc12399", "hunter2,abc12399"),
            ("password hunter2;abc12399", "hunter2;abc12399"),
            ("password hunter2(test)99", "hunter2(test)99"),
            ('api_key "my secret 42"', "my secret 42"),
            ('secret "my secret 42', "my secret 42"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)

        for line in (
            "tokenizer bert-base",
            "api_key None",
            "secret null",
            "password $SECRET_ENV",
            "--name bob",
            "curl -u admin:$SECRET_ENV https://x",
            "# Token d'authentification à générer",
            "# Token authentication required",
        ):
            with self.subTest(readable=line):
                self.assertEqual(masking.mask_text(line), (line, 0))

        # Affectations avec échappement ou virgule : restent couvertes en entier.
        masked, redactions = masking.mask_text('password = "abc\\"def')
        self.assertEqual(redactions, 1)
        self.assertNotIn("abcdef", masked)
        self.assertNotIn("def", masked)

        masked, redactions = masking.mask_text("password=abcdef,ghijkl")
        self.assertEqual(redactions, 1)
        self.assertNotIn("abcdef", masked)
        self.assertNotIn("ghijkl", masked)

    def test_xml_value_with_lt_is_pinned(self) -> None:
        """Revue (LOW) : un `<` brut dans une valeur XML est masqué, pas les balises imbriquées."""
        for line, secret in (
            ("<password>P@ss<wo1234</password>", "P@ss<wo1234"),
            ("<api_key>ab<cd1234ef</api_key>", "ab<cd1234ef"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)

        # Une balise sœur ou parente ne doit pas avaler le bloc XML environnant.
        nested = "<auth><user>alice</user><password>S3cretP4ss99</password></auth>"
        masked, redactions = masking.mask_text(nested)
        self.assertEqual(redactions, 1)
        self.assertIn("<user>alice</user>", masked)
        self.assertNotIn("S3cretP4ss99", masked)

        # Vraie balise imbriquée : reste hors périmètre de la règle XML.
        inner_tag = "<password><nested>short</nested></password>"
        self.assertEqual(masking.mask_text(inner_tag), (inner_tag, 0))

    def test_netrc_backtick_value_is_pinned(self) -> None:
        """Revue (LOW) : valeur espace-séparée entre backticks masquée."""
        for line, secret in (
            ("password `S3cretP4ss99`", "S3cretP4ss99"),
            ("api_key `my secret 42`", "my secret 42"),
            ("password `S3cretP4ss99", "S3cretP4ss99"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)

    def test_mask_lines_preserves_line_count_for_multiline_values(self) -> None:
        self.assertEqual(masking.mask_lines([]), [])
        lines = ["<password>", "  my secret", "  phrase 42", "</password>"]
        masked = masking.mask_lines(lines)
        self.assertEqual(len(masked), 4)
        self.assertEqual(masked[0], "<password>")
        self.assertIn("<REDACTED:", masked[1])
        self.assertEqual(masked[2], "")
        self.assertEqual(masked[3], "</password>")

    def test_xml_closing_tag_case_insensitive_is_masked(self) -> None:
        """Revue (LOW) : `<PASSWORD>…</password>` apparié quelle que soit la casse."""
        for line, secret in (
            ("<PASSWORD>hunter2abc123</password>", "hunter2abc123"),
            ("<password>hunter2abc123</PASSWORD>", "hunter2abc123"),
            ("<Api_Key>S3cr3tValue99</api_key>", "S3cr3tValue99"),
        ):
            with self.subTest(line=line):
                masked, redactions = masking.mask_text(line)
                self.assertEqual(redactions, 1)
                self.assertNotIn(secret, masked)
                self.assertIn("<REDACTED:", masked)
