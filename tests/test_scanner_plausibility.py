"""Second étage des règles heuristiques : bruit écarté, vrais secrets gardés."""

from __future__ import annotations

import random
import string
from pathlib import Path

import pytest
from support.fake_secrets import fake_token
from support.git_repo import GitRepo

from heimdall.cli.scan import collect
from heimdall.mcp.masking import mask_text
from heimdall.scanner import FileTarget
from heimdall.scanner.detect import find_line_matches
from heimdall.scanner.detect import scan as scan_tree
from heimdall.scanner.hashing import SnippetHasher
from heimdall.scanner.randomness import pair_score
from heimdall.scanner.signature_engine import SignatureEngine

ORDINARY = Path(__file__).with_name("fixtures") / "ordinary_sensitive_lines.txt"
WEAK = "Hiver" + "2024" + "!x"
RANDOM = "qT7vXz2Lm9" + "RkW4bNc8Yd3Hs"


def _found(line: str) -> bool:
    return any(True for _ in find_line_matches(line))


def test_ordinary_lines_with_a_sensitive_name_do_not_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HEIMDALL_SNIPPET_HMAC_KEY", "00" * 32)
    lines = ORDINARY.read_text(encoding="utf-8").splitlines()
    assert len(lines) > 80
    # Une ligne vide entre deux : chaque ligne est jugée seule.
    text = "\n\n\n\n\n\n\n".join(lines)
    repo = GitRepo("heimdall-ordinary-")
    try:
        repo.write("a.txt", text)
        repo.stage("a.txt")
        for staged in (False, True):
            report = collect(repo.root, staged=staged)
            assert [text.split("\n")[item.line - 1] for item in report.findings] == []
    finally:
        repo.close()


@pytest.mark.parametrize(
    "line",
    [
        f'password = "{WEAK}"',
        f"DB_PASSWORD={WEAK}",
        f'cfg.password = "{WEAK}"',
        # Nom trompeur, valeur de mot de passe.
        f'password_hint = "{WEAK}"',
        f'token_name = "{WEAK}"',
        # Valeur aléatoire : l'entropie prend le relais du filtre.
        f'token_name = "{RANDOM}"',
        f'secret_path = "{RANDOM}"',
        # Format dédié : jamais filtré.
        f'token_label = "{fake_token("ghp_", 36)}"',
        'password_url = "postgres://bob:' + WEAK + '@db/app"',
        # Mot de passe avec points, sans guillemets : pas une expression de code.
        "password: Tr0ub4dor.Zebra.77",
        'password = "correct horse battery staple"',
    ],
)
def test_real_secrets_survive_the_noise_filter(line: str) -> None:
    assert _found(line)


def test_masking_is_not_weakened_by_the_noise_filter() -> None:
    line = 'password_label = "MotDePasse2"'
    assert not _found(line)
    assert "MotDePasse2" not in mask_text(line)[0]


def test_integrity_digest_is_public_only_in_its_field() -> None:
    digest = "sha384-" + "oqVuAfXRKap7fdgcCY5uykM6R9GqQ8Kuxy9rx7HNQlGYl1kPzQho1wx4JwY8wCab"
    assert not _found(f'<script integrity="{digest}">')
    assert not _found(f'"integrity": "{digest}",')
    assert _found(f'blob = "{digest}"')
    assert _found(f'integrity = "{digest[:-9]}"')


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("passwords.txt", "bob:soleil42bleu\n", 1),
        ("export/logins.csv", "bob;soleil42bleu\n", 1),
        ("comptes.txt", "# liste\nalice = Hiver2024\n", 1),
        ("passwords.txt", "https://example.com/api/v1/health\n", 0),
        ("notes.txt", "bob:soleil42bleu\n", 1),
        ("notes.txt", "- Julie.2: hiver2024\n", 0),
        ("a.py", 'USERS = ["marie:soleil42bleu"]\n', 1),
        ("notes.txt", "branch:fix42login\n", 0),
        ("notes.txt", "mark:step42done\n", 0),
        ("password.py", "branch:fix42login\n", 0),
        ("credentials.md", "voir:chapitre12\n", 0),
    ],
)
def test_account_list_files_flag_weak_passwords(
    tmp_path: Path, name: str, text: str, expected: int
) -> None:
    target = tmp_path / name
    target.parent.mkdir(exist_ok=True)
    target.write_text(text, encoding="utf-8")
    assert len(scan_tree(tmp_path)) == expected
    engine = SignatureEngine(SnippetHasher(key=b"T" * 32))
    assert len(engine.analyser(FileTarget(name, text))) == expected


def test_npm_environment_variable_is_not_a_token() -> None:
    assert not _found("npm_package_config_port: port,")
    assert _found("npm_" + "a1B2c3D4e5" * 3 + "f6G7h8")


@pytest.mark.parametrize(
    "line",
    [
        'MASTER_KEY = "the-quick-brown-fox-jumps-over"',
        'password = "mon mot de passe prod 2026!"',
        'passphrase = "le chat dort sur la table"',
    ],
)
def test_passphrase_with_ordinary_words_is_still_a_secret(line: str) -> None:
    assert _found(line)


@pytest.mark.parametrize(
    "line",
    [
        'password = "Veuillez saisir votre mot de passe"',
        'password = "The password must contain 8 characters"',
    ],
)
def test_interface_sentence_is_not_a_secret(line: str) -> None:
    assert not _found(line)


@pytest.mark.parametrize("template", ["{}", 'x = "{}"', "voir {} ici"])
@pytest.mark.parametrize("length", [20, 24, 28, 32])
def test_random_tokens_are_almost_always_seen(template: str, length: int) -> None:
    source = random.Random(length)  # noqa: S311 - tirage reproductible, pas un secret
    alphabet = string.ascii_letters + string.digits
    seen = sum(
        _found(template.format("".join(source.choice(alphabet) for _ in range(length))))
        for _ in range(300)
    )
    assert seen >= 285


@pytest.mark.parametrize(
    "name",
    [
        "xmlSecKeyDataX509GetKlass2",
        "V4L2_PIX_FMT_SGRBG10ALAW8",
        "MmGdbusModem3gppUssdProxy",
        "docs/internal/t116-samm-v2",
        "test_restore_v2_keeps_audit",
    ],
)
def test_identifiers_with_digits_are_not_random(name: str) -> None:
    assert not _found(f"voir {name} ici")


@pytest.mark.parametrize("value", ["", "a", "éé", "Üa", "пароль42", "İstanbul", "aK2", "x²٣"])
def test_pair_score_accepts_any_character(value: str) -> None:
    assert isinstance(pair_score(value), float)
