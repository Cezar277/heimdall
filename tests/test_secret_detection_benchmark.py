"""Benchmark de taux de détection (rappel / précision) et parité masquage.

Exerce le **pipeline complet du scanner** (``Scanner(SignatureEngine())`` sur
``FileTarget`` + empreintes ``SnippetHasher`` exactes) et non seulement le
registre isolé : chaque cas positif doit produire un ``Finding`` dont le
``snippet_hash`` correspond au secret exact attendu.

Inclut les formats ajoutés (OpenAI, Anthropic, SendGrid, Hugging Face,
GCP service account avec clé privée réelle, Azure connection string,
Slack webhook, PyPI) ainsi que des contrôles négatifs explicites (y compris
``"type": "service_account"`` seul et ``"private_key_id"`` seul).

Toutes les valeurs sont manifestement synthétiques, construites à l'exécution.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

import pytest

from heimdall.mcp.masking import REDACTION_MARKER, mask_text
from heimdall.scanner.hashing import KEY_ENV, SnippetHasher
from heimdall.scanner.interface import FileTarget, Scanner
from heimdall.scanner.signature_engine import SignatureEngine

MIN_RECALL = 0.95
MIN_PRECISION = 0.95


@dataclass(frozen=True)
class BenchmarkCase:
    category: str
    sample: str
    secret_value: str | None  # None = cas bénin (négatif)


def _corpus() -> list[BenchmarkCase]:
    """Corpus synthétique représentatif (positifs + négatifs)."""
    aws_key = "AKIA" + "IOSFODNN7SYNTHET"
    aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "SYNTHETIC1"
    stripe_sk = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    slack_bot = "xoxb-" + "123456789012-123456789012-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    slack_app = "xapp-1-A0123456789-1234567890123-" + "a1b2c3d4e5f6" * 4
    slack_hook = (
        "https://hooks.slack.com/services/"
        + "T0123456789/B0123456789/"
        + "AbCdEfGhIjKlMnOpQrStUvWx"
    )
    gh_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    gh_fg = "github_pat_" + "11ABCDEFG0123456789_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
    jwt_val = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJoZWltZGFsbC1zeW50aGV0aWMiLCJleHAiOjB9."
        "ZmFrZS1zaWduYXR1cmUtaGVpbWRhbGw"
    )
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY" + "-----"
    gcp_pem_inline = (
        "-----BEGIN PRIVATE KEY-----\\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAA==\\n"
        "-----END PRIVATE KEY-----"
    )
    openai_proj = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    openai_classic = "sk-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    anthropic = "sk-ant-api03-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    sendgrid = "SG." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"
    hf = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
    pypi = "pypi-AgEIcHlwaS5vcmc" + "CJ" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    gitlab = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
    google_api = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
    google_oauth = "ya29." + "a0ARrdaM9SyntheticToken123456789"
    npm_tok = "npm_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    stripe_wh = "whsec_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
    do_tok = "dop_v1_" + "0123456789abcdef" * 4
    shopify = "shpat_" + "0123456789abcdef" * 2
    azure_key = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="
    db_pass = "P@ssw0rd!" + "Synth#2026"  # noqa: S105
    url_pass = "SynthPass" + "!99"  # noqa: S105
    auth_tok = "dXNlcjpTeW50aFBhc3MhOTk="

    return [
        # Positifs (28 cas vérifiés par empreinte exacte dans le pipeline complet)
        BenchmarkCase("aws_access_key", f'AWS_ACCESS_KEY_ID = "{aws_key}"', aws_key),
        BenchmarkCase("aws_secret_key", f'aws_secret_access_key = "{aws_secret}"', aws_secret),
        BenchmarkCase("stripe_sk", f'STRIPE_KEY = "{stripe_sk}"', stripe_sk),
        BenchmarkCase("slack_bot", f'SLACK_TOKEN = "{slack_bot}"', slack_bot),
        BenchmarkCase("slack_app", f'SLACK_APP_TOKEN = "{slack_app}"', slack_app),
        BenchmarkCase("slack_webhook", f'SLACK_WEBHOOK = "{slack_hook}"', slack_hook),
        BenchmarkCase("github_pat", f'GITHUB_TOKEN = "{gh_pat}"', gh_pat),
        BenchmarkCase("github_fine_grained", f'GH_FG = "{gh_fg}"', gh_fg),
        BenchmarkCase("jwt", f'TOKEN = "{jwt_val}"', jwt_val),
        BenchmarkCase("pem_header", pem_hdr, pem_hdr),
        BenchmarkCase(
            "gcp_sa_private_key",
            f'{{"type": "service_account", "private_key": "{gcp_pem_inline}"}}',
            gcp_pem_inline,
        ),
        BenchmarkCase("openai_proj", f'OPENAI_API_KEY = "{openai_proj}"', openai_proj),
        BenchmarkCase("openai_classic", f'OPENAI_API_KEY = "{openai_classic}"', openai_classic),
        BenchmarkCase("anthropic", f'ANTHROPIC_API_KEY = "{anthropic}"', anthropic),
        BenchmarkCase("sendgrid", f'SENDGRID_API_KEY = "{sendgrid}"', sendgrid),
        BenchmarkCase("huggingface", f'HF_TOKEN = "{hf}"', hf),
        BenchmarkCase("pypi", f'TWINE_PASSWORD = "{pypi}"', pypi),
        BenchmarkCase("gitlab", f'GITLAB_TOKEN = "{gitlab}"', gitlab),
        BenchmarkCase("google_api", f'GOOGLE_KEY = "{google_api}"', google_api),
        BenchmarkCase("google_oauth", f'OAUTH = "{google_oauth}"', google_oauth),
        BenchmarkCase("npm", f'NPM_TOKEN = "{npm_tok}"', npm_tok),
        BenchmarkCase("stripe_webhook", f'WEBHOOK = "{stripe_wh}"', stripe_wh),
        BenchmarkCase("digitalocean", f'DO_TOKEN = "{do_tok}"', do_tok),
        BenchmarkCase("shopify", f'SHOPIFY_TOKEN = "{shopify}"', shopify),
        BenchmarkCase(
            "azure_conn",
            f"DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={azure_key};",
            azure_key,
        ),
        BenchmarkCase("db_password", f'DB_PASSWORD = "{db_pass}"', db_pass),
        BenchmarkCase("url_credentials", f"postgres://admin:{url_pass}@db.local/app", url_pass),
        BenchmarkCase("auth_header", f"Authorization: Basic {auth_tok}", auth_tok),
        # Négatifs (contrôles bénins, dont GCP sans matériel privé)
        BenchmarkCase("benign_env_ref", 'DB_PASSWORD = "${DB_PASSWORD}"', None),
        BenchmarkCase("benign_placeholder", 'API_KEY = "<votre_cle_ici>"', None),
        BenchmarkCase("benign_code", "def compute_total(items: list[int]) -> int:", None),
        BenchmarkCase("benign_cert", "-----BEGIN CERTIFICATE-----", None),
        BenchmarkCase(
            "benign_gcp_type_only",
            '{"type": "service_account", "project_id": "demo-proj"}',
            None,
        ),
        BenchmarkCase(
            "benign_gcp_pkid_only",
            '{"private_key_id": "0000111122223333444455556666777788889999"}',
            None,
        ),
        BenchmarkCase("benign_gcp_user", '{"type": "authorized_user"}', None),
        BenchmarkCase("benign_url_no_pass", "https://example.com/api/v1/health", None),
        BenchmarkCase("benign_short_sk", 'LABEL = "sk-short"', None),
        BenchmarkCase("benign_short_hf", 'LABEL = "hf_short"', None),
        BenchmarkCase("benign_short_sg", 'LABEL = "SG.short.key"', None),
        BenchmarkCase("benign_short_pypi", 'LABEL = "pypi-short"', None),
        BenchmarkCase("benign_azure_short", "AccountKey=short", None),
        BenchmarkCase("benign_bool", "debug = true", None),
        BenchmarkCase("benign_tokenizer", "tokenizer = load_tokenizer()", None),
        BenchmarkCase("benign_author", 'author = "Alice"', None),
        BenchmarkCase("benign_none", "password = None", None),
    ]


def compute_metrics() -> dict[str, object]:
    cases = _corpus()
    hasher = SnippetHasher()
    scanner = Scanner(SignatureEngine(hasher=hasher))
    tp = fp = fn = tn = 0
    missed: list[str] = []
    false_positives: list[str] = []
    masking_misses: list[str] = []

    for case in cases:
        findings = scanner.scan(FileTarget(path=f"bench/{case.category}.txt", text=case.sample))
        found_hashes = {finding.snippet_hash for finding in findings}
        if case.secret_value is not None:
            expected_hash = hasher.hash(case.secret_value)
            if expected_hash in found_hashes:
                tp += 1
            else:
                fn += 1
                missed.append(case.category)
            masked, count = mask_text(case.sample)
            if count == 0 or REDACTION_MARKER not in masked or case.secret_value in masked:
                masking_misses.append(case.category)
        elif findings:
            fp += 1
            false_positives.append(case.category)
        else:
            tn += 1

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "missed": missed,
        "false_positives": false_positives,
        "masking_misses": masking_misses,
    }


def test_secret_detection_benchmark_meets_ci_thresholds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Seuil CI : rappel >= 95 %, précision >= 95 % (pipeline complet), masquage 100 %."""
    monkeypatch.setenv(KEY_ENV, "42" * 32)
    metrics = compute_metrics()
    recall = float(metrics["recall"])  # type: ignore[arg-type]
    precision = float(metrics["precision"])  # type: ignore[arg-type]
    assert recall >= MIN_RECALL, f"rappel insuffisant : {metrics}"
    assert precision >= MIN_PRECISION, f"précision insuffisante : {metrics}"
    assert metrics["masking_misses"] == [], f"fuites au masquage : {metrics}"


def test_e03_masking_covers_all_audit_leaks() -> None:
    """Non-régression E-03 : aucune des formes citées par l'audit ne fuit."""
    samples = [
        ('{"password": "' + "hunter2!hunter" + '"}', "hunter2!hunter"),
        ("'api_key': '" + "abcd1234efgh" + "'", "abcd1234efgh"),
        ('password = "' + "it's-secret-123" + '"', "it's-secret-123"),
        ("password = " + "my secret pass phrase 42", "my secret pass phrase 42"),
        ("password=" + "abc,defghijk99", "abc,defghijk99"),
        ("DB_PASSWORD: " + "p@ss;word1234", "p@ss;word1234"),
        ("<password>" + "Sup3rS3cret" + "</password>", "Sup3rS3cret"),
        ("define('DB_PASSWORD', '" + "S3cr3tValue99" + "');", "S3cr3tValue99"),
        ("machine github.com login bob password " + "S3cretP4ss", "S3cretP4ss"),
        ("curl -u admin:" + "Sup3rS3cret" + " https://x", "Sup3rS3cret"),
        ("--password " + "Sup3rS3cret99", "Sup3rS3cret99"),
    ]
    for line, secret in samples:
        masked, count = mask_text(line)
        assert count >= 1, line
        assert secret not in masked, line
        assert REDACTION_MARKER in masked, line


if __name__ == "__main__":
    os.environ.setdefault(KEY_ENV, "42" * 32)
    report = compute_metrics()
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(
        0
        if float(report["recall"]) >= MIN_RECALL  # type: ignore[arg-type]
        and float(report["precision"]) >= MIN_PRECISION  # type: ignore[arg-type]
        and not report["masking_misses"]
        else 1
    )
