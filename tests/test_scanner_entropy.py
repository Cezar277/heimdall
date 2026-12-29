"""T23 : détection générique, seuils, contexte et non-régressions sécurité."""

import base64
import hashlib
import json
import time
from dataclasses import asdict, replace
from pathlib import Path

import pytest

import heimdall.scanner.entropy_detection as module
import heimdall.scanner.signatures as registry
from heimdall.scanner import DiffTarget, EntropyConfig, FileTarget, Finding, Scanner
from heimdall.scanner.allowlist import Allowlist, AllowlistRule
from heimdall.scanner.detect import Scanner as TreeScanner
from heimdall.scanner.entropy import shannon_entropy
from heimdall.scanner.entropy_detection import (
    check_multiline_overflow,
    find_entropy_matches,
    find_line_matches,
)
from heimdall.scanner.errors import ScanError
from heimdall.scanner.hashing import SnippetHasher
from heimdall.scanner.policy import prepare_text
from heimdall.scanner.public_digests import public_digest_kinds
from heimdall.scanner.signature_engine import SignatureEngine
from heimdall.scanner.signatures import SignatureMatch
from heimdall.scanner.signatures.model import ALLOWED_SECRET_TYPES
from heimdall.scanner.signatures.prefilter import Prefilter


def synthetic_value(alphabet: str) -> str:
    """Aucune valeur émise par un fournisseur, corpus reproductible."""
    digest = hashlib.sha256(b"heimdall-t23-synthetic-only").digest()
    return digest.hex() if alphabet == "hex" else base64.b64encode(digest).decode()


@pytest.mark.parametrize("alphabet", ["hex", "base64"])
def test_unknown_value_reaches_both_scanner_paths(tmp_path: Path, alphabet: str) -> None:
    value = synthetic_value(alphabet)
    text = f'example_value = "{value}"\n'
    hasher = SnippetHasher(key=b"T" * 32)
    target = FileTarget("config.py", text)
    (tmp_path / target.path).write_text(text)
    tree = TreeScanner(tmp_path, hasher=hasher).scan()
    engine = Scanner(SignatureEngine(hasher)).scan(target)
    assert tree == engine
    assert len(tree) == 1
    finding = tree[0]
    assert finding.source == "entropy"
    assert finding.type == f"high_entropy_{alphabet}"
    assert finding.entropy == round(shannon_entropy(value.encode()), 4)
    assert finding.snippet_hash == hasher.hash(value)
    assert value not in repr(finding)
    assert Finding.from_dict(finding.as_dict()) == finding


def test_threshold_and_minimum_length_are_configurable(tmp_path: Path) -> None:
    value = synthetic_value("base64")
    target = FileTarget("config.py", value)
    hasher = SnippetHasher(key=b"T" * 32)
    assert SignatureEngine(hasher).analyser(target)
    assert not SignatureEngine(hasher, entropy_config=EntropyConfig(base64_threshold=6)).analyser(
        target
    )
    assert not SignatureEngine(hasher, entropy_config=EntropyConfig(min_length=100)).analyser(
        target
    )
    (tmp_path / target.path).write_text(value)
    assert not TreeScanner(
        tmp_path, hasher=hasher, entropy_config=EntropyConfig(base64_threshold=6)
    ).scan()
    short_hex = "0123456789abcdef"
    assert not tuple(find_entropy_matches(short_hex))
    assert tuple(find_entropy_matches(short_hex, EntropyConfig(min_length=16)))
    assert tuple(find_entropy_matches(short_hex, EntropyConfig(min_length=16, hex_threshold=4)))


@pytest.mark.parametrize("value", [0, -1, True, "4", float("nan"), float("inf"), 8])
@pytest.mark.parametrize("field", ["hex_threshold", "base64_threshold", "min_length"])
def test_invalid_configuration_is_refused(field: str, value: object) -> None:
    with pytest.raises(ValueError, match="configuration d'entropie invalide"):
        EntropyConfig(**{field: value})


def test_low_entropy_is_not_a_candidate() -> None:
    assert not tuple(find_entropy_matches("a" * 100))


def test_distinct_values_same_line_and_limit() -> None:
    text = synthetic_value("hex") + ' "' + synthetic_value("base64") + '"'
    hasher = SnippetHasher(key=b"T" * 32)
    target = FileTarget("config.py", text)
    assert len(Scanner(SignatureEngine(hasher)).scan(target)) == 2
    with pytest.raises(ScanError):
        SignatureEngine(hasher, max_findings=1).analyser(target)


def test_no_entropy_join_of_arbitrary_lines() -> None:
    target = DiffTarget("config.py", ((10, "0123456789abcdef"), (11, "ABCDEF9876543210")))
    assert not SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(target)


@pytest.mark.parametrize("alphabet", ["hex", "base64"])
def test_unquoted_env_assignment_is_detected(alphabet: str) -> None:
    target = FileTarget(".env", "CREDENTIAL=" + synthetic_value(alphabet))
    findings = SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(target)
    assert len(findings) == 1
    assert findings[0].type == f"high_entropy_{alphabet}"


def test_invalid_byte_inside_candidate_is_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_bytes(b"AKIA12345678\xff12345678")
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        TreeScanner(tmp_path, hasher=SnippetHasher(key=b"T" * 32), strict=True).scan()


def test_complete_assignment_does_not_hide_an_incomplete_one() -> None:
    text = 'aws_secret_key = "' + "A" * 40 + '"; aws_secret_key = ' + "x" * 5000 + "\nvalue"
    with pytest.raises(ScanError):
        SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(FileTarget("config.py", text))


def test_invalid_config_object_is_refused_by_both_motors(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="configuration d'entropie invalide"):
        SignatureEngine(entropy_config=None)
    with pytest.raises(ValueError, match="configuration d'entropie invalide"):
        TreeScanner(tmp_path, hasher=SnippetHasher(key=b"T" * 32), entropy_config=None)


@pytest.mark.parametrize(
    "wrapper",
    [
        "sha256 = '{}'",
        "commit = '{}'",
        "checksum = '{}'",
        "integrity = 'sha512-{}'",
        "data:text/plain;base64,{}",
        "'{}'",
        "sha1-{}",
        "sha256-{}",
        "sha384-{}",
        "sha512-{}",
        "md5-{}",
        "prefix-{}",
        "prefix.{}",
        "x{}",
        "a{}",
        "x-{}",
        "x_{}",
        "x+{}",
        "x/{}",
        "{}-suffix",
        "{}x",
    ],
)
@pytest.mark.parametrize("alphabet", ["hex", "base64"])
def test_labels_cannot_hide_unknown_candidates(tmp_path: Path, wrapper: str, alphabet: str) -> None:
    text = wrapper.format(synthetic_value(alphabet))
    (tmp_path / "config.py").write_text(text)
    hasher = SnippetHasher(key=b"T" * 32)
    tree = TreeScanner(tmp_path, hasher=hasher).scan()
    engine = SignatureEngine(hasher).analyser(FileTarget("config.py", text))
    assert tree == engine
    assert tree and all(f.source == "entropy" for f in tree)
    assert all(f.type in ALLOWED_SECRET_TYPES for f in tree)
    if alphabet == "hex":
        assert all(f.type == "high_entropy_hex" for f in tree)


@pytest.mark.parametrize(
    ("relative", "text", "kind", "candidate"),
    [
        (
            "docker-compose.yml",
            f"image: python:3.12-slim@sha256:{synthetic_value('hex')}",
            "docker",
            synthetic_value("hex"),
        ),
        (
            "settings.json",
            f'"image": "python:3.12-slim@sha256:{synthetic_value("hex")}",',
            "docker",
            synthetic_value("hex"),
        ),
        (
            "Dockerfile",
            "FROM --platform=linux/amd64 "
            f"python:3.12-slim@sha256:{synthetic_value('hex')}",
            "docker",
            synthetic_value("hex"),
        ),
        (
            "requirements.lock",
            f"--hash=sha256:{synthetic_value('hex')}",
            "lockfile",
            synthetic_value("hex"),
        ),
        (
            ".github/workflows/ci.yml",
            f"uses: actions/checkout@{synthetic_value('hex')[:40]}",
            "github_action",
            synthetic_value("hex")[:40],
        ),
        (
            ".github/workflows/ci.json",
            f'"uses": "actions/checkout@{synthetic_value("hex")[:40]}",',
            "github_action",
            synthetic_value("hex")[:40],
        ),
    ],
)
def test_public_digest_warning_parity_and_no_cleartext(
    tmp_path: Path,
    relative: str,
    text: str,
    kind: str,
    candidate: str,
) -> None:
    """#298 : WARN syntaxique identique dans les deux moteurs, finding inchangé."""
    target = tmp_path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    hasher = SnippetHasher(key=b"T" * 32)
    tree_scanner = TreeScanner(tmp_path, hasher=hasher)
    tree_findings = tree_scanner.scan()
    engine = SignatureEngine(hasher)
    engine_findings = engine.analyser(FileTarget(relative, text))

    assert tree_findings == engine_findings
    assert len(tree_findings) == 1
    assert tree_findings[0].type == "high_entropy_hex"
    assert tree_findings[0].source == "entropy"
    assert tree_findings[0].status == "detecte"
    assert tree_scanner.public_digest_warnings == engine.public_digest_warnings
    assert [
        (warning.kind, warning.file, warning.line)
        for warning in tree_scanner.public_digest_warnings
    ] == [(kind, relative, 1)]
    assert candidate not in repr(tree_scanner.public_digest_warnings)
    assert candidate not in repr(engine.public_digest_warnings)

    match = next(item for item in find_line_matches(text) if item.type == "high_entropy_hex")
    assert public_digest_kinds(text) == {
        (match.start, match.start + len(match.value)): kind,
    }


@pytest.mark.parametrize(
    "text",
    [
        f"sha256 = '{synthetic_value('hex')}'",
        f"image: '{synthetic_value('hex')}'",
        f"uses: actions/checkout@{synthetic_value('hex')}",
    ],
)
def test_public_digest_warning_requires_unambiguous_syntax(
    tmp_path: Path,
    text: str,
) -> None:
    """Un label ou une longueur proche ne doit jamais masquer le finding."""
    (tmp_path / "config.py").write_text(text, encoding="utf-8")
    hasher = SnippetHasher(key=b"T" * 32)
    tree_scanner = TreeScanner(tmp_path, hasher=hasher)
    tree_findings = tree_scanner.scan()
    engine = SignatureEngine(hasher)
    engine_findings = engine.analyser(FileTarget("config.py", text))

    assert tree_findings == engine_findings
    assert tree_findings
    assert tree_scanner.public_digest_warnings == ()
    assert engine.public_digest_warnings == ()
    assert public_digest_kinds(text) == {}


def test_public_digest_allowlist_precedes_warning(tmp_path: Path) -> None:
    """Un digest explicitement allowlisté est tracé, sans finding ni WARN."""
    candidate = synthetic_value("hex")
    text = f"image: python:3.12-slim@sha256:{candidate}"
    (tmp_path / "docker-compose.yml").write_text(text, encoding="utf-8")
    rule = AllowlistRule(
        name="verified-public-digest",
        description="Digest public vérifié manuellement",
        paths=("docker-compose.yml",),
        secret_types=("high_entropy_hex",),
        exact_keywords=(candidate,),
    )
    allowlist = Allowlist(rules=(rule,))
    hasher = SnippetHasher(key=b"T" * 32)
    tree_scanner = TreeScanner(tmp_path, hasher=hasher, allowlist=allowlist)
    engine = SignatureEngine(hasher, allowlist=allowlist)

    assert tree_scanner.scan() == []
    assert engine.analyser(FileTarget("docker-compose.yml", text)) == []
    assert len(tree_scanner.traces) == len(engine.traces) == 1
    assert tree_scanner.public_digest_warnings == ()
    assert engine.public_digest_warnings == ()


def test_hex_fragment_offsets_and_hashes_do_not_include_non_hex_affixes(tmp_path: Path) -> None:
    value = synthetic_value("hex")
    text = f'example_value = "prefix-{value}-suffix"'
    matches = tuple(find_entropy_matches(text))
    assert len(matches) == 1
    match = matches[0]
    assert match.value == value
    assert match.start == text.index(value)
    assert text[match.start : match.start + len(match.value)] == value
    hasher = SnippetHasher(key=b"T" * 32)
    (tmp_path / "config.py").write_text(text)
    for findings in (
        TreeScanner(tmp_path, hasher=hasher).scan(),
        SignatureEngine(hasher).analyser(FileTarget("config.py", text)),
    ):
        assert len(findings) == 1
        assert findings[0].snippet_hash == hasher.hash(value)
        assert findings[0].entropy == round(shannon_entropy(value.encode()), 4)
        assert value not in json.dumps(asdict(findings[0]))


def test_two_hex_fragments_in_one_token_are_both_detected() -> None:
    first = synthetic_value("hex")
    second = hashlib.sha256(b"heimdall-t23-second-synthetic-only").hexdigest()
    text = f"x{first}x{second}x"
    matches = tuple(find_entropy_matches(text))
    assert [match.value for match in matches] == [first, second]
    assert [match.start for match in matches] == [1, len(first) + 2]


def test_deadline_is_checked_before_scoring_a_hex_fragment(monkeypatch) -> None:
    times = iter([0.0, 0.0, 0.0, 2.0])
    monkeypatch.setattr("heimdall.scanner.entropy_detection.time.monotonic", lambda: next(times))
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(find_entropy_matches("prefix-" + synthetic_value("hex"), deadline=1.0))


def test_known_signature_does_not_hide_a_separate_hex_fragment() -> None:
    value = synthetic_value("hex")
    text = "ghp_" + "A" * 36 + "-" + value
    findings = SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(FileTarget("config.py", text))
    assert {(finding.source, finding.type) for finding in findings} == {
        ("regex", "pat"),
        ("entropy", "high_entropy_hex"),
    }


def test_uuid_shape_is_not_an_exclusion() -> None:
    value = synthetic_value("hex")
    uuid = "-".join((value[:8], value[8:12], value[12:16], value[16:20], value[20:32]))
    assert tuple(find_entropy_matches(uuid))


@pytest.mark.parametrize("label", ["stripe", "slack", "pat", "jwt", "unknown", ""])
def test_multiline_overflow_is_not_provider_specific(tmp_path: Path, label: str) -> None:
    value = synthetic_value("base64")
    text = (f"{label} = " if label else "") + " " * 5000 + "\n" + value
    (tmp_path / "config.py").write_text(text)
    hasher = SnippetHasher(key=b"T" * 32)
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        TreeScanner(tmp_path, hasher=hasher, strict=True).scan()
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        SignatureEngine(hasher).analyser(FileTarget("config.py", text))


@pytest.mark.parametrize(
    "line,config",
    [(None, EntropyConfig()), (b"abc", EntropyConfig()), ("abc", None), ("abc", object())],
)
@pytest.mark.parametrize("detector", [find_entropy_matches, find_line_matches])
def test_direct_function_rejects_invalid_inputs(line: object, config: object, detector) -> None:
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(detector(line, config))


@pytest.mark.parametrize("detector", [find_entropy_matches, find_line_matches])
def test_oversized_token_refuses_before_shannon_or_signature_work(monkeypatch, detector) -> None:
    def forbidden(*args):
        pytest.fail("unbounded token reached signature matching or Shannon")

    monkeypatch.setattr("heimdall.scanner.entropy_detection.shannon_entropy", forbidden)
    monkeypatch.setattr("heimdall.scanner.entropy_detection.find_signature_matches", forbidden)
    with pytest.raises(ScanError):
        tuple(detector("a" * 1_048_576))


def test_deadline_is_checked_inside_a_line(monkeypatch) -> None:
    times = iter([0.0, 0.0, 2.0])
    monkeypatch.setattr("heimdall.scanner.entropy_detection.time.monotonic", lambda: next(times))
    with pytest.raises(ScanError):
        tuple(find_entropy_matches("first second third", deadline=1.0))


def test_megabyte_token_and_expired_deadline_in_both_engines(tmp_path: Path) -> None:
    text = "a" * 1_048_576
    (tmp_path / "config.py").write_text(text)
    hasher = SnippetHasher(key=b"T" * 32)
    for deadline in (None, 0.0):
        with pytest.raises(ScanError):
            TreeScanner(tmp_path, hasher=hasher, strict=True).scan(deadline=deadline)
        with pytest.raises(ScanError):
            SignatureEngine(hasher, deadline=deadline).analyser(FileTarget("config.py", text))


@pytest.mark.parametrize("size", [4096, 4097])
def test_token_limit_is_inclusive(size: int) -> None:
    if size == 4096:
        assert not tuple(find_entropy_matches("A" * size))
    else:
        with pytest.raises(ScanError):
            tuple(find_entropy_matches("A" * size))


def test_low_entropy_fragment_cannot_hide_behind_overflow() -> None:
    text = "A" * 20 + " " * 5000 + "\n" + "B" * 20
    with pytest.raises(ScanError):
        SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(FileTarget("config.py", text))


def test_overflow_without_candidate_or_assignment_remains_scannable() -> None:
    text = "#" * 5000 + "\nshort"
    assert (
        SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(FileTarget("config.py", text)) == []
    )


def test_signature_id_entropy_does_not_control_source() -> None:
    hasher = SnippetHasher(key=b"T" * 32)
    match = SignatureMatch("aws", "entropy", "A" * 20)
    findings = []
    SignatureEngine(hasher)._append(findings, set(), match, 1, "config.py")
    assert findings[0].source == "regex"


def test_real_registry_rule_named_entropy_stays_regex(tmp_path: Path, monkeypatch) -> None:
    rule = replace(registry.RULES[0], id="entropy")
    monkeypatch.setattr(registry, "RULES", (rule,))
    monkeypatch.setattr(registry, "_PREFILTER", Prefilter((rule,), {}))
    hasher = SnippetHasher(key=b"T" * 32)
    target = FileTarget("config.py", rule.positive_example)
    (tmp_path / target.path).write_text(target.text)
    for findings in (
        SignatureEngine(hasher).analyser(target),
        TreeScanner(tmp_path, hasher=hasher).scan(),
    ):
        assert findings and all(f.source == "regex" for f in findings)


def test_removed_context_surface_cannot_expose_cleartext() -> None:
    assert not hasattr(module, "ScanContext")
    assert not hasattr(module, "context_lines")
    value = synthetic_value("hex")
    finding = SignatureEngine(SnippetHasher(key=b"T" * 32)).analyser(FileTarget("x", value))[0]
    assert value not in json.dumps(asdict(finding))
    assert value not in str(finding)


@pytest.mark.parametrize("preceding", ["evil", ["x"], ("x",), (object(),), None])
@pytest.mark.parametrize("detector", [find_entropy_matches, find_line_matches])
def test_direct_function_rejects_invalid_preceding_matches(preceding: object, detector) -> None:
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(detector("abc", preceding_matches=preceding))


@pytest.mark.parametrize(
    "deadline",
    [
        "demain",
        True,
        False,
        float("nan"),
        float("inf"),
        -float("inf"),
        object(),
        pytest.param(10**400, id="oversized-integer"),
    ],
)
@pytest.mark.parametrize("detector", [find_entropy_matches, find_line_matches])
def test_direct_functions_reject_invalid_deadlines(deadline: object, detector) -> None:
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(detector("abc", deadline=deadline))
    # No token or delimiter: validation must precede every early return.
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        check_multiline_overflow("", "", deadline=deadline)


@pytest.mark.parametrize(
    "line,following,config",
    [
        (None, "abc", EntropyConfig()),
        ("abc", None, EntropyConfig()),
        ("abc", "def", None),
        ("abc", "def", object()),
    ],
)
def test_direct_overflow_guard_rejects_invalid_inputs(line, following, config) -> None:
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        check_multiline_overflow(line, following, config)


@pytest.mark.parametrize("deadline", [None, 10**15, 1e300])
def test_direct_functions_accept_valid_deadlines(deadline: float | None) -> None:
    assert not tuple(find_entropy_matches("abc", deadline=deadline))
    assert check_multiline_overflow("abc", "def", deadline=deadline) is None


def test_empty_overflow_guard_still_checks_expired_deadline() -> None:
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        check_multiline_overflow("", "", deadline=0.0)


def test_benign_minified_json_overflow_is_an_explicit_refusal(tmp_path: Path) -> None:
    line = json.dumps({"a": [0] * 2500}, separators=(",", ":"))
    assert len(line) > 4096
    assert json.loads(line) == {"a": [0] * 2500}
    assert not tuple(find_entropy_matches(line))
    text = line + "\n{}"
    (tmp_path / "data.jsonl").write_text(text)
    hasher = SnippetHasher(key=b"T" * 32)
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        check_multiline_overflow(line, "{}")
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        TreeScanner(tmp_path, hasher=hasher, strict=True).scan()
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        SignatureEngine(hasher).analyser(FileTarget("data.jsonl", text))


@pytest.mark.parametrize("separator", ["-", " ", ".", "_"])
def test_short_inline_hex_fragments_are_a_documented_known_limit(
    tmp_path: Path, separator: str
) -> None:
    value = synthetic_value("hex")
    fragmented = separator.join(value[index : index + 8] for index in range(0, len(value), 8))
    assert "".join(fragmented.split(separator)) == value
    text = f'example_value = "{fragmented}"'
    assert not tuple(find_entropy_matches(text))
    (tmp_path / "config.py").write_text(text)
    hasher = SnippetHasher(key=b"T" * 32)
    assert TreeScanner(tmp_path, hasher=hasher).scan() == []
    assert SignatureEngine(hasher).analyser(FileTarget("config.py", text)) == []


def test_half_million_micro_tokens_use_one_lexical_pass(monkeypatch) -> None:
    original = module._tokens
    passes = 0
    visited = 0

    def counted(line, deadline):
        nonlocal passes, visited
        passes += 1
        for token in original(line, deadline):
            visited += 1
            yield token

    def forbidden(*args):
        pytest.fail("micro tokens must not reach signatures or Shannon in the entropy detector")

    monkeypatch.setattr(module, "_tokens", counted)
    monkeypatch.setattr(module, "find_signature_matches", forbidden)
    monkeypatch.setattr(module, "shannon_entropy", forbidden)
    assert not tuple(find_entropy_matches("a " * 500_000))
    assert passes == 1
    assert visited == 500_000


def test_expired_deadline_rejects_dense_line_before_any_work(tmp_path: Path, monkeypatch) -> None:
    def forbidden(*args):
        pytest.fail("expired deadline must refuse before lexical or signature work")

    text = "a " * 500_000
    (tmp_path / "config.py").write_text(text)
    monkeypatch.setattr(module, "_tokens", forbidden)
    monkeypatch.setattr(module, "find_signature_matches", forbidden)
    monkeypatch.setattr("heimdall.scanner.detect.find_signature_matches", forbidden)
    monkeypatch.setattr("heimdall.scanner.signature_engine.find_signature_matches", forbidden)
    hasher = SnippetHasher(key=b"T" * 32)
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(find_entropy_matches(text, deadline=0.0))
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(find_line_matches(text, deadline=0.0))
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        TreeScanner(tmp_path, hasher=hasher).scan(deadline=0.0)
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        SignatureEngine(hasher, deadline=0.0).analyser(FileTarget("config.py", text))


@pytest.mark.parametrize("engine", ["tree", "target"])
def test_signature_results_are_reused_for_lines_and_adjacent_windows(
    tmp_path: Path, monkeypatch, engine
):
    calls = []
    original = registry.find_signature_matches

    def counted(line, words=None):
        calls.append(line)
        return original(line, words)

    for path in (
        "heimdall.scanner.entropy_detection.find_signature_matches",
        "heimdall.scanner.detect.find_signature_matches",
        "heimdall.scanner.signature_engine.find_signature_matches",
    ):
        monkeypatch.setattr(path, counted)
    lines = ["aws_secret_access_key =", '"' + synthetic_value("hex")[:40] + '"', "benign"]
    text = "\n".join(lines)
    hasher = SnippetHasher(key=b"T" * 32)
    (tmp_path / "config.py").write_text(text)
    findings = (
        TreeScanner(tmp_path, hasher=hasher).scan()
        if engine == "tree"
        else SignatureEngine(hasher).analyser(FileTarget("config.py", text))
    )
    assert [(f.line, f.type, f.source) for f in findings] == [
        (1, "aws", "regex"), (1, "credential", "regex"),
    ]
    # Aucun nom sensible dans `lines[1] + lines[2]` : le filtre évite les deux appels (#327).
    assert calls == [lines[0] + lines[1], lines[0], lines[2]]


def test_dense_line_checks_deadline_after_its_single_signature_scan(monkeypatch) -> None:
    now = 0.0
    signature_calls = 0

    def signatures(line, words=None):
        nonlocal now, signature_calls
        signature_calls += 1
        now = 2.0
        return ()

    monkeypatch.setattr(module.time, "monotonic", lambda: now)
    monkeypatch.setattr(module, "find_signature_matches", signatures)
    with pytest.raises(ScanError, match="^scan impossible : entrée non analysable$"):
        tuple(find_line_matches("a " * 500_000, deadline=1.0))
    assert signature_calls == 1


# -- V-18 (#289) : déduplication entropie/signature par position ---------------

#: Valeurs synthétiques du ticket : elles contiennent le marqueur ``dummy``.
_CONN = "Zx8Q" + "dummy" + "Lp9Rt4Vb7Kq3Wz9Tg"
_HEX = synthetic_value("hex")[:40]


def _scan_both(tmp_path: Path, text: str, *exact: str) -> list[tuple[int, str, str]]:
    """``(ligne, type, empreinte)`` rendus à l'identique par les deux moteurs."""
    hasher = SnippetHasher(key=b"T" * 32)
    rule = AllowlistRule(name="marqueurs", description="test", exact_keywords=exact or ("-",))
    allowlist = Allowlist(rules=(rule,) if exact else ())
    (tmp_path / "config.py").write_text(text, encoding="utf-8")
    tree = TreeScanner(tmp_path, hasher=hasher, allowlist=allowlist).scan()
    engine = Scanner(SignatureEngine(hasher, allowlist=allowlist)).scan(
        FileTarget("config.py", text)
    )
    assert tree == engine
    return sorted((f.line, f.type, f.snippet_hash) for f in tree)


def _hash(value: str) -> str:
    return SnippetHasher(key=b"T" * 32).hash(value)


@pytest.mark.parametrize(
    "text",
    [
        f'pwd = "dummy"; conn = "{_CONN}"',
        f'conn = "{_CONN}"; pwd = "dummy"',
        f'conn = "{_CONN}" # pwd = "dummy"',
        # Marqueur sur la ligne voisine : la fenêtre de deux lignes compte aussi.
        f'pwd = "dummy"\nconn = "{_CONN}"',
        f'conn = "{_CONN}"\npwd = "dummy"',
    ],
)
def test_allowlisted_marker_elsewhere_never_hides_a_secret(tmp_path: Path, text: str) -> None:
    line = text.split("\n").index(next(part for part in text.split("\n") if _CONN in part)) + 1
    assert _scan_both(tmp_path, text, "dummy") == [(line, "high_entropy_base64", _hash(_CONN))]


@pytest.mark.parametrize("separator", ["; ", " # ", "\n"])
def test_allowlisted_value_elsewhere_never_hides_a_hex_secret(
    tmp_path: Path, separator: str
) -> None:
    """Côté hex : la valeur de signature **contient** le secret posé ailleurs."""
    marker = f"zz!{_HEX}!zz"
    text = f'pwd = "{marker}"{separator}digest = "{_HEX}"'
    expected = [(text.count("\n") + 1, "high_entropy_hex", _hash(_HEX))]
    assert _scan_both(tmp_path, text, marker) == expected


@pytest.mark.parametrize("value", [_CONN, _HEX, f"zz!{_CONN}!zz", f"zz!{_HEX}!zz"])
@pytest.mark.parametrize(
    "template",
    [
        'pwd = "{0}"',
        "PWD={0}",
        # Même valeur reconnue deux fois par la même règle : un seul finding.
        'pwd = "{0}"; api_key = "{0}"',
        'pwd = "{0}"; api_key = "{0}"; token = "{0}"',
    ],
)
def test_same_occurrence_is_reported_once(tmp_path: Path, value: str, template: str) -> None:
    text = template.format(value)
    assert _scan_both(tmp_path, text) == [(1, "credential", _hash(value))]
    # Allowlister le vrai secret continue de le faire taire entièrement.
    assert _scan_both(tmp_path, text, value) == []


def test_secret_split_over_two_lines_is_reported_once(tmp_path: Path) -> None:
    """Les positions d'une fenêtre sont ramenées à celles de chaque ligne."""
    for text in (f"api_key:\n  {_CONN}", f"padding = 1; api_key = \n{_CONN}"):
        assert _scan_both(tmp_path, text) == [(1, "credential", _hash(_CONN))]
        assert _scan_both(tmp_path, text, _CONN) == []


@pytest.mark.chrono
def test_position_check_stays_fast_on_a_dense_line() -> None:
    """Une ligne dense ne rend pas la comparaison des positions quadratique."""
    line = f'pwd = "dummy"; c = "{_CONN}"; ' * 6000
    matches = tuple(find_line_matches(line, deadline=time.monotonic() + 20))
    assert sum(match.source == "entropy" for match in matches) == 6000


@pytest.mark.parametrize("secret", ["ghp_" + _CONN + "Fake012345", "ghp_" + _HEX[:36]])
def test_windows_of_one_long_token_report_the_secret_once(secret: str) -> None:
    """Mode tolérant : les fenêtres recopient le secret, un seul finding."""
    long_token = "A" * 4095 + secret
    text = prepare_text(long_token, "x.py", strict=False, skipped=[])
    assert [(m.secret_type, m.value) for m in find_line_matches(text)] == [("pat", secret)]
    # Une signature hors de ces fenêtres n'y masque rien, et réciproquement.
    for line in (f'pwd = "dummy" {text} "{_CONN}"', f'{text} "{_CONN}" # pwd = "dummy"'):
        found = [m.value for m in find_line_matches(line) if m.source == "entropy"]
        assert found == [_CONN]
        assert secret in [m.value for m in find_line_matches(line)]


def test_adjacent_token_is_not_mistaken_for_a_window(tmp_path: Path) -> None:
    """Un jeton plein suivi d'un secret n'ouvre pas la comparaison par texte."""
    text = "A" * 4096 + f' {_CONN} pwd = "dummy"'
    assert _scan_both(tmp_path, text, "dummy") == [(1, "high_entropy_base64", _hash(_CONN))]
