"""Tests for file loading, and for the ignore file that excludes paths."""

from __future__ import annotations

from pathlib import Path

from guardrail.scanner.config_loader import AppConfig
from guardrail.scanner.entropy import build_entropy_config
from guardrail.scanner.file_loader import (
    LoaderConfig,
    SecretIgnore,
    build_loader_config,
)
from guardrail.scanner.pattern_engine import build_rules
from guardrail.scanner.risk_engine import build_risk_config
from guardrail.scanner.scanner import scan_files

# Assembled at runtime so this test file is not itself a detection.
_FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def _app_config(**scan_cfg) -> AppConfig:
    """A minimal AppConfig with one AWS rule and entropy analysis off."""
    patterns = [
        {
            "id": "aws_access_key",
            "name": "AWS Access Key ID",
            "regex": r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])",
            "base_score": 90,
            "severity": "critical",
            "description": "AWS Access Key ID",
        }
    ]
    return AppConfig(
        rules=build_rules(patterns),
        entropy=build_entropy_config({"enabled": False}),
        loader=build_loader_config({"scan": scan_cfg}),
        risk=build_risk_config({}),
    )


# ── build_loader_config ────────────────────────────────────────────────────


def test_build_loader_config_defaults():
    config = build_loader_config({})
    assert config.max_file_size == 5_242_880
    assert config.binary_detection is True
    assert config.ignore_file == ".secretignore"


def test_build_loader_config_reads_ignore_file_name():
    config = build_loader_config({"scan": {"ignore_file": ".guardrailignore"}})
    assert config.ignore_file == ".guardrailignore"


# ── SecretIgnore ───────────────────────────────────────────────────────────


def test_nothing_ignored_without_an_ignore_file(tmp_path: Path):
    ignore = SecretIgnore(tmp_path)
    assert ignore.is_ignored(tmp_path / "secrets.py") is False


def test_exact_path_is_ignored(tmp_path: Path):
    (tmp_path / "docs").mkdir()
    (tmp_path / ".secretignore").write_text("docs/NOTES.md\n", encoding="utf-8")

    ignore = SecretIgnore(tmp_path)
    assert ignore.is_ignored(tmp_path / "docs" / "NOTES.md") is True
    assert ignore.is_ignored(tmp_path / "docs" / "OTHER.md") is False


def test_glob_crosses_directories(tmp_path: Path):
    (tmp_path / "tests" / "unit").mkdir(parents=True)
    (tmp_path / ".secretignore").write_text("tests/*\n", encoding="utf-8")

    ignore = SecretIgnore(tmp_path)
    assert ignore.is_ignored(tmp_path / "tests" / "test_a.py") is True
    assert ignore.is_ignored(tmp_path / "tests" / "unit" / "test_b.py") is True
    assert ignore.is_ignored(tmp_path / "src" / "test_c.py") is False


def test_comments_and_blank_lines_are_skipped(tmp_path: Path):
    (tmp_path / ".secretignore").write_text(
        "# a comment\n\n   \nfixtures/*\n", encoding="utf-8"
    )

    ignore = SecretIgnore(tmp_path)
    assert ignore.is_ignored(tmp_path / "fixtures" / "keys.txt") is True
    assert ignore.is_ignored(tmp_path / "a comment") is False


def test_custom_ignore_filename_via_config(tmp_path: Path):
    (tmp_path / ".guardrailignore").write_text("skipped.py\n", encoding="utf-8")
    config = LoaderConfig(ignore_file=".guardrailignore")

    ignore = SecretIgnore.from_config(tmp_path, config)
    assert ignore.is_ignored(tmp_path / "skipped.py") is True

    # The default filename finds no patterns, so nothing is excluded.
    assert SecretIgnore(tmp_path).is_ignored(tmp_path / "skipped.py") is False


# ── scan_files honours the ignore file ─────────────────────────────────────


def _staged_repo(tmp_path: Path) -> list[Path]:
    """A repo with a leaky fixture and a leaky source file, both staged."""
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "sample.py").write_text(
        f'KEY = "{_FAKE_AWS_KEY}"\n', encoding="utf-8"
    )
    (tmp_path / "app.py").write_text(f'KEY = "{_FAKE_AWS_KEY}"\n', encoding="utf-8")
    return [Path("fixtures/sample.py"), Path("app.py")]


def test_scan_files_skips_ignored_paths(tmp_path: Path, monkeypatch):
    """The pre-commit hook's code path must respect the ignore file."""
    staged = _staged_repo(tmp_path)
    (tmp_path / ".secretignore").write_text("fixtures/*\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)  # Git runs hooks from the repository root

    results = scan_files(staged, _app_config())

    assert len(results) == 1
    assert results[0].file_path.endswith("app.py")
    assert results[0].severity == "critical"


def test_scan_files_scans_everything_without_an_ignore_file(
    tmp_path: Path, monkeypatch
):
    staged = _staged_repo(tmp_path)
    monkeypatch.chdir(tmp_path)

    results = scan_files(staged, _app_config())

    assert len(results) == 2
    assert all(r.severity == "critical" for r in results)
