"""
High-level scan orchestrator for GuardRail.

Coordinates file loading, pattern detection, entropy analysis,
and risk computation into a single scan pipeline.
"""

from __future__ import annotations

from pathlib import Path

from guardrail.scanner.config_loader import AppConfig
from guardrail.scanner.entropy import scan_entropy
from guardrail.scanner.file_loader import SecretIgnore, load_directory, load_file
from guardrail.scanner.pattern_engine import scan_file
from guardrail.scanner.risk_engine import ScanResult, compute_risk


def scan_single_file(path: Path, config: AppConfig) -> ScanResult:
    """Scan a single file and return its risk result."""
    file_content = load_file(path, config.loader)

    if file_content is None:
        # File was skipped (binary, too large, etc.)
        return ScanResult(file_path=str(path))

    pattern_findings = scan_file(file_content, config.rules)
    entropy_findings = scan_entropy(file_content, config.entropy)
    all_findings = pattern_findings + entropy_findings

    return compute_risk(all_findings, config.risk, str(path))


def scan_files(paths: list[Path], config: AppConfig) -> list[ScanResult]:
    """
    Scan a list of file paths, skipping any the ignore file excludes.

    The pre-commit hook takes its file list from Git rather than from the user,
    so the ignore file has to apply here too — otherwise a repository could not
    stop its own test fixtures from blocking commits. Paths and the ignore file
    are both resolved against the working directory, which is the repository
    root whenever Git runs a hook.

    Scanning a file the user named explicitly (`scan_single_file`) deliberately
    does not consult the ignore file: an explicit request wins.
    """
    base = Path.cwd()
    ignore = SecretIgnore.from_config(base, config.loader)

    return [
        scan_single_file(path, config)
        for path in paths
        if not ignore.is_ignored(path if path.is_absolute() else base / path)
    ]


def scan_directory(root: Path, config: AppConfig, recursive: bool = True) -> list[ScanResult]:
    """Recursively scan all eligible files under a directory."""
    results: list[ScanResult] = []
    for file_content in load_directory(root, config.loader, recursive=recursive):
        pattern_findings = scan_file(file_content, config.rules)
        entropy_findings = scan_entropy(file_content, config.entropy)
        all_findings = pattern_findings + entropy_findings
        result = compute_risk(all_findings, config.risk, str(file_content.path))
        results.append(result)
    return results
