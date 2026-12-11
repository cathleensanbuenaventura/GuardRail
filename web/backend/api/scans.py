"""Scan upload and history API routes."""

import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from web.backend.database import Finding, Scan, get_db
from guardrail.scanner.config_loader import load_config
from guardrail.scanner.pattern_engine import RuleConfigError
from guardrail.scanner.scanner import scan_single_file, scan_directory

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _resolve_config():
    """Load the scan config, reporting a bad ruleset as a readable error."""
    try:
        return load_config()
    except (FileNotFoundError, RuleConfigError) as exc:
        raise HTTPException(500, f"Config error: {exc}") from None


def _persist_results(db: Session, filename: str, scan_type: str, results: list):
    """Save scan results to database and return the scan record."""
    total_score = max((r.total_score for r in results), default=0.0)
    severity = max(results, key=lambda r: r.severity_rank).severity if results else "clean"
    finding_count = sum(r.finding_count for r in results)

    scan = Scan(
        filename=filename,
        scan_type=scan_type,
        total_score=total_score,
        severity=severity,
        files_scanned=len(results),
        finding_count=finding_count,
    )
    db.add(scan)
    db.flush()

    for result in results:
        for f in result.findings:
            db.add(Finding(
                scan_id=scan.id,
                rule_id=f.rule_id,
                rule_name=f.rule_name,
                file_path=str(f.file_path),
                line_number=f.line_number,
                line_content=f.line_content[:500],
                matched_value=f.matched_value,
                base_score=f.base_score,
                severity=f.severity,
                source=f.source,
            ))
    db.commit()
    db.refresh(scan)
    return scan


@router.post("/upload")
async def upload_and_scan(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Upload a file, scan it, and return results."""
    cfg = _resolve_config()

    with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{file.filename}") as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = Path(tmp.name)

    try:
        result = scan_single_file(tmp_path, cfg)
        results = [result] if result else []
        scan = _persist_results(db, file.filename, "upload", results)
    finally:
        tmp_path.unlink(missing_ok=True)

    return _scan_to_dict(scan, db)


@router.post("/scan-path")
async def scan_local_path(
    body: dict,
    db: Session = Depends(get_db),
):
    """Scan a local file or directory path on the server."""
    target = body.get("path", "")
    if not target:
        raise HTTPException(400, "path is required")

    p = Path(target)
    if not p.exists():
        raise HTTPException(404, f"Path not found: {target}")

    cfg = _resolve_config()

    if p.is_file():
        result = scan_single_file(p, cfg)
        results = [result] if result else []
    else:
        results = scan_directory(p, cfg)

    scan = _persist_results(db, str(p.name), "directory" if p.is_dir() else "upload", results)
    return _scan_to_dict(scan, db)


@router.get("/")
def list_scans(limit: int = 50, db: Session = Depends(get_db)):
    """Return recent scans."""
    scans = db.query(Scan).order_by(Scan.created_at.desc()).limit(limit).all()
    return [_scan_summary(s) for s in scans]


@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    """Return a single scan with findings."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return _scan_to_dict(scan, db)


@router.delete("/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    """Delete a scan record."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    db.delete(scan)
    db.commit()
    return {"ok": True}


# ── helpers ──────────────────────────────────────────────────────────

def _scan_summary(scan: Scan) -> dict:
    return {
        "id": scan.id,
        "filename": scan.filename,
        "scan_type": scan.scan_type,
        "severity": scan.severity,
        "total_score": scan.total_score,
        "files_scanned": scan.files_scanned,
        "finding_count": scan.finding_count,
        "created_at": scan.created_at.isoformat(),
    }


def _scan_to_dict(scan: Scan, db: Session) -> dict:
    findings = db.query(Finding).filter(Finding.scan_id == scan.id).all()
    return {
        **_scan_summary(scan),
        "findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "line_content": f.line_content,
                "matched_value": f.matched_value,
                "base_score": f.base_score,
                "severity": f.severity,
                "source": f.source,
            }
            for f in findings
        ],
    }
