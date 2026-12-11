"""Dashboard statistics API."""

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from web.backend.database import Finding, Scan, get_db

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    """Aggregate dashboard statistics."""
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    total_findings = db.query(func.count(Finding.id)).scalar() or 0
    total_files = db.query(func.coalesce(func.sum(Scan.files_scanned), 0)).scalar()

    severity_counts = dict(
        db.query(Scan.severity, func.count(Scan.id))
        .group_by(Scan.severity)
        .all()
    )

    # Top rules across all findings
    top_rules = (
        db.query(Finding.rule_name, func.count(Finding.id).label("cnt"))
        .group_by(Finding.rule_name)
        .order_by(func.count(Finding.id).desc())
        .limit(10)
        .all()
    )

    # Recent 30 scans for trend chart
    recent = (
        db.query(Scan)
        .order_by(Scan.created_at.desc())
        .limit(30)
        .all()
    )
    trend = [
        {
            "date": s.created_at.isoformat(),
            "findings": s.finding_count,
            "severity": s.severity,
        }
        for s in reversed(recent)
    ]

    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "total_files_scanned": total_files,
        "severity_breakdown": severity_counts,
        "top_rules": [{"name": r[0], "count": r[1]} for r in top_rules],
        "trend": trend,
    }
