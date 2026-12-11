"""SQLite database models and session management."""

import datetime as _dt
from sqlalchemy import (
    Column, Integer, String, Float, Text, DateTime, ForeignKey, create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

DATABASE_URL = "sqlite:///./guardrail.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    scan_type = Column(String, default="upload")  # upload | directory
    total_score = Column(Float, default=0.0)
    severity = Column(String, default="clean")
    files_scanned = Column(Integer, default=0)
    finding_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=_dt.datetime.utcnow)

    findings = relationship("Finding", back_populates="scan", cascade="all, delete")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    rule_id = Column(String, nullable=False)
    rule_name = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    line_number = Column(Integer, nullable=False)
    line_content = Column(Text, default="")
    matched_value = Column(String, default="")
    base_score = Column(Float, default=0.0)
    severity = Column(String, default="low")
    source = Column(String, default="pattern")

    scan = relationship("Scan", back_populates="findings")


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
