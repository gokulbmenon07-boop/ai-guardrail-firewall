import hashlib
import os
from datetime import datetime
from typing import Optional, Dict, Any

from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///firewall.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def hash_api_key(raw_key: str) -> str:
    """Returns a SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

class Tenant(Base):
    __tablename__ = "tenants"

    tenant_id = Column(String, primary_key=True, index=True)
    tenant_name = Column(String, nullable=False)
    api_key_hash = Column(String, unique=True, nullable=False, index=True)
    injection_threshold = Column(Float, default=0.65)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    log_id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    timestamp = Column(String, nullable=False)
    tenant_id = Column(String, nullable=False, index=True)
    masked_prompt = Column(String, nullable=False)
    pii_detected = Column(Boolean, nullable=False)
    risk_score = Column(Float, nullable=False)
    action_taken = Column(String, nullable=False)
    latency_ms = Column(Float, nullable=False)

def init_db():
    Base.metadata.create_all(bind=engine)
    db_type = "PostgreSQL" if DATABASE_URL.startswith("postgres") else "SQLite"
    print(f"[INFO] Database initialized using {db_type} ({DATABASE_URL})")

    db = SessionLocal()
    try:
        if not db.query(Tenant).filter(Tenant.tenant_id == "T1").first():
            db.add(Tenant(
                tenant_id="T1",
                tenant_name="HR_Assistant",
                api_key_hash=hash_api_key("hr-key-123"),
                injection_threshold=0.65
            ))
        if not db.query(Tenant).filter(Tenant.tenant_id == "T2").first():
            db.add(Tenant(
                tenant_id="T2",
                tenant_name="Finance_Bot",
                api_key_hash=hash_api_key("fin-key-456"),
                injection_threshold=0.60
            ))
        db.commit()
    finally:
        db.close()

def get_tenant_by_key(raw_api_key: str) -> Optional[Dict[str, Any]]:
    key_digest = hash_api_key(raw_api_key)
    db = SessionLocal()
    try:
        t = db.query(Tenant).filter(Tenant.api_key_hash == key_digest).first()
        if not t:
            return None
        return {
            "tenant_id": t.tenant_id,
            "tenant_name": t.tenant_name,
            "injection_threshold": t.injection_threshold
        }
    finally:
        db.close()

def log_request(
    tenant_id: str,
    masked_prompt: str,
    pii_detected: bool,
    risk_score: float,
    action_taken: str,
    latency_ms: float
):
    db = SessionLocal()
    try:
        entry = AuditLog(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            tenant_id=tenant_id,
            masked_prompt=masked_prompt,
            pii_detected=bool(pii_detected),
            risk_score=round(float(risk_score), 4),
            action_taken=action_taken,
            latency_ms=round(float(latency_ms), 2)
        )
        db.add(entry)
        db.commit()
    finally:
        db.close()

if __name__ == "__main__":
    init_db()