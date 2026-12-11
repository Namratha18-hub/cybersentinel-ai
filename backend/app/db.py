import os
from datetime import datetime, timezone
from sqlalchemy import (create_engine, Column, Integer, String, Float, Boolean,
                        DateTime, Text, ForeignKey, JSON)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./cybersentinel.db")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, index=True)
    password_hash = Column(String(300))
    is_demo = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)


class PasswordReset(Base):
    __tablename__ = "password_resets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True)
    token_hash = Column(String(64), index=True)
    expires_at = Column(DateTime(timezone=True))
    used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    kind = Column(String(20), default="url", index=True)      # url | email | network
    input = Column(Text)
    host = Column(String(255), index=True)
    risk_score = Column(Integer)
    level = Column(String(10), index=True)
    threat_type = Column(String(20), nullable=True)
    blocklist_hit = Column(Boolean, default=False)
    model_probability = Column(Float)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    explanation = relationship("Explanation", uselist=False, back_populates="scan",
                               cascade="all, delete-orphan")
    feedback = relationship("Feedback", back_populates="scan", cascade="all, delete-orphan")


class Explanation(Base):
    __tablename__ = "explanations"
    scan_id = Column(Integer, ForeignKey("scans.id"), primary_key=True)
    reasons = Column(JSON)
    fragments = Column(JSON)
    scan = relationship("Scan", back_populates="explanation")


class Feedback(Base):
    __tablename__ = "feedback"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), index=True)
    is_false_positive = Column(Boolean)
    comment = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    scan = relationship("Scan", back_populates="feedback")