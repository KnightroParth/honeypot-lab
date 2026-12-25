"""Honeypot log collector.

Reads Cowrie JSONL log output, normalizes it into PostgreSQL, and exposes
endpoints for the React dashboard. Optionally sends Telegram alerts for
sessions from unexpected countries.
"""
import json
import os
import time
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean, Text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg2://cowrie:cowrie@localhost:5432/cowrie")
COWRIE_LOG_PATH = os.getenv("COWRIE_LOG_PATH", "/logs/cowrie.json")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
ALERT_COUNTRIES = {c.strip().upper() for c in os.getenv("ALERT_COUNTRIES", "IN").split(",") if c.strip()}
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2.0"))

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class SessionRecord(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(128), unique=True, index=True, nullable=False)
    src_ip = Column(String(64), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=True)
    country = Column(String(8), nullable=True)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(128), index=True, nullable=False)
    username = Column(String(128), nullable=False)
    password = Column(String(255), nullable=False)
    success = Column(Boolean, default=False)
    timestamp = Column(DateTime, nullable=False)


class Command(Base):
    __tablename__ = "commands"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(128), index=True, nullable=False)
    command = Column(Text, nullable=False)
    timestamp = Column(DateTime, nullable=False)


Base.metadata.create_all(bind=engine)

# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------
app = FastAPI(title="Honeypot Collector")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Track file position so we only read new lines
_file_offset = 0


def _geo_lookup(ip: str) -> Optional[str]:
    """Best-effort country lookup via ipapi.co. Returns 'XX' or None."""
    if not ip or ip.startswith(("127.", "10.", "172.", "192.168.")):
        return "LOCAL"
    try:
        with httpx.Client(timeout=5.0) as client:
            r = client.get(f"http://ipapi.co/{ip}/country/")
            if r.status_code == 200:
                return r.text.strip().upper()
    except Exception:
        pass
    return None


def _send_telegram(message: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        with httpx.Client(timeout=5.0) as client:
            client.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": TELEGRAM_CHAT_ID, "text": message, "parse_mode": "HTML"},
            )
    except Exception:
        pass  # never crash the collector because of Telegram


def _process_line(db: Session, line: str) -> None:
    line = line.strip()
    if not line:
        return
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return

    event_id = event.get("eventid", "")
    session_id = event.get("session")
    timestamp = event.get("timestamp")

    if event_id == "cowrie.session.connect" and session_id:
        src_ip = event.get("src_ip", "0.0.0.0")
        dst_ip = event.get("dst_ip", "0.0.0.0")
        country = _geo_lookup(src_ip)

        existing = db.query(SessionRecord).filter_by(session_id=session_id).first()
        if not existing:
            from datetime import datetime

            try:
                start_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00")) if timestamp else None
            except Exception:
                start_time = None

            record = SessionRecord(
                session_id=session_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                start_time=start_time,
                country=country,
            )
            db.add(record)
            db.commit()

            # Telegram alert for unexpected countries
            if country and country not in ALERT_COUNTRIES and country != "LOCAL":
                _send_telegram(
                    f"🚨 <b>New honeypot session</b>\n"
                    f"IP: <code>{src_ip}</code>\n"
                    f"Country: <code>{country}</code>\n"
                    f"Session: <code>{session_id}</code>"
                )

    elif event_id == "cowrie.login.attempt" and session_id:
        attempt = LoginAttempt(
            session_id=session_id,
            username=event.get("username", ""),
            password=event.get("password", ""),
            success=bool(event.get("success", False)),
            timestamp=timestamp,
        )
        db.add(attempt)
        db.commit()

    elif event_id == "cowrie.command.input" and session_id:
        cmd = Command(
            session_id=session_id,
            command=event.get("input", ""),
            timestamp=timestamp,
        )
        db.add(cmd)
        db.commit()


@app.on_event("startup")
def _startup():
    """Background tailer on startup."""
    import threading

    def tail():
        global _file_offset
        while True:
            try:
                path = Path(COWRIE_LOG_PATH)
                if not path.exists():
                    time.sleep(POLL_INTERVAL)
                    continue

                with path.open("r", encoding="utf-8", errors="ignore") as f:
                    f.seek(_file_offset)
                    lines = f.readlines()
                    _file_offset = f.tell()

                db = SessionLocal()
                for line in lines:
                    _process_line(db, line)
                db.close()
            except Exception:
                pass
            time.sleep(POLL_INTERVAL)

    t = threading.Thread(target=tail, daemon=True)
    t.start()


# ---------------------------------------------------------------------------
# Dashboard API endpoints
# ---------------------------------------------------------------------------
@app.get("/api/stats")
def stats(db: Session = next(get_db())):
    total_sessions = db.query(SessionRecord).count()
    total_logins = db.query(LoginAttempt).count()
    total_commands = db.query(Command).count()
    top_countries = (
        db.query(SessionRecord.country, func.count(SessionRecord.id))
        .group_by(SessionRecord.country)
        .order_by(func.count(SessionRecord.id).desc())
        .limit(10)
        .all()
    )
    recent_sessions = (
        db.query(SessionRecord)
        .order_by(SessionRecord.start_time.desc().nullslast())
        .limit(20)
        .all()
    )
    return {
        "total_sessions": total_sessions,
        "total_login_attempts": total_logins,
        "total_commands": total_commands,
        "top_countries": [{"country": c or "UNKNOWN", "count": n} for c, n in top_countries],
        "recent_sessions": [
            {
                "session_id": s.session_id,
                "src_ip": s.src_ip,
                "country": s.country,
                "start_time": s.start_time.isoformat() if s.start_time else None,
            }
            for s in recent_sessions
        ],
    }


@app.get("/api/sessions/{session_id}/commands")
def session_commands(session_id: str, db: Session = next(get_db())):
    rows = db.query(Command).filter_by(session_id=session_id).order_by(Command.timestamp).all()
    return [{"command": r.command, "timestamp": r.timestamp} for r in rows]
