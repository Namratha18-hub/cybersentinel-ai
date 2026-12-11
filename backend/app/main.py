import asyncio
import re
import secrets
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from .auth import current_user, hash_password, make_token, read_token, verify_password
from .db import Base, Explanation, Feedback, PasswordReset, Scan, User, engine, get_db, utcnow
from .mailer import send_reset_email
from .email_scoring import scan_email
from .network_scoring import analyze_csv_text, analyze_sample
from .scoring import scan_url


# ---------------------------------------------------------------- live alerts
class Hub:
    """Open WebSocket connections grouped by user, so alerts reach only their owner."""

    def __init__(self):
        self.clients = {}
        self.loop = None

    async def connect(self, uid, ws):
        await ws.accept()
        self.clients.setdefault(uid, set()).add(ws)

    def drop(self, uid, ws):
        group = self.clients.get(uid)
        if group is not None:
            group.discard(ws)
            if not group:
                self.clients.pop(uid, None)

    async def _send(self, uid, msg):
        for c in list(self.clients.get(uid, ())):
            try:
                await c.send_json(msg)
            except Exception:
                self.drop(uid, c)

    def publish(self, uid, msg):
        if self.loop and self.clients.get(uid):
            asyncio.run_coroutine_threadsafe(self._send(uid, msg), self.loop)


hub = Hub()


@asynccontextmanager
async def lifespan(app):
    hub.loop = asyncio.get_running_loop()
    yield


Base.metadata.create_all(engine)
app = FastAPI(title="CyberSentinel AI", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def announce(row):
    """Push High and Critical results to the owner's open dashboards."""
    try:
        if row.level in ("High", "Critical"):
            hub.publish(row.user_id, {"id": row.id, "kind": row.kind, "host": row.host,
                                      "input": (row.input or "")[:60], "level": row.level,
                                      "threat_type": row.threat_type, "risk_score": row.risk_score,
                                      "created_at": row.created_at.isoformat()})
    except Exception:
        pass


# ------------------------------------------------------------- request models
class Cred(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(min_length=8, max_length=200)


class UrlIn(BaseModel):
    url: str = Field(max_length=2000)


class EmailIn(BaseModel):
    subject: str = Field(default="", max_length=500)
    body: str = Field(max_length=200_000)


class NetIn(BaseModel):
    csv: str = Field(max_length=5_000_000)


class NetSampleIn(BaseModel):
    attack_share: float = Field(default=0.3, ge=0.0, le=1.0)
    n: int = Field(default=200, ge=20, le=1000)


class FeedbackIn(BaseModel):
    scan_id: int
    is_false_positive: bool
    comment: Optional[str] = Field(default=None, max_length=1000)


# -------------------------------------------------------------------- helpers
def row_out(s: Scan, detail=False):
    d = {"id": s.id, "kind": s.kind, "input": s.input, "host": s.host, "risk_score": s.risk_score,
         "level": s.level, "threat_type": s.threat_type, "blocklist_hit": s.blocklist_hit,
         "model_probability": s.model_probability, "created_at": s.created_at.isoformat()}
    if detail and s.explanation:
        d["reasons"], d["suspicious_fragments"] = s.explanation.reasons, s.explanation.fragments
    return d


def _store(db, user, kind, input_text, host, r, probability, blocklist=False, fragments=None):
    """Save one scan result for this user, alert their dashboards, return the result with its id."""
    row = Scan(user_id=user.id, kind=kind, input=input_text[:2000], host=host[:255],
               risk_score=r["risk_score"], level=r["level"], threat_type=r["threat_type"],
               blocklist_hit=blocklist, model_probability=probability)
    row.explanation = Explanation(
        reasons=r["reasons"],
        fragments=fragments if fragments is not None else r["suspicious_fragments"])
    db.add(row)
    db.commit()
    db.refresh(row)
    announce(row)
    r["scan_id"] = row.id
    return r


def _network_fragments(r):
    return [{"text": k, "weight": v} for k, v in r["by_type"].items()]


# ----------------------------------------------------------------------- auth
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_FAILS = {}


def _token_reply(user):
    return {"token": make_token(user.id), "email": user.email, "is_demo": bool(user.is_demo)}


@app.post("/auth/register")
def register(c: Cred, db: Session = Depends(get_db)):
    email = c.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Please enter a valid email address")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="That email is already registered")
    user = User(email=email, password_hash=hash_password(c.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return _token_reply(user)


@app.post("/auth/login")
def login(c: Cred, db: Session = Depends(get_db)):
    email = c.email.strip().lower()
    n, t = _FAILS.get(email, (0, 0.0))
    if n >= 5 and time.time() - t < 60:
        raise HTTPException(status_code=429, detail="Too many attempts. Please wait a minute.")
    user = db.query(User).filter(User.email == email).first()
    if user is None or not verify_password(c.password, user.password_hash):
        if len(_FAILS) > 5000:
            _FAILS.clear()
        _FAILS[email] = ((n + 1) if time.time() - t < 60 else 1, time.time())
        raise HTTPException(status_code=401, detail="Wrong email or password")
    _FAILS.pop(email, None)
    return _token_reply(user)


@app.post("/auth/demo")
def demo(db: Session = Depends(get_db)):
    cutoff = utcnow() - timedelta(hours=24)
    for u in db.query(User).filter(User.is_demo.is_(True), User.created_at < cutoff).all():
        for s in db.query(Scan).filter(Scan.user_id == u.id).all():
            db.delete(s)
        db.delete(u)
    db.commit()
    user = User(email=f"demo-{secrets.token_hex(4)}@demo.local", password_hash="-", is_demo=True)
    db.add(user)
    db.commit()
    db.refresh(user)
    return _token_reply(user)


import hashlib
import os
from datetime import timezone

RESET_MINUTES = 30
_RESET_TRIES = {}


class ForgotIn(BaseModel):
    email: str = Field(max_length=255)


class ResetIn(BaseModel):
    token: str = Field(max_length=200)
    password: str = Field(min_length=8, max_length=200)


def _hash_token(t):
    return hashlib.sha256(t.encode()).hexdigest()


@app.post("/auth/forgot")
def forgot(body: ForgotIn, db: Session = Depends(get_db)):
    """Always answers the same way, so it cannot be used to find out which emails exist."""
    email = body.email.strip().lower()
    now = time.time()
    n, t0 = _RESET_TRIES.get(email, (0, 0.0))
    if n >= 3 and now - t0 < 600:
        return {"status": "ok"}
    if len(_RESET_TRIES) > 5000:
        _RESET_TRIES.clear()
    _RESET_TRIES[email] = ((n + 1) if now - t0 < 600 else 1, now)
    user = db.query(User).filter(User.email == email).first()
    if user and not user.is_demo:
        token = secrets.token_urlsafe(32)
        db.query(PasswordReset).filter(PasswordReset.user_id == user.id,
                                       PasswordReset.used.is_(False)).update({"used": True})
        db.add(PasswordReset(user_id=user.id, token_hash=_hash_token(token),
                             expires_at=utcnow() + timedelta(minutes=RESET_MINUTES)))
        db.commit()
        base = os.environ.get("APP_URL", "http://127.0.0.1:8000").rstrip("/")
        send_reset_email(user.email, f"{base}/#reset={token}")
    return {"status": "ok"}


@app.post("/auth/reset")
def reset_password(body: ResetIn, db: Session = Depends(get_db)):
    row = db.query(PasswordReset).filter(
        PasswordReset.token_hash == _hash_token(body.token.strip())).first()
    exp = row.expires_at if row else None
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if row is None or row.used or exp < utcnow():
        raise HTTPException(status_code=400,
                            detail="This reset link is invalid or has expired. Please request a new one.")
    user = db.get(User, row.user_id)
    user.password_hash = hash_password(body.password)
    db.query(PasswordReset).filter(PasswordReset.user_id == row.user_id).update({"used": True})
    db.commit()
    _FAILS.pop(user.email, None)
    return {"status": "password updated"}

@app.get("/auth/me")
def me(user: User = Depends(current_user)):
    return {"email": user.email, "is_demo": bool(user.is_demo)}


# --------------------------------------------------------------------- routes
@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan/url")
def scan(body: UrlIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        r = scan_url(body.url)
    except ValueError:
        raise HTTPException(status_code=422, detail="Please enter a valid URL")
    return _store(db, user, "url", r["url"], r["host"], r, r["model_probability"], r["blocklist_hit"])


@app.post("/scan/email")
def scan_email_route(payload: EmailIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        r = scan_email(payload.subject, payload.body)
    except ValueError:
        raise HTTPException(status_code=422, detail="Please paste the email subject and text")
    return _store(db, user, "email", payload.subject or payload.body, "email", r,
                  r["model_probability"], r["blocklist_hit"])


@app.post("/scan/network")
def scan_network(payload: NetIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        r = analyze_csv_text(payload.csv)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return _store(db, user, "network", f"{r['n_flows']} flows, {r['n_flagged']} flagged", "network", r,
                  r["flagged_share"], False, _network_fragments(r))


@app.post("/scan/network/sample")
def scan_network_sample(payload: NetSampleIn, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    try:
        r = analyze_sample(payload.n, payload.attack_share)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return _store(db, user, "network", f"{r['n_flows']} flows, {r['n_flagged']} flagged", "network", r,
                  r["flagged_share"], False, _network_fragments(r))


@app.get("/scans")
def scans(limit: int = 50, level: Optional[str] = None, user: User = Depends(current_user),
          db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    q = db.query(Scan).filter(Scan.user_id == user.id)
    if level:
        q = q.filter(Scan.level == level)
    return [row_out(s) for s in q.order_by(Scan.id.desc()).limit(limit).all()]


@app.get("/threats")
def threats(limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    q = db.query(Scan).filter(Scan.user_id == user.id, Scan.level.in_(["High", "Critical"]))
    return [row_out(s, detail=True) for s in q.order_by(Scan.id.desc()).limit(limit).all()]


@app.get("/scans/{scan_id}")
def one_scan(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if not s or s.user_id != user.id:
        raise HTTPException(status_code=404, detail="Scan not found")
    return row_out(s, detail=True)


@app.post("/feedback")
def feedback(body: FeedbackIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(Scan, body.scan_id)
    if not s or s.user_id != user.id:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.add(Feedback(scan_id=body.scan_id, is_false_positive=body.is_false_positive,
                    comment=body.comment))
    db.commit()
    return {"status": "saved"}


@app.get("/stats")
def stats(user: User = Depends(current_user), db: Session = Depends(get_db)):
    mine = Scan.user_id == user.id
    since = utcnow() - timedelta(hours=24)
    by_level = dict(db.query(Scan.level, func.count()).filter(mine).group_by(Scan.level).all())
    by_type = dict(db.query(Scan.threat_type, func.count())
                   .filter(mine, Scan.threat_type.isnot(None)).group_by(Scan.threat_type).all())
    recent = [t for (t,) in db.query(Scan.created_at).filter(mine, Scan.created_at >= since).all()]
    hours = Counter(t.strftime("%Y-%m-%d %H:00") for t in recent)
    fp = (db.query(func.count(Feedback.id)).select_from(Feedback)
          .join(Scan, Feedback.scan_id == Scan.id)
          .filter(mine, Feedback.is_false_positive.is_(True)).scalar())
    return {"total_scans": db.query(func.count(Scan.id)).filter(mine).scalar(),
            "by_level": by_level, "by_threat_type": by_type,
            "scans_last_24h": len(recent), "false_positive_reports": fp,
            "hourly_scans": [{"hour": h, "count": c} for h, c in sorted(hours.items())]}


@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket, token: str = ""):
    uid = read_token(token)
    if uid is None:
        await ws.close(code=1008)
        return
    await hub.connect(uid, ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.drop(uid, ws)
    except Exception:
        hub.drop(uid, ws)


# ---- serve the built dashboard (production). Keep this at the end of the file.
_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _DIST.exists():
    app.mount("/", StaticFiles(directory=str(_DIST), html=True), name="web")