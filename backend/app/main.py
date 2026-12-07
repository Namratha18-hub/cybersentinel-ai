import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from .db import Base, Explanation, Feedback, Scan, SessionLocal, engine, utcnow
from .email_scoring import scan_email
from .network_scoring import analyze_csv_text, analyze_sample
from .scoring import scan_url


# ---------------------------------------------------------------- live alerts
class Hub:
    """Keeps the open WebSocket connections and pushes alerts to them."""

    def __init__(self):
        self.clients = set()
        self.loop = None

    async def connect(self, ws):
        await ws.accept()
        self.clients.add(ws)

    def drop(self, ws):
        self.clients.discard(ws)

    async def _send(self, msg):
        dead = []
        for c in list(self.clients):
            try:
                await c.send_json(msg)
            except Exception:
                dead.append(c)
        for c in dead:
            self.drop(c)

    def publish(self, msg):
        if self.loop and self.clients:
            asyncio.run_coroutine_threadsafe(self._send(msg), self.loop)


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


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def announce(row):
    """Push High and Critical results to every connected dashboard."""
    try:
        if row.level in ("High", "Critical"):
            hub.publish({"id": row.id, "kind": row.kind, "host": row.host,
                         "input": (row.input or "")[:60], "level": row.level,
                         "threat_type": row.threat_type, "risk_score": row.risk_score,
                         "created_at": row.created_at.isoformat()})
    except Exception:
        pass


# ------------------------------------------------------------- request models
class UrlIn(BaseModel):
    url: str = Field(max_length=2000)


class EmailIn(BaseModel):
    subject: str = Field(default="", max_length=500)
    body: str = Field(max_length=200_000)


class NetIn(BaseModel):
    csv: str = Field(max_length=20_000_000)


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


def _store(db, kind, input_text, host, r, probability, blocklist=False, fragments=None):
    """Save one scan result, alert the dashboards, and return the result with its id."""
    row = Scan(kind=kind, input=input_text[:2000], host=host[:255], risk_score=r["risk_score"],
               level=r["level"], threat_type=r["threat_type"], blocklist_hit=blocklist,
               model_probability=probability)
    row.explanation = Explanation(
        reasons=r["reasons"],
        fragments=fragments if fragments is not None else r["suspicious_fragments"])
    db.add(row)
    db.commit()
    db.refresh(row)
    announce(row)
    r["scan_id"] = row.id
    return r


# --------------------------------------------------------------------- routes
@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan/url")
def scan(body: UrlIn, db: Session = Depends(get_db)):
    try:
        r = scan_url(body.url)
    except ValueError:
        raise HTTPException(status_code=422, detail="Please enter a valid URL")
    return _store(db, "url", r["url"], r["host"], r, r["model_probability"], r["blocklist_hit"])


@app.post("/scan/email")
def scan_email_route(payload: EmailIn, db: Session = Depends(get_db)):
    try:
        r = scan_email(payload.subject, payload.body)
    except ValueError:
        raise HTTPException(status_code=422, detail="Please paste the email subject and text")
    return _store(db, "email", payload.subject or payload.body, "email", r,
                  r["model_probability"], r["blocklist_hit"])


def _network_fragments(r):
    return [{"text": k, "weight": v} for k, v in r["by_type"].items()]


@app.post("/scan/network")
def scan_network(payload: NetIn, db: Session = Depends(get_db)):
    try:
        r = analyze_csv_text(payload.csv)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return _store(db, "network", f"{r['n_flows']} flows, {r['n_flagged']} flagged", "network", r,
                  r["flagged_share"], False, _network_fragments(r))


@app.post("/scan/network/sample")
def scan_network_sample(payload: NetSampleIn, db: Session = Depends(get_db)):
    try:
        r = analyze_sample(payload.n, payload.attack_share)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return _store(db, "network", f"{r['n_flows']} flows, {r['n_flagged']} flagged", "network", r,
                  r["flagged_share"], False, _network_fragments(r))


@app.get("/scans")
def scans(limit: int = 50, level: Optional[str] = None, db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    q = db.query(Scan)
    if level:
        q = q.filter(Scan.level == level)
    return [row_out(s) for s in q.order_by(Scan.id.desc()).limit(limit).all()]


@app.get("/threats")
def threats(limit: int = 50, db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    q = db.query(Scan).filter(Scan.level.in_(["High", "Critical"]))
    return [row_out(s, detail=True) for s in q.order_by(Scan.id.desc()).limit(limit).all()]


@app.get("/scans/{scan_id}")
def one_scan(scan_id: int, db: Session = Depends(get_db)):
    s = db.get(Scan, scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    return row_out(s, detail=True)


@app.post("/feedback")
def feedback(body: FeedbackIn, db: Session = Depends(get_db)):
    if not db.get(Scan, body.scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    db.add(Feedback(scan_id=body.scan_id, is_false_positive=body.is_false_positive,
                    comment=body.comment))
    db.commit()
    return {"status": "saved"}


@app.get("/stats")
def stats(db: Session = Depends(get_db)):
    since = utcnow() - timedelta(hours=24)
    by_level = dict(db.query(Scan.level, func.count()).group_by(Scan.level).all())
    by_type = dict(db.query(Scan.threat_type, func.count())
                   .filter(Scan.threat_type.isnot(None)).group_by(Scan.threat_type).all())
    recent = [t for (t,) in db.query(Scan.created_at).filter(Scan.created_at >= since).all()]
    hours = Counter(t.strftime("%Y-%m-%d %H:00") for t in recent)
    return {"total_scans": db.query(func.count(Scan.id)).scalar(),
            "by_level": by_level, "by_threat_type": by_type,
            "scans_last_24h": len(recent),
            "false_positive_reports": db.query(func.count(Feedback.id))
                                        .filter(Feedback.is_false_positive.is_(True)).scalar(),
            "hourly_scans": [{"hour": h, "count": c} for h, c in sorted(hours.items())]}


@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket):
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.drop(ws)
    except Exception:
        hub.drop(ws)

# ---- serve the built dashboard (production). Keep this at the end of the file.
from pathlib import Path
from fastapi.staticfiles import StaticFiles

_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _DIST.exists():
    app.mount("/", StaticFiles(directory=str(_DIST), html=True), name="web")