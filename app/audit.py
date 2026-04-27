import sqlite3
from pathlib import Path

from app.models import ReviewRequest, ReviewResponse


DB_PATH = Path(__file__).resolve().parent.parent / "audit.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS review_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT NOT NULL,
                scene TEXT,
                strict_level TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                request_text TEXT NOT NULL,
                masked_text TEXT,
                findings_json TEXT NOT NULL,
                source_system TEXT,
                operator TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_log(req: ReviewRequest, resp: ReviewResponse) -> None:
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO review_logs (
                doc_id, scene, strict_level, decision, risk_level,
                finding_count, request_text, masked_text, findings_json,
                source_system, operator
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.doc_id,
                req.scene,
                req.strict_level.value,
                resp.decision,
                resp.risk_level,
                len(resp.findings),
                req.text,
                resp.masked_text,
                resp.model_dump_json(include={"findings"}),
                req.source_system,
                req.operator,
            ),
        )
        conn.commit()
    finally:
        conn.close()
