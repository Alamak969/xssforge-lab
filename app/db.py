"""XSSForge Lab — SQLite persistence.

Single-user, local-only by design (like DVWA). One DB file with three tables:

  challenges  seeded registry (id, metadata, filters, explanation)
  solutions   exploit reports (alert()/__lab_pwn() beacons recorded by lab.js)
  requests    raw request/response log used by the request viewer and to
              reconstruct the exact payload that triggered a solution

All helper functions close their connection per call; no ORM dependency.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

# Anchor the default DB to the repo, not the current directory: the lab must
# behave the same when started from start.bat (Windows), start.sh, or a short
# cut with a different working directory.
_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("XSSFORGE_LAB_DB", str(_ROOT / "xssforge-lab.db")))
_MAX_REQUESTS = int(os.environ.get("XSSFORGE_LAB_REQLOG", "200"))


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db() -> None:
    with connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS challenges (
                id          TEXT PRIMARY KEY,
                category    TEXT NOT NULL,
                level       TEXT NOT NULL,
                order_no    INTEGER NOT NULL,
                title       TEXT NOT NULL,
                description TEXT NOT NULL,
                goal        TEXT NOT NULL,
                context     TEXT NOT NULL,
                filter_name TEXT NOT NULL,
                fix         TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS solutions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                token        TEXT NOT NULL,
                message      TEXT NOT NULL,
                payload      TEXT DEFAULT '',
                solved_at    REAL NOT NULL,
                level        TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS requests (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT,
                method       TEXT NOT NULL,
                path         TEXT NOT NULL,
                query        TEXT NOT NULL,
                form_body    TEXT NOT NULL,
                headers      TEXT NOT NULL,
                status       INTEGER NOT NULL,
                resp_headers TEXT NOT NULL,
                resp_snippet TEXT NOT NULL,
                created_at   REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS stored_messages (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                message      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS uploads (
                name       TEXT PRIMARY KEY,
                content    BLOB NOT NULL,
                ctype      TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS post_comments (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id    INTEGER NOT NULL,
                author     TEXT NOT NULL DEFAULT 'guest',
                text       TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS submissions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                flag         TEXT NOT NULL,
                points       INTEGER NOT NULL DEFAULT 0,
                created_at   REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_requests_ch ON requests(challenge_id);
            CREATE INDEX IF NOT EXISTS idx_solutions_ch ON solutions(challenge_id);
            """
        )


def seed_challenges(registry: list[dict]) -> None:
    ids = [ch["id"] for ch in registry]
    with connect() as db:
        for ch in registry:
            filt = ch.get("filter_name") or (ch.get("filters") or {}).get("easy") or "raw"
            db.execute(
                "INSERT OR IGNORE INTO challenges"
                "(id,category,level,order_no,title,description,goal,context,filter_name,fix)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (ch["id"], ch["category"], ch["level"], ch["order_no"], ch["title"],
                 ch["description"], ch["goal"], ch["context"], filt, ch["fix"]),
            )
        # prune rows from older schemas so /lab never hits an unknown level/category
        placeholders = ",".join("?" for _ in ids)
        db.execute("DELETE FROM challenges WHERE id NOT IN (%s)" % placeholders, ids)


def list_challenges() -> list[dict]:
    with connect() as db:
        rows = db.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM solutions s WHERE s.challenge_id=c.id) AS solved"
            " FROM challenges c ORDER BY c.category, c.level, c.order_no").fetchall()
    return [dict(r) for r in rows]


def challenge(challenge_id: str) -> dict | None:
    with connect() as db:
        row = db.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM solutions s WHERE s.challenge_id=c.id) AS solved"
            " FROM challenges c WHERE c.id=?", (challenge_id,)).fetchone()
    return dict(row) if row else None


def record_solution(challenge_id: str, token: str, message: str, payload: str,
                    level: str = "") -> bool:
    """Mark a feature solved. Returns True when this is a new solution."""
    with connect() as db:
        exists = db.execute(
            "SELECT 1 FROM solutions WHERE challenge_id=? AND token=?",
            (challenge_id, token)).fetchone()
        if exists:
            return False
        db.execute(
            "INSERT INTO solutions(challenge_id,token,message,payload,solved_at,level)"
            " VALUES(?,?,?,?,?,?)",
            (challenge_id, token, message, payload, time.time(), level))
    return True


def solutions_for(challenge_id: str) -> list[dict]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM solutions WHERE challenge_id=? ORDER BY solved_at DESC",
            (challenge_id,)).fetchall()
    return [dict(r) for r in rows]


def recent_solutions(limit: int = 12) -> list[dict]:
    with connect() as db:
        rows = db.execute(
            "SELECT s.*, c.title, c.category, c.level FROM solutions s"
            " JOIN challenges c ON c.id=s.challenge_id"
            " ORDER BY s.solved_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def log_request(challenge_id: str | None, method: str, path: str, query: str,
                form_body: str, headers: dict, status: int,
                resp_headers: dict, resp_snippet: str) -> None:
    with connect() as db:
        db.execute(
            "INSERT INTO requests(challenge_id,method,path,query,form_body,headers,"
            " status,resp_headers,resp_snippet,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (challenge_id, method, path, query, form_body, json.dumps(headers),
             status, json.dumps(resp_headers), resp_snippet[:4000], time.time()))
        db.execute(
            "DELETE FROM requests WHERE id NOT IN"
            " (SELECT id FROM requests ORDER BY id DESC LIMIT ?)", (_MAX_REQUESTS,))


def requests_for(challenge_id: str | None, limit: int = 25) -> list[dict]:
    with connect() as db:
        if challenge_id:
            rows = db.execute(
                "SELECT * FROM requests WHERE challenge_id=? ORDER BY id DESC LIMIT ?",
                (challenge_id, limit)).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["headers"] = json.loads(d.get("headers") or "{}")
        d["resp_headers"] = json.loads(d.get("resp_headers") or "{}")
        out.append(d)
    return out


def add_post_comment(post_id: int, text: str, author: str = "guest") -> None:
    with connect() as db:
        db.execute("INSERT INTO post_comments(post_id,author,text,created_at)"
                   " VALUES(?,?,?,?)", (post_id, author, text, time.time()))


def post_comments_for(post_id: int) -> list[dict]:
    with connect() as db:
        rows = db.execute("SELECT author, text FROM post_comments WHERE post_id=?"
                          " ORDER BY id", (post_id,)).fetchall()
    return [dict(r) for r in rows]


def add_submission(challenge_id: str, flag: str, points: int) -> bool:
    with connect() as db:
        exists = db.execute("SELECT 1 FROM submissions WHERE challenge_id=?",
                            (challenge_id,)).fetchone()
        if exists:
            return False
        db.execute("INSERT INTO submissions(challenge_id,flag,points,created_at)"
                   " VALUES(?,?,?,?)", (challenge_id, flag, points, time.time()))
    return True


def submissions() -> list[dict]:
    with connect() as db:
        rows = db.execute("SELECT * FROM submissions ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def save_upload(name: str, content: bytes, ctype: str) -> None:
    with connect() as db:
        db.execute("INSERT OR REPLACE INTO uploads(name,content,ctype,created_at)"
                   " VALUES(?,?,?,?)", (name, content, ctype, time.time()))


def get_upload(name: str) -> dict | None:
    with connect() as db:
        row = db.execute("SELECT * FROM uploads WHERE name=?", (name,)).fetchone()
    return dict(row) if row else None


def latest_upload() -> dict | None:
    with connect() as db:
        row = db.execute("SELECT * FROM uploads ORDER BY created_at DESC LIMIT 1"
                         ).fetchone()
    return dict(row) if row else None


def find_payload_for_token(challenge_id: str, token: str) -> str:
    """Reconstruct the raw payload that carried `token` to a challenge.

    The scanner injects payloads whose request (query or form body) contains the
    canary; the request viewer already logged those raw bytes. When the alert
    beacon fires we can join on the token to show exactly what exploited it.
    """
    for req in requests_for(challenge_id, limit=200):
        hay = (req.get("query") or "") + "\n" + (req.get("form_body") or "")
        if token and token in hay:
            for line in hay.splitlines():
                if token in line and line.strip():
                    return line.strip()[:1000]
    return ""
