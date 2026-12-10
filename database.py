"""
database.py
-----------
SQLite helpers for the Notes App: per-request connections, schema creation and
tiny in-place migrations (safe to run on an existing notes_app.db).

Author: Abdullah Arif
"""
import os
import sqlite3

from flask import current_app, g

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "notes_app.db")


def _connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    """One connection per request, closed automatically by close_db()."""
    if "db" not in g:
        g.db = _connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path=None):
    """Create tables/indexes if missing and upgrade older databases."""
    conn = _connect(path or DEFAULT_DB_PATH)
    with conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                key TEXT NOT NULL,
                ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_attempts_key ON login_attempts (key, ts);
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
        """)
        # Migration: databases created by v1 have no "pinned" column.
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(notes)")}
        if "pinned" not in cols:
            conn.execute("ALTER TABLE notes ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")
        try:  # block "Alice" vs "alice" duplicates (skipped if an old database already contains some)
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_nocase ON users (username COLLATE NOCASE)")
        except sqlite3.IntegrityError:
            pass
        conn.execute("CREATE INDEX IF NOT EXISTS idx_notes_user ON notes (user_id, pinned, updated_at)")
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at {DEFAULT_DB_PATH}")
