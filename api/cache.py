"""Tiny SQLite key-value cache with TTL (RDAP lookups, LLM responses)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from .settings import DATA_DIR

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def _db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(DATA_DIR / "cache.sqlite3", check_same_thread=False)
        _conn.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, exp REAL)")
    return _conn


def get(key: str):
    with _lock:
        row = _db().execute("SELECT v, exp FROM kv WHERE k=?", (key,)).fetchone()
    if not row or (row[1] and row[1] < time.time()):
        return None
    return json.loads(row[0])


def put(key: str, value, ttl_s: float | None = None) -> None:
    exp = time.time() + ttl_s if ttl_s else 0
    with _lock:
        _db().execute("REPLACE INTO kv VALUES (?,?,?)", (key, json.dumps(value, ensure_ascii=False), exp))
        _db().commit()
