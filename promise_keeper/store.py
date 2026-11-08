"""Durable rule store: SQLite in the plugin's own data folder. Every change is appended
to a history table so revocations and confirmations are auditable."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

from .rules import Rule

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, rule_id TEXT NOT NULL,
  event TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class Store:
    def __init__(self, conn: sqlite3.Connection):
        self._lock = threading.RLock()
        self._db = conn
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()
        self._cache: Optional[list[Rule]] = None
        self._cache_version = -1

    @classmethod
    def open_path(cls, path: Path) -> "Store":
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=5)
        conn.execute("PRAGMA journal_mode=WAL")
        return cls(conn)

    def next_id(self) -> str:
        # The agent and the Desktop panel's backend are different processes: take the write
        # lock so two of them can never hand out the same id.
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT v FROM meta WHERE k='seq'").fetchone()
                n = int(row[0]) + 1 if row else 1
                self._db.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('seq',?)", (str(n),))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            return f"R{n}"

    def all(self) -> list[Rule]:
        with self._lock:
            # data_version changes when ANOTHER connection commits (e.g. the user turned a rule on
            # in the Desktop panel), so enforcement in the agent process sees it on the next call.
            version = self._db.execute("PRAGMA data_version").fetchone()[0]
            if self._cache is None or version != self._cache_version:
                rows = self._db.execute("SELECT data FROM rules ORDER BY rowid").fetchall()
                self._cache = [Rule.from_dict(json.loads(r[0])) for r in rows]
                self._cache_version = version
            return list(self._cache)

    def active(self) -> list[Rule]:
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        return [r for r in self.all() if r.status == "active" and (not r.expires_at or r.expires_at > now)]

    def get(self, rule_id: str) -> Optional[Rule]:
        return next((r for r in self.all() if r.id.lower() == rule_id.lower()), None)

    def save(self, rule: Rule, event: str, actor: str, detail: str = "") -> None:
        if not rule.created_at:
            rule.created_at = time.strftime("%Y-%m-%dT%H:%M:%S")
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO rules(id,data) VALUES(?,?)",
                             (rule.id, json.dumps(rule.to_dict())))
            self._db.execute("INSERT INTO history(at,rule_id,event,actor,detail) VALUES(?,?,?,?,?)",
                             (time.time(), rule.id, event, actor, detail))
            self._cache = None

    def log(self, rule_id: str, event: str, actor: str, detail: str = "") -> None:
        with self._lock:
            self._db.execute("INSERT INTO history(at,rule_id,event,actor,detail) VALUES(?,?,?,?,?)",
                             (time.time(), rule_id, event, actor, detail[:2000]))

    def history(self, rule_id: str = "", limit: int = 50) -> list[tuple]:
        q = "SELECT at,rule_id,event,actor,detail FROM history"
        args: tuple = ()
        if rule_id:
            q += " WHERE rule_id=?"
            args = (rule_id,)
        with self._lock:
            return self._db.execute(q + " ORDER BY seq DESC LIMIT ?", args + (limit,)).fetchall()
