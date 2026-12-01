"""Durable rule store: SQLite in the plugin's own data folder. Every change is appended
to a history table so revocations and confirmations are auditable."""

from __future__ import annotations

import copy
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
            # Callers edit rules before saving. Never expose the cached policy
            # objects, including their mutable path-operation and command lists.
            return copy.deepcopy(self._cache)

    def active(self) -> list[Rule]:
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        return [r for r in self.all() if r.status == "active" and (not r.expires_at or r.expires_at > now)]

    def get(self, rule_id: str) -> Optional[Rule]:
        return next((r for r in self.all() if r.id.lower() == rule_id.lower()), None)

    def save(self, rule: Rule, event: str, actor: str, detail: str = "") -> None:
        if not rule.created_at:
            rule.created_at = time.strftime("%Y-%m-%dT%H:%M:%S")
        with self._lock:
            # A user action and its audit receipt must commit together. In
            # autocommit mode a failed history insert otherwise leaves the rule
            # changed even though the command or dashboard reports an error.
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._write_rule(rule, event, actor, detail)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            self._cache = None

    def update(self, rule_id: str, event: str, actor: str, detail: str = "", *,
               status: Optional[str] = None, action: Optional[str] = None,
               include_revoked: bool = True) -> Optional[Rule]:
        """Change only user-controlled fields on the latest persisted rule.

        Reading and writing share one transaction, so a command and a dashboard
        request cannot restore each other's stale status or approval mode.
        """
        if status is not None and status not in ("proposed", "active", "revoked"):
            raise ValueError("invalid rule status")
        if action is not None and action not in ("ask", "block"):
            raise ValueError("invalid rule action")
        if status is None and action is None:
            raise ValueError("a rule status or action is required")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT data FROM rules WHERE id = ? COLLATE NOCASE",
                                       (rule_id,)).fetchone()
                rule = Rule.from_dict(json.loads(row[0])) if row else None
                if rule is None or (rule.status == "revoked" and not include_revoked):
                    self._db.execute("COMMIT")
                    return None
                if status is not None:
                    rule.status = status
                if action is not None:
                    rule.action = action
                self._write_rule(rule, event, actor, detail)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            self._cache = None
            return rule

    def _write_rule(self, rule: Rule, event: str, actor: str, detail: str) -> None:
        """Write under the caller's lock and transaction."""
        self._db.execute("INSERT OR REPLACE INTO rules(id,data) VALUES(?,?)",
                         (rule.id, json.dumps(rule.to_dict())))
        self._db.execute("INSERT INTO history(at,rule_id,event,actor,detail) VALUES(?,?,?,?,?)",
                         (time.time(), rule.id, event, actor, detail))

    def log(self, rule_id: str, event: str, actor: str, detail: str = "") -> None:
        with self._lock:
            self._db.execute("INSERT INTO history(at,rule_id,event,actor,detail) VALUES(?,?,?,?,?)",
                             (time.time(), rule_id, event, actor, detail[:2000]))

    def enforcement_mode(self) -> str:
        with self._lock:
            row = self._db.execute("SELECT v FROM meta WHERE k='enforcement_mode'").fetchone()
            mode = row[0] if row else "standard"
            if mode not in ("standard", "strict"):
                raise ValueError("invalid enforcement mode")
            return mode

    def set_enforcement_mode(self, mode: str) -> None:
        if mode not in ("standard", "strict"):
            raise ValueError("mode is standard or strict")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('enforcement_mode',?)", (mode,))
                self.log("R0", f"enforcement={mode}", "user", "chat")
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def history(self, rule_id: str = "", limit: int = 50) -> list[tuple]:
        q = "SELECT at,rule_id,event,actor,detail FROM history"
        args: tuple = ()
        if rule_id:
            q += " WHERE rule_id=?"
            args = (rule_id,)
        with self._lock:
            return self._db.execute(q + " ORDER BY seq DESC LIMIT ?", args + (limit,)).fetchall()
