# -*- coding: utf-8 -*-
"""
findings_db.py — GhostRecon
SQLite embedded: hosts, ports, findings, creds, vulns, loot, timeline.
"""

import sqlite3
import json
from datetime import datetime
from pathlib import Path
from typing import Optional


class FindingsDB:
    """
    Database SQLite locale per la sessione corrente.
    Creato nella cartella di output: findings.db
    """

    def __init__(self, out_dir: Path):
        self.db_path = out_dir / "findings.db"
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    def _conn_get(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=10
            )
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self):
        conn = self._conn_get()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS hosts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ip        TEXT    NOT NULL,
                hostname  TEXT,
                os_type   TEXT,
                domain    TEXT,
                scope     TEXT,
                added_at  TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ports (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip   TEXT    NOT NULL,
                port      TEXT    NOT NULL,
                proto     TEXT    DEFAULT 'tcp',
                service   TEXT,
                version   TEXT,
                banner    TEXT,
                found_at  TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vulns (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip   TEXT    NOT NULL,
                port      TEXT,
                vuln_id   TEXT,
                name      TEXT    NOT NULL,
                cvss      REAL    DEFAULT 0,
                severity  TEXT,
                desc      TEXT,
                output    TEXT,
                found_at  TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS creds (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip   TEXT,
                service   TEXT,
                username  TEXT,
                password  TEXT,
                hash_val  TEXT,
                hash_type TEXT,
                domain    TEXT,
                notes     TEXT,
                found_at  TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS loot (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip   TEXT,
                loot_type TEXT    NOT NULL,
                name      TEXT    NOT NULL,
                content   TEXT,
                file_path TEXT,
                notes     TEXT,
                found_at  TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS timeline (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                host_ip   TEXT,
                module    TEXT    NOT NULL,
                action    TEXT    NOT NULL,
                result    TEXT,
                ts        TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id    TEXT    NOT NULL UNIQUE,
                name      TEXT    NOT NULL,
                cmd       TEXT,
                status    TEXT    DEFAULT 'QUEUED',
                started   TEXT,
                finished  TEXT,
                output    TEXT,
                findings  TEXT
            );
        """)
        conn.commit()

    # ── Hosts ─────────────────────────────────────────────────────────────────
    def add_host(self, ip: str, hostname: str = None, os_type: str = None,
                 domain: str = None, scope: str = None):
        conn = self._conn_get()
        conn.execute(
            "INSERT OR IGNORE INTO hosts (ip, hostname, os_type, domain, scope, added_at) VALUES (?,?,?,?,?,?)",
            (ip, hostname, os_type, domain, scope, datetime.now().isoformat())
        )
        conn.commit()

    def update_host(self, ip: str, **kwargs):
        conn = self._conn_get()
        valid = {"hostname", "os_type", "domain", "scope"}
        fields = {k: v for k, v in kwargs.items() if k in valid and v is not None}
        if not fields:
            return
        set_clause = ", ".join(f"{k}=?" for k in fields)
        values = list(fields.values()) + [ip]
        conn.execute(f"UPDATE hosts SET {set_clause} WHERE ip=?", values)
        conn.commit()

    # ── Ports ─────────────────────────────────────────────────────────────────
    def add_port(self, host_ip: str, port: str, proto: str = "tcp",
                 service: str = None, version: str = None, banner: str = None):
        conn = self._conn_get()
        existing = conn.execute(
            "SELECT id FROM ports WHERE host_ip=? AND port=? AND proto=?",
            (host_ip, port, proto)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE ports SET service=?, version=?, banner=? WHERE host_ip=? AND port=? AND proto=?",
                (service, version, banner, host_ip, port, proto)
            )
        else:
            conn.execute(
                "INSERT INTO ports (host_ip, port, proto, service, version, banner, found_at) VALUES (?,?,?,?,?,?,?)",
                (host_ip, port, proto, service, version, banner, datetime.now().isoformat())
            )
        conn.commit()

    def get_ports(self, host_ip: str) -> list:
        conn = self._conn_get()
        rows = conn.execute(
            "SELECT port, service, version FROM ports WHERE host_ip=? ORDER BY CAST(port AS INTEGER)",
            (host_ip,)
        ).fetchall()
        return [(r["port"], r["service"] or "") for r in rows]

    # ── Vulns ─────────────────────────────────────────────────────────────────
    def add_vuln(self, host_ip: str, name: str, cvss: float = 0,
                 port: str = None, vuln_id: str = None, desc: str = None,
                 output: str = None):
        conn = self._conn_get()
        if cvss >= 9.0:
            severity = "CRITICAL"
        elif cvss >= 7.0:
            severity = "HIGH"
        elif cvss >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        conn.execute(
            """INSERT INTO vulns
               (host_ip, port, vuln_id, name, cvss, severity, desc, output, found_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (host_ip, port, vuln_id, name, cvss, severity, desc, output, datetime.now().isoformat())
        )
        conn.commit()

    def get_vulns(self, host_ip: str = None) -> list:
        conn = self._conn_get()
        if host_ip:
            rows = conn.execute(
                "SELECT * FROM vulns WHERE host_ip=? ORDER BY cvss DESC",
                (host_ip,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM vulns ORDER BY cvss DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Creds ─────────────────────────────────────────────────────────────────
    def add_cred(self, service: str, username: str = None, password: str = None,
                 hash_val: str = None, hash_type: str = None,
                 host_ip: str = None, domain: str = None, notes: str = None):
        conn = self._conn_get()
        conn.execute(
            """INSERT INTO creds
               (host_ip, service, username, password, hash_val, hash_type, domain, notes, found_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (host_ip, service, username, password, hash_val, hash_type, domain, notes,
             datetime.now().isoformat())
        )
        conn.commit()

    def get_creds(self) -> list:
        conn = self._conn_get()
        rows = conn.execute("SELECT * FROM creds ORDER BY found_at DESC").fetchall()
        return [dict(r) for r in rows]

    # ── Loot ──────────────────────────────────────────────────────────────────
    def add_loot(self, loot_type: str, name: str, content: str = None,
                 file_path: str = None, host_ip: str = None, notes: str = None):
        conn = self._conn_get()
        conn.execute(
            """INSERT INTO loot
               (host_ip, loot_type, name, content, file_path, notes, found_at)
               VALUES (?,?,?,?,?,?,?)""",
            (host_ip, loot_type, name, content, file_path, notes,
             datetime.now().isoformat())
        )
        conn.commit()

    # ── Timeline ──────────────────────────────────────────────────────────────
    def log_action(self, module: str, action: str, result: str = None, host_ip: str = None):
        conn = self._conn_get()
        conn.execute(
            "INSERT INTO timeline (host_ip, module, action, result, ts) VALUES (?,?,?,?,?)",
            (host_ip, module, action, result, datetime.now().isoformat())
        )
        conn.commit()

    # ── Jobs ──────────────────────────────────────────────────────────────────
    def upsert_job(self, job_id: str, name: str, cmd: str = None,
                   status: str = "QUEUED", started: str = None,
                   finished: str = None, output: str = None, findings: str = None):
        conn = self._conn_get()
        conn.execute(
            """INSERT INTO jobs (job_id, name, cmd, status, started, finished, output, findings)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(job_id) DO UPDATE SET
                 status=excluded.status,
                 started=COALESCE(excluded.started, started),
                 finished=COALESCE(excluded.finished, finished),
                 output=COALESCE(excluded.output, output),
                 findings=COALESCE(excluded.findings, findings)""",
            (job_id, name, cmd, status, started, finished, output, findings)
        )
        conn.commit()

    # ── Summary ───────────────────────────────────────────────────────────────
    def summary(self) -> dict:
        conn = self._conn_get()
        return {
            "hosts":  conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0],
            "ports":  conn.execute("SELECT COUNT(*) FROM ports").fetchone()[0],
            "vulns":  conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0],
            "creds":  conn.execute("SELECT COUNT(*) FROM creds").fetchone()[0],
            "loot":   conn.execute("SELECT COUNT(*) FROM loot").fetchone()[0],
            "critical": conn.execute("SELECT COUNT(*) FROM vulns WHERE severity='CRITICAL'").fetchone()[0],
            "high":     conn.execute("SELECT COUNT(*) FROM vulns WHERE severity='HIGH'").fetchone()[0],
        }

    def export_json(self, out_dir: Path) -> Path:
        """Esporta tutto il DB in JSON."""
        conn = self._conn_get()
        data = {
            "hosts":    [dict(r) for r in conn.execute("SELECT * FROM hosts")],
            "ports":    [dict(r) for r in conn.execute("SELECT * FROM ports")],
            "vulns":    [dict(r) for r in conn.execute("SELECT * FROM vulns")],
            "creds":    [dict(r) for r in conn.execute("SELECT * FROM creds")],
            "loot":     [dict(r) for r in conn.execute("SELECT * FROM loot")],
            "timeline": [dict(r) for r in conn.execute("SELECT * FROM timeline")],
        }
        path = out_dir / "findings_export.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)
        return path

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None
