"""
ADMIN PORTAL — Persistent storage
==================================
SQLite-backed storage for license check-ins, telemetry and revocations.
Replaces the in-memory state that used to live directly in license_server.py
(which was wiped on every server restart).

DB file location is configurable via LICENSE_DB_PATH so the k8s deployment
can point it at a mounted PersistentVolume.
"""

import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).parent.parent
DB_PATH = Path(os.environ.get("LICENSE_DB_PATH", BASE_DIR / "data" / "license_server.db"))


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = _connect()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS licenses (
            license_hash  TEXT PRIMARY KEY,
            client        TEXT,
            cluster_id    TEXT,
            tier          TEXT,
            daily_limit   INTEGER,
            monthly_limit INTEGER,
            first_seen    TEXT,
            last_seen     TEXT,
            revoked       INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS checkins (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            license_hash TEXT NOT NULL,
            cluster_id   TEXT,
            source_ip    TEXT,
            status       TEXT,
            timestamp    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS usage_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            cluster_id   TEXT,
            alert_type   TEXT,
            daily_count  INTEGER,
            timestamp    TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_checkins_hash ON checkins(license_hash);
    """)

    # Migration for DBs created before daily_limit/monthly_limit existed.
    existing_cols = {row["name"] for row in conn.execute("PRAGMA table_info(licenses)")}
    if "daily_limit" not in existing_cols:
        conn.execute("ALTER TABLE licenses ADD COLUMN daily_limit INTEGER")
    if "monthly_limit" not in existing_cols:
        conn.execute("ALTER TABLE licenses ADD COLUMN monthly_limit INTEGER")

    conn.commit()
    conn.close()


def register_license(license_hash: str, client: str, cluster_id: str, tier: str,
                      daily_limit: int, monthly_limit: int):
    """
    Called at issuance time (keys/generate_keys.py), not at first check-in —
    this is how the dashboard learns the client name/tier/limits instead of
    leaving them blank until the agent's first /verify call.
    """
    now = datetime.now(timezone.utc).isoformat()
    conn = _connect()
    conn.execute("""
        INSERT INTO licenses (license_hash, client, cluster_id, tier, daily_limit, monthly_limit, first_seen, last_seen, revoked)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
        ON CONFLICT(license_hash) DO UPDATE SET
            client = excluded.client,
            cluster_id = excluded.cluster_id,
            tier = excluded.tier,
            daily_limit = excluded.daily_limit,
            monthly_limit = excluded.monthly_limit
    """, (license_hash, client, cluster_id, tier, daily_limit, monthly_limit, now, now))
    conn.commit()
    conn.close()


def get_mtd_usage_count(cluster_id: str) -> int:
    """Number of alerts processed this calendar month (one usage_log row per alert)."""
    month_prefix = datetime.now(timezone.utc).strftime("%Y-%m")
    conn = _connect()
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM usage_log WHERE cluster_id = ? AND timestamp LIKE ?",
        (cluster_id, f"{month_prefix}%"),
    ).fetchone()
    conn.close()
    return row["n"] if row else 0


def record_checkin(license_hash: str, cluster_id: str, source_ip: str, status: str) -> bool:
    """
    Records one /verify call. Returns True if this check-in's cluster_id
    differs from the last known cluster_id for this license — the signal
    that a license may have been copied to a different cluster.
    """
    now = datetime.now(timezone.utc).isoformat()
    conn = _connect()
    cur = conn.cursor()

    cur.execute("SELECT cluster_id FROM licenses WHERE license_hash = ?", (license_hash,))
    row = cur.fetchone()

    anomaly = False
    if row is None:
        cur.execute(
            "INSERT INTO licenses (license_hash, cluster_id, first_seen, last_seen, revoked) "
            "VALUES (?, ?, ?, ?, 0)",
            (license_hash, cluster_id, now, now),
        )
    else:
        if row["cluster_id"] and cluster_id and row["cluster_id"] != cluster_id:
            anomaly = True
        cur.execute(
            "UPDATE licenses SET cluster_id = ?, last_seen = ? WHERE license_hash = ?",
            (cluster_id, now, license_hash),
        )

    cur.execute(
        "INSERT INTO checkins (license_hash, cluster_id, source_ip, status, timestamp) "
        "VALUES (?, ?, ?, ?, ?)",
        (license_hash, cluster_id, source_ip, status, now),
    )
    conn.commit()
    conn.close()
    return anomaly


def record_telemetry(cluster_id: str, alert_type: str, daily_count: int):
    now = datetime.now(timezone.utc).isoformat()
    conn = _connect()
    conn.execute(
        "INSERT INTO usage_log (cluster_id, alert_type, daily_count, timestamp) VALUES (?, ?, ?, ?)",
        (cluster_id, alert_type, daily_count, now),
    )
    conn.commit()
    conn.close()


def revoke(license_hash: str):
    conn = _connect()
    conn.execute("UPDATE licenses SET revoked = 1 WHERE license_hash = ?", (license_hash,))
    conn.commit()
    conn.close()


def unrevoke(license_hash: str):
    """Restores a previously-revoked license — e.g. after testing the revoke flow."""
    conn = _connect()
    conn.execute("UPDATE licenses SET revoked = 0 WHERE license_hash = ?", (license_hash,))
    conn.commit()
    conn.close()


def is_revoked(license_hash: str) -> bool:
    conn = _connect()
    row = conn.execute("SELECT revoked FROM licenses WHERE license_hash = ?", (license_hash,)).fetchone()
    conn.close()
    return bool(row and row["revoked"])


def _enrich_license(row: dict) -> dict:
    """Adds MTD usage, quota %, and computed status (active/warning/revoked) to a license row."""
    lic = dict(row)
    lic["mtd_usage"] = get_mtd_usage_count(lic["cluster_id"]) if lic["cluster_id"] else 0
    lic["quota_pct"] = (
        round(100 * lic["mtd_usage"] / lic["monthly_limit"]) if lic["monthly_limit"] else 0
    )
    if lic["revoked"]:
        lic["status"] = "revoked"
    elif lic["quota_pct"] >= 80:
        lic["status"] = "warning"
    else:
        lic["status"] = "active"
    return lic


def get_license(license_hash: str) -> dict | None:
    conn = _connect()
    row = conn.execute("""
        SELECT l.license_hash, l.client, l.cluster_id, l.tier, l.daily_limit, l.monthly_limit,
               l.first_seen, l.last_seen, l.revoked,
               (SELECT COUNT(DISTINCT cluster_id) FROM checkins WHERE license_hash = l.license_hash) AS distinct_clusters
        FROM licenses l
        WHERE l.license_hash = ?
    """, (license_hash,)).fetchone()
    conn.close()
    return _enrich_license(row) if row else None


def list_licenses(search: str = "", status_filter: str = "") -> list[dict]:
    """
    One row per license, with an anomaly flag if it's ever checked in from more than one
    cluster_id, plus month-to-date usage and a computed status (active/warning/revoked).
    """
    conn = _connect()
    rows = conn.execute("""
        SELECT l.license_hash, l.client, l.cluster_id, l.tier, l.daily_limit, l.monthly_limit,
               l.first_seen, l.last_seen, l.revoked,
               (SELECT COUNT(DISTINCT cluster_id) FROM checkins WHERE license_hash = l.license_hash) AS distinct_clusters
        FROM licenses l
        ORDER BY COALESCE(l.last_seen, l.first_seen) DESC
    """).fetchall()
    conn.close()

    licenses = [_enrich_license(r) for r in rows]

    if search:
        search_lower = search.lower()
        licenses = [l for l in licenses if search_lower in (l["client"] or "").lower()]
    if status_filter:
        licenses = [l for l in licenses if l["status"] == status_filter]

    return licenses


def get_checkins(license_hash: str, limit: int = 50) -> list[dict]:
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM checkins WHERE license_hash = ? ORDER BY timestamp DESC LIMIT ?",
        (license_hash, limit),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_usage_log(limit: int = 20) -> list[dict]:
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM usage_log ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
