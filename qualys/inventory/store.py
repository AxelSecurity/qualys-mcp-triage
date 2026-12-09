"""Local SQLite copy of the CSAM software inventory.

One row per asset, one row per distinct software (name/product/publisher) and one
row per installation. Searching by product name scans only the distinct-software
table (tens of thousands of rows), then joins installations through an index, so
a lookup over the whole estate takes milliseconds and costs no Qualys API call.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id    TEXT PRIMARY KEY,
    host_id     TEXT,
    hostname    TEXT,
    ip          TEXT,
    os          TEXT,
    last_seen   TEXT,      -- CSAM lastModifiedDate
    sw_updated  TEXT,      -- CSAM software lastUpdated (when known)
    synced_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS software (
    id        INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    product   TEXT NOT NULL DEFAULT '',
    publisher TEXT NOT NULL DEFAULT '',
    search    TEXT NOT NULL,           -- lower(name || ' ' || product), used for matching
    UNIQUE (name, product, publisher)
);
CREATE TABLE IF NOT EXISTS installs (
    asset_id    TEXT NOT NULL,
    software_id INTEGER NOT NULL,
    version     TEXT,
    build       TEXT,
    sources     TEXT
);
CREATE INDEX IF NOT EXISTS ix_installs_sw ON installs (software_id);
CREATE INDEX IF NOT EXISTS ix_installs_asset ON installs (asset_id);
CREATE INDEX IF NOT EXISTS ix_assets_os ON assets (os);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _txt(v):
    return str(v).strip() if v is not None else ""


def _sources(v):
    if isinstance(v, (list, tuple)):
        return "|".join(_txt(x) for x in v if _txt(x)) or None
    return _txt(v) or None


def os_name(asset):
    o = asset.get("operatingSystem") or {}
    return _txt(o.get("osName") or o.get("fullName") or o.get("name"))


def parse_asset(a):
    """CSAM asset JSON -> (asset row dict, [software dicts]). Pure, for tests."""
    row = {
        "asset_id": _txt(a.get("assetId")),
        "host_id": _txt(a.get("hostId")),
        "hostname": _txt(a.get("dnsHostName") or a.get("dnsName") or a.get("assetName")),
        "ip": _txt(a.get("address")),
        "os": os_name(a),
        "last_seen": _txt(a.get("lastModifiedDate")),
        "sw_updated": _txt(((a.get("softwareListData") or {}).get("lastUpdated")) or a.get("softwareLastUpdated")),
    }
    sws = []
    for s in (a.get("softwareListData") or {}).get("software") or []:
        name = _txt(s.get("fullName") or s.get("productName") or s.get("name"))
        if not name:
            continue
        sws.append({
            "name": name,
            "product": _txt(s.get("productName")),
            "publisher": _txt(s.get("publisher") or s.get("manufacturer")),
            "version": _txt(s.get("version")) or None,
            "build": _txt(s.get("update")) or None,
            "sources": _sources(s.get("discoverySources")),
        })
    return row, sws


class Store:
    def __init__(self, path):
        self.path = path
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._lock = threading.Lock()  # one writer at a time; readers use their own connections
        con = self._connect()
        con.executescript(SCHEMA)
        con.close()

    def _connect(self):
        con = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        return con

    # ---- meta ------------------------------------------------------------------------------
    def get_meta(self, key, default=None):
        con = self._connect()
        try:
            r = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return json.loads(r[0]) if r else default
        finally:
            con.close()

    def set_meta(self, **kv):
        with self._lock:
            con = self._connect()
            try:
                with con:
                    for k, v in kv.items():
                        con.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                                    (k, json.dumps(v)))
            finally:
                con.close()

    # ---- writes ----------------------------------------------------------------------------
    def upsert_assets(self, assets):
        """Replace assets and their software list. Returns the number of assets written."""
        ts = now_iso()
        parsed = [parse_asset(a) for a in assets]
        parsed = [p for p in parsed if p[0]["asset_id"]]
        if not parsed:
            return 0
        with self._lock:
            con = self._connect()
            try:
                with con:
                    for row, sws in parsed:
                        con.execute(
                            "INSERT INTO assets(asset_id,host_id,hostname,ip,os,last_seen,sw_updated,synced_at) VALUES(?,?,?,?,?,?,?,?) "
                            "ON CONFLICT(asset_id) DO UPDATE SET host_id=excluded.host_id, hostname=excluded.hostname, ip=excluded.ip, "
                            "os=excluded.os, last_seen=excluded.last_seen, sw_updated=excluded.sw_updated, synced_at=excluded.synced_at",
                            (row["asset_id"], row["host_id"], row["hostname"], row["ip"], row["os"], row["last_seen"], row["sw_updated"], ts))
                        con.execute("DELETE FROM installs WHERE asset_id=?", (row["asset_id"],))
                        for s in sws:
                            con.execute("INSERT OR IGNORE INTO software(name,product,publisher,search) VALUES(?,?,?,?)",
                                        (s["name"], s["product"], s["publisher"], f"{s['name']} {s['product']}".lower()))
                            sid = con.execute("SELECT id FROM software WHERE name=? AND product=? AND publisher=?",
                                              (s["name"], s["product"], s["publisher"])).fetchone()[0]
                            con.execute("INSERT INTO installs(asset_id,software_id,version,build,sources) VALUES(?,?,?,?,?)",
                                        (row["asset_id"], sid, s["version"], s["build"], s["sources"]))
            finally:
                con.close()
        return len(parsed)

    def prune_not_synced_since(self, ts):
        """Remove assets not seen by a full sync that started at `ts` (deleted from CSAM)."""
        with self._lock:
            con = self._connect()
            try:
                with con:
                    old = [r[0] for r in con.execute("SELECT asset_id FROM assets WHERE synced_at < ?", (ts,))]
                    for aid in old:
                        con.execute("DELETE FROM installs WHERE asset_id=?", (aid,))
                        con.execute("DELETE FROM assets WHERE asset_id=?", (aid,))
                return len(old)
            finally:
                con.close()

    # ---- reads -----------------------------------------------------------------------------
    def counts(self):
        con = self._connect()
        try:
            return {
                "assets": con.execute("SELECT COUNT(*) FROM assets").fetchone()[0],
                "distinctSoftware": con.execute("SELECT COUNT(*) FROM software").fetchone()[0],
                "installs": con.execute("SELECT COUNT(*) FROM installs").fetchone()[0],
            }
        finally:
            con.close()

    def search_software(self, term):
        """Installations whose software name/product contains `term` (case-insensitive)."""
        like = f"%{term.lower().replace('%', '').replace('_', '')}%"
        con = self._connect()
        try:
            return con.execute(
                "SELECT a.asset_id, a.host_id, a.hostname, a.ip, a.os, a.last_seen, "
                "s.name, s.product, s.publisher, i.version, i.build, i.sources "
                "FROM software s JOIN installs i ON i.software_id = s.id JOIN assets a ON a.asset_id = i.asset_id "
                "WHERE s.search LIKE ?", (like,)).fetchall()
        finally:
            con.close()

    def search_os(self, term):
        like = f"%{term.lower().replace('%', '').replace('_', '')}%"
        con = self._connect()
        try:
            return con.execute("SELECT asset_id, host_id, hostname, ip, os, last_seen FROM assets WHERE lower(os) LIKE ?",
                               (like,)).fetchall()
        finally:
            con.close()
