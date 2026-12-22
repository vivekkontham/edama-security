"""One-way, offline SQLite snapshot import to an empty PostgreSQL database."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3

from psycopg import sql

from app import db
from app.postgres import connection


def migrate(snapshot):
    if not db.using_postgres():
        raise ValueError("EDAMA_POSTGRES_DSN is required")
    source = Path(snapshot).resolve(strict=True)
    db.ensure_initialized()
    with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)) as src, connection() as dest:
        src.execute("BEGIN")
        names={row[0] for row in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "users" not in names or src.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            raise ValueError("Not an intact Edama snapshot.")
        if "workspace_identity" in names:
            if src.execute("SELECT workspace FROM workspace_identity").fetchone()!=(db.workspace(),):
                raise ValueError("Wrong workspace")
        if src.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Snapshot contains orphaned references.")
        dest.execute("SELECT pg_advisory_xact_lock(719260)")
        tables=sorted({r[0] for r in dest.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname=current_schema()").fetchall()
            if "CREATE TABLE IF NOT EXISTS "+r[0]+" (" in db.SCHEMA or r[0] in {"analytics_events","user_consents"}})
        skip={"workspace_identity","schema_migrations","sqlite_sequence","pending_factors"}
        unknown=names-set(tables)-skip
        if unknown:
            raise ValueError("Unexpected tables in snapshot: "+str(sorted(unknown)))
        raw=dest.raw
        tables=[t for t in tables if t not in skip]
        for table in tables:
            ident=sql.Identifier(table)
            raw.execute(sql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT").format(ident))
            if raw.execute(sql.SQL("SELECT 1 FROM {} LIMIT 1").format(ident)).fetchone():
                raise ValueError("Destination is not empty: "+table)
        # Suppress synthetic enrollment/account creation events during import only.
        dest.execute("ALTER TABLE users DISABLE TRIGGER account_change")
        dest.execute("ALTER TABLE factors DISABLE TRIGGER enrollment")
        order=["users","projects","scans"]
        totals={}
        for table in order+[t for t in tables if t not in order]:
            if table not in names:
                continue
            rows=src.execute('SELECT * FROM "'+table+'"')
            cols=[col[0] for col in rows.description]
            ident=sql.Identifier(table)
            stmt=sql.SQL("COPY {} ({}) FROM STDIN").format(ident,sql.SQL(",").join(map(sql.Identifier,cols)))
            count=0
            with raw.cursor().copy(stmt) as stream:
                for row in rows:
                    stream.write_row(row)
                    count+=1
            if raw.execute(sql.SQL("SELECT count(*) FROM {}").format(ident)).fetchone()[0]!=count:
                raise RuntimeError("Row count mismatch")
            if "id" in cols and count:
                seq=dest.execute("SELECT pg_get_serial_sequence(?, 'id')",(table,)).fetchone()[0]
                if seq:
                    highest=raw.execute(sql.SQL("SELECT max(id) FROM {}").format(ident)).fetchone()[0]
                    dest.execute("SELECT setval(?::regclass,?,true)",(seq,highest))
            totals[table]=count
        dest.execute("ALTER TABLE users ENABLE TRIGGER account_change")
        dest.execute("ALTER TABLE factors ENABLE TRIGGER enrollment")
        return totals


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot")
    print(migrate(parser.parse_args().snapshot))
