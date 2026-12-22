"""PostgreSQL compatibility for Edama's parameterized repository queries."""
import os
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row


class Record(dict):
    def __getitem__(self, item):
        if isinstance(item, int):
            return tuple(self.values())[item]
        return super().__getitem__(item)


def records(cursor):
    make = dict_row(cursor)
    return lambda values: Record(make(values))


class Connection:
    def __init__(self, raw):
        self.raw = raw

    def execute(self, query, args=()):
        if query.strip().rstrip(";") == "BEGIN IMMEDIATE":
            # Serialize repository operations that expect SQLite's single writer.
            return self.raw.execute("SELECT pg_advisory_xact_lock(719261)")
        if args:
            return self.raw.execute(query.replace("%", "%%").replace("?", "%s"), args)
        return self.raw.execute(query)

    def executemany(self, query, values):
        with self.raw.cursor() as cursor:
            cursor.executemany(query.replace("?", "%s"), values)

    def executescript(self, schema):
        schema = schema.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
        schema = schema.replace("TEXT NOT NULL UNIQUE COLLATE NOCASE", "CITEXT NOT NULL UNIQUE")
        schema = schema.replace("TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "TEXT NOT NULL DEFAULT to_char(timezone('UTC', now()),'YYYY-MM-DD HH24:MI:SS')")
        if "CREATE TRIGGER IF NOT EXISTS audit_no_update" in schema:
            start = schema.index("CREATE TRIGGER IF NOT EXISTS audit_no_update")
            end = schema.index("CREATE TABLE IF NOT EXISTS invites", start)
            schema = schema[:start] + schema[end:]
        self.raw.execute(schema)

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()


@contextmanager
def connection():
    with psycopg.connect(os.environ["EDAMA_POSTGRES_DSN"], connect_timeout=5, row_factory=records,
                         target_session_attrs="read-write", options="-c timezone=UTC") as raw:
        yield Connection(raw)


def initialize(schema, migrations):
    with connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(719260)")
        conn.execute("CREATE EXTENSION IF NOT EXISTS citext")
        conn.executescript(schema)
        migrations(conn)
        conn.execute("""
        CREATE OR REPLACE FUNCTION edama_account_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF TG_TABLE_NAME = 'account_audit' THEN
            RAISE EXCEPTION 'append only';
          ELSIF TG_TABLE_NAME = 'factors' THEN
            INSERT INTO account_audit(subject,action) VALUES(NEW.uid,'mfa_enrolled');
          ELSIF TG_OP = 'DELETE' THEN
            INSERT INTO account_audit(subject,action) VALUES(OLD.user_id,'deleted');
          ELSIF TG_OP = 'INSERT' THEN
            INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'created');
          ELSE
            IF OLD.last_login_at IS DISTINCT FROM NEW.last_login_at THEN
              INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'signed_in');
            END IF;
            IF (to_jsonb(NEW)-'last_login_at') IS DISTINCT FROM (to_jsonb(OLD)-'last_login_at') THEN
              INSERT INTO account_audit(subject,action) VALUES(NEW.user_id,'account_changed');
            END IF;
          END IF;
          RETURN NULL;
        END $$;
        CREATE OR REPLACE TRIGGER account_change AFTER INSERT OR UPDATE OR DELETE ON users
          FOR EACH ROW EXECUTE FUNCTION edama_account_change();
        CREATE OR REPLACE TRIGGER enrollment AFTER INSERT ON factors
          FOR EACH ROW EXECUTE FUNCTION edama_account_change();
        CREATE OR REPLACE TRIGGER preserve_history BEFORE DELETE OR UPDATE OR TRUNCATE ON account_audit
          FOR EACH STATEMENT EXECUTE FUNCTION edama_account_change();
        """)
