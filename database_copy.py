"""Consistent SQLite snapshots and restore to a NEW path only. No key copying."""
import argparse
import os
from pathlib import Path
import sqlite3
from contextlib import closing
from datetime import datetime, timezone


def copy(source, target):
    source, target = Path(source).resolve(strict=True), Path(target).absolute()
    if any(Path(str(target)+suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise FileExistsError("Unexpected SQLite sidecar")
    with closing(sqlite3.connect(source.as_uri()+"?mode=ro", uri=True)) as src:
        src.execute("SELECT user_id FROM users LIMIT 1")
        fd = os.open(target, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with closing(sqlite3.connect(target)) as dest:
                src.backup(dest)
                dest.execute("PRAGMA journal_mode=DELETE")
                if dest.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise ValueError("Integrity check failed")
        except BaseException:
            target.unlink(missing_ok=True)
            raise
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["backup","restore"])
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    target = args.destination
    if args.mode == "backup":
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        target /= datetime.now(timezone.utc).strftime("accounts-%Y%m%dT%H%M%S%fZ.db")
    print(copy(args.source,target))
