"""Exporter that runs on each remote source and writes a read-only spool."""
import json
import os
import re
from datetime import datetime, timedelta, timezone

from ssh_audit.archive import (
    VERSION, durable_write, locked, make_batch, parse_ts, read_json, utcnow, write_json,
)
from ssh_audit.journal import read_journal

SOURCE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def cmd_export(args):
    if not SOURCE_NAME.match(args.source):
        raise SystemExit("bad source name %r" % args.source)
    spool = args.spool
    lock = locked(os.path.join(spool, ".lock"))
    if lock is None:
        print("another export is running")
        return 0
    index_p = os.path.join(spool, "INDEX.json")
    index = read_json(index_p) or {"batches": []}
    rc, expired = 0, []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=args.keep_days)
        keep = [b for b in index["batches"] if parse_ts(b["last_ts"]) >= cutoff]
        used = sum(b["bytes"] for b in keep)
        if used > args.max_spool_mb * 1024**2:
            raise RuntimeError("spool holds %d bytes, over %d MiB; not exporting" % (used, args.max_spool_mb))
        records = read_journal(index.get("cursor"), args.backfill)
        if records:
            data, meta = make_batch(args.source, records)
            durable_write(os.path.join(spool, meta["file"]), data, 0o640)
            keep.append(meta)
            index["cursor"] = meta["last_cursor"]
        expired = [b for b in index["batches"] if b not in keep]
        index.update(batches=keep, ok=True, error="", exported=len(records))
    except Exception as e:  # published in INDEX so the collector reports it
        index.update(ok=False, error=str(e)[:300])
        rc = 1
    index.update(source=args.source, generated=utcnow(), exporter=VERSION)
    write_json(index_p, index, 0o640)
    for b in expired:
        try:
            os.unlink(os.path.join(spool, b["file"]))
        except FileNotFoundError:
            pass
    print(json.dumps({k: index[k] for k in ("source", "ok", "error", "exported", "generated") if k in index}))
    return rc
