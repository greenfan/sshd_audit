"""Durable files, batch packing, verification, and archive reads."""
import fcntl
import gzip
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

from ssh_audit import __version__

VERSION = __version__


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso(us):
    return datetime.fromtimestamp(int(us) / 1e6, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_ts(s):
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in s else "%Y-%m-%dT%H:%M:%SZ"
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)


def age(s):
    return (datetime.now(timezone.utc) - parse_ts(s)).total_seconds()


def read_json(p, default=None):
    try:
        with open(p) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def fsync_dir(d):
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write(p, data, mode=0o600):
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, p)
    fsync_dir(os.path.dirname(p))


def write_json(p, obj, mode=0o600):
    durable_write(p, (json.dumps(obj, indent=1, sort_keys=True) + "\n").encode(), mode)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def locked(p):
    fh = open(p, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return None
    return fh


def batch_name_re(source):
    return re.compile(r"^%s-\d{8}T\d{6}-[0-9a-f]{10}\.jsonl\.gz$" % re.escape(source))


def make_batch(source, records):
    """Return (gzip bytes, meta). The name depends only on the first cursor, so a
    batch rebuilt after a crash replaces its unpublished predecessor."""
    first, last = records[0], records[-1]
    name = "%s-%s-%s.jsonl.gz" % (source, re.sub(r"[-:]", "", first["ts"][:19]),
                                  sha256(first["cursor"].encode())[:10])
    body = "".join(json.dumps({k: v for k, v in r.items() if k != "cursor"}, ensure_ascii=False) + "\n"
                   for r in records).encode()
    data = gzip.compress(body, mtime=0)
    return data, {
        "file": name, "events": len(records), "bytes": len(data), "sha256": sha256(data),
        "first_ts": first["ts"], "last_ts": last["ts"],
        "first_cursor": first["cursor"], "last_cursor": last["cursor"],
    }


def verify_batch(data, meta):
    if len(data) != meta["bytes"]:
        raise ValueError("%s: %d bytes, INDEX says %d" % (meta["file"], len(data), meta["bytes"]))
    if sha256(data) != meta["sha256"]:
        raise ValueError("%s: sha256 mismatch" % meta["file"])
    lines = gzip.decompress(data).splitlines()
    if len(lines) != meta["events"]:
        raise ValueError("%s: %d events, INDEX says %d" % (meta["file"], len(lines), meta["events"]))
    for line in lines:
        json.loads(line)


def archived(cfg, source, meta):
    from ssh_audit.config import path
    return path(cfg, "archive", source, meta["first_ts"][:10], meta["file"])


def store_batch(cfg, source, data, meta):
    batch = archived(cfg, source, meta)
    durable_write(batch, data)
    write_json(batch + ".manifest.json", dict(meta, source=source, collected=utcnow(), collector=VERSION))


def iter_records(cfg, source=None, since=None):
    from ssh_audit.config import path
    root = path(cfg, "archive")
    if not os.path.isdir(root):
        return
    for src in sorted(os.listdir(root)):
        if source and src != source:
            continue
        for day in sorted(os.listdir(os.path.join(root, src))):
            ddir = os.path.join(root, src, day)
            for name in sorted(os.listdir(ddir)):
                if not name.endswith(".jsonl.gz"):
                    continue
                batch = os.path.join(ddir, name)
                manifest = read_json(batch + ".manifest.json")
                if manifest is None:
                    print("WARN %s has no manifest; skipped" % batch, file=sys.stderr)
                    continue
                if since and parse_ts(manifest["last_ts"]) < since:
                    continue
                with gzip.open(batch, "rt", encoding="utf-8") as fh:
                    for line in fh:
                        r = json.loads(line)
                        if since and parse_ts(r["ts"]) < since:
                            continue
                        yield src, r
