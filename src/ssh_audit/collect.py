"""Central collection: local journal or pull-only read-only SFTP of a source spool."""
import json
import os
import shutil
import subprocess

from ssh_audit.archive import (
    age, archived, batch_name_re, locked, make_batch, read_json, store_batch,
    utcnow, verify_batch, write_json,
)
from ssh_audit.config import known_hosts, path
from ssh_audit.journal import read_journal

INTERVAL = 900
STALE_AFTER = 2 * INTERVAL + 120


def check_space(cfg):
    floor = int(cfg["central"].get("min_free_gib", 10)) * 1024**3
    free = shutil.disk_usage(cfg["central"]["home"]).free
    if free < floor:
        raise RuntimeError("free space %.1f GiB below floor %.1f GiB; not writing"
                           % (free / 1024**3, floor / 1024**3))


def collect_local(cfg, source, src, state):
    records = read_journal(state.get("cursor"), src.get("initial_backfill", "30d"))
    if records:
        data, meta = make_batch(source, records)
        store_batch(cfg, source, data, meta)
        state.update(cursor=meta["last_cursor"], newest_event=meta["last_ts"])
    return len(records), ""


def scp(cfg, src, remote_paths, dest):
    if not src.get("host_key"):
        raise RuntimeError("no pinned host_key in config")
    cmd = ["scp", "-q", "-F", "/dev/null", "-P", str(src.get("port", 22)),
           "-i", path(cfg, cfg["central"].get("key", "keys/collector_rsa")),
           "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
           "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + path(cfg, "state", "known_hosts"),
           "-o", "ControlMaster=auto", "-o", "ControlPersist=30",
           "-o", "ControlPath=" + path(cfg, "state", "cm-%C")]
    cmd += ["%s@%s:%s" % (src["user"], src["host"], p) for p in remote_paths] + [dest]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError("scp rc=%d: %s" % (r.returncode, r.stderr.strip()[:300]))


def collect_scp(cfg, source, src, state):
    spool = src.get("spool", "/var/spool/ssh-audit")
    incoming = path(cfg, "state", "incoming", source)
    shutil.rmtree(incoming, ignore_errors=True)
    os.makedirs(incoming, mode=0o700)
    try:
        scp(cfg, src, [spool + "/INDEX.json"], incoming)
        with open(os.path.join(incoming, "INDEX.json")) as fh:
            index = json.load(fh)
        if index.get("source") != source:
            raise RuntimeError("INDEX is for %r" % index.get("source"))
        valid = batch_name_re(source)
        missing = []
        for meta in index["batches"]:
            if not valid.match(meta["file"]):
                raise RuntimeError("INDEX lists unsafe name %r" % meta["file"])
            have = read_json(archived(cfg, source, meta) + ".manifest.json")
            if have is None:
                missing.append(meta)
            elif have["sha256"] != meta["sha256"]:
                raise RuntimeError("%s changed on source after archiving" % meta["file"])
        if missing:
            scp(cfg, src, [spool + "/" + m["file"] for m in missing], incoming)
        events = 0
        for meta in missing:
            with open(os.path.join(incoming, meta["file"]), "rb") as fh:
                data = fh.read()
            verify_batch(data, meta)
            store_batch(cfg, source, data, meta)
            events += meta["events"]
        if index["batches"]:
            newest = index["batches"][-1]["last_ts"]
            state["newest_event"] = max(newest, state.get("newest_event", newest))
        problems = []
        if not index.get("ok"):
            problems.append("exporter error: " + index.get("error", "?"))
        if age(index["generated"]) > STALE_AFTER:
            problems.append("exporter last ran %s" % index["generated"])
        if problems:
            raise RuntimeError("; ".join(problems) + " (%d events archived)" % events)
        return events, "%d batch(es) fetched" % len(missing)
    finally:
        shutil.rmtree(incoming, ignore_errors=True)


COLLECTORS = {"local": collect_local, "scp": collect_scp}


def cmd_collect(cfg, args):
    os.makedirs(path(cfg, "state"), mode=0o700, exist_ok=True)
    lock = locked(path(cfg, "state", ".lock"))
    if lock is None:
        print("another collection pass is running")
        return 0
    status_p = path(cfg, "state", "status.json")
    status = read_json(status_p, {}) or {}
    known_hosts(cfg)
    failed = False
    for source, src in sorted(cfg["sources"].items()):
        prev = status.get(source, {})
        entry = status[source] = {"checked": utcnow()}
        if "last_success" in prev:
            entry["last_success"] = prev["last_success"]
        collector = COLLECTORS.get(src.get("mode"))
        if collector is None or not src.get("enabled", True):
            entry.update(ok=None, detail=src.get("note", "not enabled"))
            continue
        state_p = path(cfg, "state", source + ".json")
        state = read_json(state_p, {}) or {}
        try:
            check_space(cfg)
            n, detail = collector(cfg, source, src, state)
            write_json(state_p, state)
            entry.update(ok=True, events=n, last_success=entry["checked"], detail=detail)
        except Exception as e:  # recorded, reported, and makes the unit fail
            failed = True
            write_json(state_p, state)
            entry.update(ok=False, events=None, detail=str(e)[:300])
        print("%-12s %s" % (source, json.dumps(entry, sort_keys=True)))
    write_json(status_p, status)
    return 1 if failed else 0


def source_status(cfg):
    status = read_json(path(cfg, "state", "status.json"), {}) or {}
    rows = []
    for source, src in sorted(cfg["sources"].items()):
        e = status.get(source, {})
        state = read_json(path(cfg, "state", source + ".json"), {}) or {}
        if e.get("ok") is None:
            verdict = "NOT COVERED"
        elif not e["ok"]:
            verdict = "FAILING"
        elif age(e["last_success"]) > STALE_AFTER:
            verdict = "STALE"
        else:
            verdict = "OK"
        rows.append({"source": source, "mode": src.get("mode"), "verdict": verdict,
                     "last_ok": e.get("last_success"), "newest_event": state.get("newest_event"),
                     "detail": e.get("detail", "")})
    return rows


def cmd_status(cfg, args):
    for r in source_status(cfg):
        print("%-12s %-11s last_ok=%-20s newest_event=%-27s %s" % (
            r["source"], r["verdict"], r["last_ok"] or "-", r["newest_event"] or "-", r["detail"]))
    return 0
