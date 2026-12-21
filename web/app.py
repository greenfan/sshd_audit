#!/usr/bin/env python3
"""Read-only web view of the SSH audit archive.

Binds to localhost only; reach it over SSH:
    ssh -L 8711:127.0.0.1:8711 collector.example    then open http://127.0.0.1:8711/
"""
import gzip
import json
import os
import re
import sys
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, render_template, request, url_for
from werkzeug.serving import WSGIRequestHandler

# Allow running from a checkout without installing the package.
_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if os.path.isdir(_SRC) and _SRC not in sys.path:
    sys.path.insert(0, _SRC)
_LIB = os.environ.get("SSH_AUDIT_LIB")
if _LIB and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from ssh_audit.archive import parse_ts
from ssh_audit.collect import source_status
from ssh_audit.config import key_label, load_config, path, signature
from ssh_audit.parse import ACCEPT, KINDS, attach_ciphers, kind_of

WINDOWS = {"1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720}
BUCKETS = 48
FEED_LIMIT = 300
USER = re.compile(r"(?:for (?:invalid )?user |for |(?:invalid|authenticating|Invalid) user |from user )([\w.-]+)")
ORIGIN = re.compile(r"(?:from|by)(?: (?:invalid |authenticating )?user \S+)? (\S+) port")


def parse(source, r):
    msg = r["msg"]
    m = ACCEPT.search(msg)
    u = USER.search(msg)
    o = ORIGIN.search(msg)
    return {
        "ts": r["ts"], "t": parse_ts(r["ts"]).timestamp(), "source": source,
        "kind": kind_of(msg), "msg": msg,
        "user": m["user"] if m else (u[1] if u else None),
        "origin": m["origin"] if m else (o[1] if o else None),
        "fp": m["fp"] if m else None, "ktype": m["ktype"] if m else None,
        "pid": r.get("pid"), "cipher": None, "kex": None, "kexline": False,
    }


class Archive:
    """Archive parsed once per batch file; a refresh reads only new or changed batches."""

    def __init__(self, root):
        self.root = root
        self.batches = {}
        self.events = []
        self.lock = threading.Lock()

    def scan(self):
        found = {}
        if not os.path.isdir(self.root):
            return found
        for source in os.listdir(self.root):
            for day in os.listdir(os.path.join(self.root, source)):
                ddir = os.path.join(self.root, source, day)
                for name in os.listdir(ddir):
                    p = os.path.join(ddir, name)
                    if name.endswith(".jsonl.gz") and os.path.exists(p + ".manifest.json"):
                        found[p] = (source, os.stat(p).st_mtime_ns)
        return found

    def refresh(self):
        with self.lock:
            found = self.scan()
            changed = False
            for p in self.batches.keys() - found.keys():
                del self.batches[p]
                changed = True
            for p, (source, mtime) in found.items():
                if self.batches.get(p, (None,))[0] != mtime:
                    with gzip.open(p, "rt", encoding="utf-8") as fh:
                        self.batches[p] = (mtime, [parse(source, json.loads(line)) for line in fh])
                    changed = True
            if changed:
                self.events = sorted((e for _, evs in self.batches.values() for e in evs), key=lambda e: e["t"])
                attach_ciphers(self.events)
            return self.events


app = Flask(__name__)
cfg = None
archive = None


def runtime():
    global cfg, archive
    if cfg is None:
        cfg = load_config()
        archive = Archive(path(cfg, "archive"))
    return cfg, archive


@app.after_request
def harden(resp):
    resp.headers.update({
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                   "frame-ancestors 'none'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    })
    return resp


@app.context_processor
def helpers():
    def link(**over):
        args = dict(request.args.items(), **over)
        return url_for("index", **{k: v for k, v in args.items() if v not in (None, "")})
    return {"link": link}


def view(args):
    window = args.get("w") if args.get("w") in WINDOWS else "24h"
    source = args.get("source") or None
    kind = args.get("kind") or None
    q = (args.get("q") or "").strip().lower()
    now = datetime.now(timezone.utc)
    start = (now - timedelta(hours=WINDOWS[window])).timestamp()
    span = now.timestamp() - start
    conf, store = runtime()
    conf = load_config()

    scoped = [e for e in store.refresh()
              if e["t"] >= start and (not source or e["source"] == source) and not e.get("kexline")]
    kinds = Counter(e["kind"] for e in scoped)
    accepts = [e for e in scoped if e["kind"] in ("key-accept", "auth-accept")]
    fails = [e for e in scoped if e["kind"] == "auth-fail"]

    chart = [{"ok": 0, "fail": 0} for _ in range(BUCKETS)]
    for e in accepts + fails:
        i = min(BUCKETS - 1, int((e["t"] - start) / span * BUCKETS))
        chart[i]["fail" if e["kind"] == "auth-fail" else "ok"] += 1
    peak = max([b["ok"] + b["fail"] for b in chart] + [1])
    for i, b in enumerate(chart):
        b["at"] = datetime.fromtimestamp(start + i * span / BUCKETS, timezone.utc).strftime("%m-%d %H:%M")
        total = b["ok"] + b["fail"]
        height = 60 * (total / peak) ** 0.5
        b["hf"] = height * b["fail"] / total if total else 0
        b["ho"] = height - b["hf"]

    keys = defaultdict(lambda: {"n": 0, "last": "", "users": set(), "origins": set(), "sources": set()})
    for e in accepts:
        if e["fp"]:
            k = keys[(e["fp"], e["ktype"])]
            k["n"] += 1
            k["last"] = e["ts"]
            k["users"].add(e["user"])
            k["origins"].add(e["origin"])
            k["sources"].add(e["source"])
    key_rows = []
    for (fp, ktype), k in sorted(keys.items(), key=lambda kv: kv[1]["last"], reverse=True):
        label = key_label(conf, fp)
        sigs = {signature(conf, s, ktype) for s in k["sources"]}
        key_rows.append({
            "fp": fp, "ktype": ktype, "label": label, "n": k["n"], "last": k["last"],
            "users": sorted(filter(None, k["users"])), "origins": sorted(filter(None, k["origins"])),
            "sig": "/".join(sorted(sigs)),
            "tone": "new" if label.startswith("NEW") else "old" if label.startswith("OLD") else "unk",
        })

    origins = defaultdict(lambda: {"ok": 0, "fail": 0, "last": ""})
    for e in accepts + fails:
        if e["origin"]:
            o = origins[e["origin"]]
            o["fail" if e["kind"] == "auth-fail" else "ok"] += 1
            o["last"] = max(o["last"], e["ts"])
    origin_rows = sorted(({"origin": k, **v} for k, v in origins.items()),
                         key=lambda r: (r["fail"], r["ok"]), reverse=True)[:12]

    def matches(e):
        if kind and e["kind"] != kind:
            return False
        return not q or any(q in (e[f] or "").lower() for f in ("msg", "user", "origin", "fp", "cipher", "kex", "ktype"))

    feed = []
    for e in reversed(scoped):
        if matches(e):
            feed.append(e)
            if len(feed) >= FEED_LIMIT:
                break

    return {
        "now": now.strftime("%Y-%m-%d %H:%M:%SZ"), "window": window, "windows": list(WINDOWS),
        "source": source, "kind": kind, "q": args.get("q", ""), "live": args.get("live", "1") != "0",
        "status": source_status(conf), "sources": sorted(conf["sources"]),
        "kinds": [n for n, _ in KINDS] + ["other"],
        "stats": {"logins": len(accepts), "failures": len(fails), "sessions": kinds["session-open"],
                  "key_count": len(key_rows), "origins": len(origins), "events": len(scoped)},
        "chart": chart, "peak": peak, "keys": key_rows, "origin_rows": origin_rows, "feed": feed,
    }


@app.get("/")
def index():
    return render_template("index.html", **view(request.args))


@app.get("/api/summary")
def api_summary():
    v = view(request.args)
    return jsonify({k: v[k] for k in ("now", "window", "status", "stats", "keys", "origin_rows")})


@app.get("/api/events")
def api_events():
    return jsonify(view(request.args)["feed"])


class QuietHandler(WSGIRequestHandler):
    def version_string(self):
        return ""

    def log_request(self, *args):
        pass


if __name__ == "__main__":
    runtime()
    app.run(host=os.environ.get("SSH_AUDIT_WEB_ADDR", "127.0.0.1"),
            port=int(os.environ.get("SSH_AUDIT_WEB_PORT", "8711")),
            threaded=True, request_handler=QuietHandler)
