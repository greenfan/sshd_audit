"""Classify sshd messages and join cipher, key-exchange, and login key type."""
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from ssh_audit.archive import iter_records
from ssh_audit.config import key_label, signature

ACCEPT = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<origin>\S+) port \d+ ssh2"
    r"(?:: (?P<ktype>\S+) (?P<fp>SHA256:\S+))?")
KEX_LINE = re.compile(r"kex\.c:(?:kex_choose_conf|choose_kex)\(\):")
KEX_CIPHER = re.compile(
    r"kex: (?P<dir>client->server|server->client) cipher: (?P<cipher>\S+)")
KEX_ALG = re.compile(r"kex: algorithm: (?P<alg>\S+)")
CONN = re.compile(
    r"(?:from|by) (?:user )?(?:\S+ )?(\S+) port (\d+)")
KINDS = (
    ("key-accept", re.compile(r"^Accepted publickey")),
    ("auth-accept", re.compile(r"^Accepted ")),
    ("auth-fail", re.compile(r"^(Failed |Invalid user |Connection (closed|reset) by (authenticating|invalid) user)")),
    ("session-open", re.compile(r"session opened for user")),
    ("session-close", re.compile(r"session closed for user")),
    ("disconnect", re.compile(r"^(Disconnected from|Received disconnect from|Connection closed by)")),
)


def kind_of(msg):
    for kind, rx in KINDS:
        if rx.search(msg):
            return kind
    return "other"


def is_kex_line(msg):
    return bool(KEX_LINE.search(msg or ""))


def compact_cipher(name):
    if name and name.endswith("@openssh.com"):
        return name[:-12]
    return name


def cipher_text(pair):
    if not pair:
        return None
    c2s, s2c = pair
    if c2s and s2c and c2s != s2c:
        return "%s/%s" % (compact_cipher(c2s), compact_cipher(s2c))
    return compact_cipher(c2s or s2c)


def attach_ciphers(events):
    """Fill cipher, key-exchange, and login key type from earlier session lines.

    Join on source+PID first. OpenSSH logs disconnect from a sibling PID, so a
    connection tuple learned from the same session is used as a fallback.
    events must be in time order. Mutates and returns the same list.
    """
    by_pid = {}
    by_conn = {}
    kex_by_pid = {}
    kex_by_conn = {}
    key_by_pid = {}
    key_by_conn = {}
    for e in events:
        msg = e.get("msg") or ""
        pid_key = (e.get("source"), e.get("pid"))
        if is_kex_line(msg):
            e["kexline"] = True
            m = KEX_CIPHER.search(msg)
            if m:
                slot = by_pid.setdefault(pid_key, [None, None])
                slot[0 if m["dir"] == "client->server" else 1] = m["cipher"]
            alg = KEX_ALG.search(msg)
            if alg:
                kex_by_pid[pid_key] = compact_cipher(alg["alg"])
            e["cipher"] = cipher_text(by_pid.get(pid_key))
            e["kex"] = kex_by_pid.get(pid_key)
            e["ktype"] = key_by_pid.get(pid_key) or e.get("ktype")
            continue
        e["kexline"] = False
        cipher = cipher_text(by_pid.get(pid_key))
        kex = kex_by_pid.get(pid_key)
        accepted = ACCEPT.search(msg)
        if accepted and accepted["ktype"]:
            key_by_pid[pid_key] = accepted["ktype"]
        ktype = key_by_pid.get(pid_key) or e.get("ktype")
        conn = CONN.search(msg)
        conn_key = (e.get("source"), conn[1], conn[2]) if conn else None
        if conn_key:
            if cipher:
                by_conn[conn_key] = cipher
            if kex:
                kex_by_conn[conn_key] = kex
            if ktype:
                key_by_conn[conn_key] = ktype
            cipher = cipher or by_conn.get(conn_key)
            kex = kex or kex_by_conn.get(conn_key)
            ktype = ktype or key_by_conn.get(conn_key)
        e["cipher"] = cipher
        e["kex"] = kex
        e["ktype"] = ktype
        if "session closed for user" in msg:
            by_pid.pop(pid_key, None)
            kex_by_pid.pop(pid_key, None)
            key_by_pid.pop(pid_key, None)
    return events


def cmd_keys(cfg, args):
    since = datetime.now(timezone.utc) - timedelta(days=args.days)
    agg = defaultdict(lambda: {"n": 0, "first": None, "last": None})
    for src, r in iter_records(cfg, args.source, since):
        m = ACCEPT.search(r["msg"])
        if not m or m["method"] != "publickey":
            continue
        a = agg[(src, m["fp"], m["ktype"], m["user"], m["origin"])]
        a["n"] += 1
        a["first"] = a["first"] or r["ts"]
        a["last"] = r["ts"]
    print("%-10s %-10s %-14s %-9s %6s  %-20s %-20s %-12s %s" % (
        "source", "user", "from", "type", "count", "first", "last", "signature", "key"))
    for (src, fp, ktype, user, origin), a in sorted(agg.items(), key=lambda kv: kv[1]["last"], reverse=True):
        print("%-10s %-10s %-14s %-9s %6d  %-20s %-20s %-12s %s" % (
            src, user, origin, ktype, a["n"], a["first"][:19], a["last"][:19],
            signature(cfg, src, ktype), key_label(cfg, fp)))
    return 0


def cmd_events(cfg, args):
    since = datetime.now(timezone.utc) - timedelta(hours=args.hours)
    rows = []
    for src, r in iter_records(cfg, args.source, since):
        rows.append({"ts": r["ts"], "source": src, "kind": kind_of(r["msg"]), "msg": r["msg"],
                     "pid": r.get("pid")})
    attach_ciphers(sorted(rows, key=lambda e: e["ts"]))
    shown = []
    for e in rows:
        if e.get("kexline"):
            continue
        if args.kind and e["kind"] != args.kind:
            continue
        if args.user and not re.search(r"\b(for|user) %s\b" % re.escape(args.user), e["msg"]):
            continue
        shown.append(e)
    for e in sorted(shown, key=lambda e: e["ts"])[-args.limit:]:
        print("%s %-10s %-13s %-22s %-28s %-8s %s" % (
            e["ts"][:19], e["source"], e["kind"], e.get("cipher") or "-",
            e.get("kex") or "-", e.get("ktype") or "-", e["msg"][:140]))
    return 0
