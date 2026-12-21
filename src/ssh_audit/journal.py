"""Read sshd journal records. Identifiers cover OpenSSH 9 and 10."""
import json
import subprocess

from ssh_audit.archive import iso

IDENTIFIERS = ("sshd", "sshd-session", "sshd-auth")


def read_journal(cursor, backfill):
    cmd = ["journalctl", "--no-pager", "--quiet", "-o", "json",
           "--output-fields=SYSLOG_IDENTIFIER,_PID,PRIORITY,MESSAGE,_HOSTNAME"]
    for ident in IDENTIFIERS:
        cmd += ["-t", ident]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", "-" + backfill]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or r.stderr.strip():
        raise RuntimeError("journalctl rc=%d: %s" % (r.returncode, r.stderr.strip()[:300]))
    records = []
    for line in r.stdout.splitlines():
        e = json.loads(line)
        msg = e.get("MESSAGE", "")
        if isinstance(msg, list):
            msg = bytes(msg).decode("utf-8", "replace")
        records.append({
            "ts": iso(e["__REALTIME_TIMESTAMP"]), "host": e.get("_HOSTNAME"),
            "ident": e.get("SYSLOG_IDENTIFIER"), "pid": e.get("_PID"),
            "prio": e.get("PRIORITY"), "msg": msg, "cursor": e["__CURSOR"],
        })
    return records
