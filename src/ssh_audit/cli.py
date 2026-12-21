"""SSH audit store.

  ssh-audit collect            archive new sshd entries from every source (collector timer, 15 min)
  ssh-audit status             per-source health; "no events" is not "no coverage"
  ssh-audit keys [--days N]    accepted keys by source, user, origin, with labels
  ssh-audit events [filters]   recent auth/session events
  ssh-audit export --source S  batch new sshd entries into the spool (source timer)

Transfer is pull-only and read-only. A source's exporter writes immutable batches plus
INDEX.json into its spool; the collector fetches INDEX.json and then only the batches it
lacks, with scp, as an account whose key is forced to `sftp-server -R`. Every batch is
checked against INDEX (size, sha256, event count) before it is archived. Sources prune
their own spool by age; nothing on a source is ever written or deleted by the collector.

Journal cursors advance only after a batch is durably written, so collection is
at-least-once on both sides.
"""
import argparse
import sys

from ssh_audit.collect import cmd_collect, cmd_status
from ssh_audit.config import load_config
from ssh_audit.export import cmd_export
from ssh_audit.parse import KINDS, cmd_events, cmd_keys


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ssh-audit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("collect")
    sub.add_parser("status")
    k = sub.add_parser("keys")
    k.add_argument("--days", type=int, default=7)
    k.add_argument("--source")
    e = sub.add_parser("events")
    e.add_argument("--hours", type=int, default=24)
    e.add_argument("--source")
    e.add_argument("--user")
    e.add_argument("--kind", choices=[n for n, _ in KINDS] + ["other"])
    e.add_argument("--limit", type=int, default=200)
    x = sub.add_parser("export")
    x.add_argument("--source", required=True)
    x.add_argument("--spool", default="/var/spool/ssh-audit")
    x.add_argument("--backfill", default="30d")
    x.add_argument("--keep-days", type=int, default=14)
    x.add_argument("--max-spool-mb", type=int, default=256)
    args = ap.parse_args(argv)
    if args.cmd == "export":
        return cmd_export(args)
    cfg = load_config()
    return {"collect": cmd_collect, "status": cmd_status,
            "keys": cmd_keys, "events": cmd_events}[args.cmd](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
