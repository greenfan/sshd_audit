# ssh-audit

Public repository: [github.com/greenfan/sshd_audit](https://github.com/greenfan/sshd_audit)

New operators: start with [QUICKSTART.md](QUICKSTART.md). It covers bringing
the collector up on the main sshd server, then joining more sshd nodes and
more collectors.

Periodic, non-real-time archive of ordinary sshd logs. `LogLevel` stays `INFO`.
The only extra sshd logging is one `LogVerbose` override that forces
`kex.c:kex_choose_conf():*` and `kex.c:choose_kex():*`, which record the
cipher and key-exchange algorithm OpenSSH actually chose.
Do not raise a source to `DEBUG` or `VERBOSE`.

This tool collects sshd journal lines, accepted public keys, and those two
forced handshake lines. It does not capture packets, does not raise sshd
logging, does not write to a source, and does not offer a network dashboard.
The web view binds to localhost only.

## Architecture

```
source: ssh-audit-export.timer (minute M of each 15)      collector: ssh-audit-collect.timer
  journal --after-cursor -> batch.jsonl.gz (fsync)           scp INDEX.json
  INDEX.json: batches[] {file,bytes,sha256,events,           scp only batches not yet archived
              first/last ts+cursor}, cursor, ok, error       verify bytes, sha256, event count, JSON
  prune batches older than 14 days                           archive/<source>/<day>/ + manifest (fsync)
```

1. **Export.** Each remote source reads its own journal and writes immutable
   gzip batches plus `INDEX.json` into `/var/spool/ssh-audit`.
2. **Pull.** The collector logs in as `sshaudit` and fetches `INDEX.json`, then
   only the batches it does not already have.
3. **Verify.** Size, SHA-256, event count, and JSON are checked against INDEX
   before a batch is archived.
4. **Archive.** Verified batches land under `archive/<source>/<day>/` with a
   manifest. Journal cursors advance only after a durable write, so collection
   is at-least-once.

A local source on the collector host skips the spool and reads the journal
directly.

## Security model

- Pull-only and read-only. The collector key is forced to
  `sftp-server -R` of the spool: no shell, pty, forwarding, writes, or deletes.
  Nothing on a source is ever modified by the collector.
- The source `authorized_keys` line is
  `restrict,from="<collector address>",command="sftp-server -R -d /var/spool/ssh-audit"`.
  `from=` must be the address the source actually sees.
- Host keys are pinned in `config.toml` (`host_key`) and written to
  `state/known_hosts` each pass; `StrictHostKeyChecking=yes`.
- Batches are immutable once listed in INDEX. A batch name depends only on its
  first journal cursor, so an export interrupted before INDEX was updated is
  rebuilt under the same name and the orphan is replaced.
- Sources delete their own batches by age (14 days) and stop exporting, rather
  than delete, if the spool passes 256 MiB. The collector reports a source
  FAILING if its exporter errors or has not run for two cycles.
- Exporters run as root with no capabilities, no network, and only the spool
  writable.
- The dashboard is Flask with no JavaScript and no external assets, bound to
  `127.0.0.1:8711`. systemd also restricts it to localhost.

## Install the collector

The step-by-step path, including extra nodes and extra collectors, is in
[QUICKSTART.md](QUICKSTART.md).

Python 3.11 or newer is required (`tomllib`). The dashboard also needs Flask.

```sh
# as root, or with sudo
./scripts/install-collector.sh --user collector --home /var/lib/ssh-audit
```

The installer copies the package into the runtime home, generates
`keys/collector_rsa` if needed, writes `config.toml` from
`config.example.toml` when no config exists, and installs systemd units for
the 15-minute collect timer and the localhost dashboard.

Edit `/var/lib/ssh-audit/config.toml` before the first collect:

- set `central.home` to the runtime directory
- add each source with a pinned `host_key`
- give the service user permission to read the local journal if this host is a
  `local` source (`systemd-journal` group or an equivalent ACL)

Then:

```sh
ssh-audit status            # OK / STALE / FAILING / NOT COVERED per source
ssh-audit keys --days 7     # accepted keys, labeled from config.toml [keys]
ssh-audit events --kind auth-fail --hours 48
```

If you installed the package on `PYTHONPATH` instead of using the systemd
units:

```sh
PYTHONPATH=src SSH_AUDIT_CONFIG=/var/lib/ssh-audit/config.toml python3 -m ssh_audit status
```

## Add a source

Copy this tree to the source. As root:

```sh
./scripts/install-source.sh web01 4 /path/to/collector_rsa.pub 192.0.2.1
systemctl start ssh-audit-export.service
systemctl enable --now ssh-audit-export.timer
```

`web01` is the source name, `4` is the export minute inside the 15-minute
cycle, and `192.0.2.1` is the collector address as seen by the source
(`collector.example` in this example). Then add a `[sources.web01]` entry on
the collector with the pinned host key and run a collect pass.

Install the kex drop-in on every source, including the collector if it is a
local source. `install-source.sh` does this when `sshd_config.d/` is present.
Confirm with `sshd -t`, then reload sshd. Existing sessions keep the old
config; only new handshakes emit the lines.

## Dashboard

![Dashboard overview with source health, activity chart, accepted keys, and origins](docs/dashboard-overview.png)

![Accepted keys, origins, and recent activity with cipher, key exchange, and login key type](docs/dashboard-activity.png)

The screenshots use example host names and documentation addresses.

From a workstation:

```sh
ssh -fN -L 8711:127.0.0.1:8711 collector.example    # then http://127.0.0.1:8711/
```

The page shows source health, login and failure counts, a 48-bucket activity
chart, accepted keys, origins, and a filterable event feed. Columns are time,
source, event, user, from, cipher, kex, key, and message. It refreshes every
60 seconds unless paused. JSON for scripts: `/api/summary?w=24h`,
`/api/events?w=1h&kind=auth-fail&source=web01`.

## Cipher, key exchange, and login key

OpenSSH writes the chosen cipher from `kex_choose_conf` and the chosen
key-exchange algorithm from `choose_kex`, both only at debug level.
Each source therefore has `/etc/ssh/sshd_config.d/zz-ssh-audit-kex.conf`:

```
LogVerbose kex.c:kex_choose_conf():*,kex.c:choose_kex():*
```

That forces the cipher lines, the `kex: algorithm:` line, and a few proposal
lines from `kex_choose_conf`. `LogLevel` remains `INFO`. Ordinary INFO logs do
not contain the negotiated cipher, so this selective override is required.
The collector stores those journal lines with the rest of the sshd
identifiers. The dashboard joins them to later events from the same source
and PID, with address and port as a fallback for disconnect rows logged by a
sibling PID, and hides the raw lines from the activity feed. Sessions
archived before each pattern was enabled have a blank cipher or kex. A rekey
updates those fields for later events of that session.

The login key type (`ED25519`, `RSA`, and so on) is already in the ordinary
`Accepted publickey` line. The feed shows it on that login and on the rest of
the same session. Password logins have no key type.

## Collection guarantees

- Journal selected by identifier `sshd`, `sshd-session`, `sshd-auth` (OpenSSH
  10 logs per-connection events as `sshd-session`; filtering on `sshd` alone
  misses those hosts).
- At-least-once: journal cursors advance only after the batch is fsynced.
- Fails closed: any journalctl or scp error, verification failure, or free
  space under `min_free_gib` marks the source FAILING and makes the unit fail.
  `events=0` means the read succeeded and was empty.
- No automatic deletion on the collector. Retention is an operator decision.

## Signature algorithm

Ordinary logs record key type and fingerprint, not the signature algorithm. A
source marked `rsa_sha2_only = true` has been checked with `sshd -T`: its
`PubkeyAcceptedAlgorithms` contains no `ssh-rsa`, so every accepted RSA key
there was necessarily `rsa-sha2-256/512`.

## Example config

See `config.example.toml`. Hosts use documentation addresses such as
`192.0.2.10`. Replace every host, `from=` address, and pinned host key before
collecting. Do not copy a live fleet config into this repository.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Tests use fixtures only. They do not read a live archive.

## License

MIT. See `LICENSE`.
