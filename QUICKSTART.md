# Quick start

This guide brings ssh-audit up on one sshd server, then joins more sshd
nodes and more collectors. Transfer stays pull-only and read-only.
`LogLevel` stays `INFO`.

Use documentation names while you read: the first host is
`collector.example` (`192.0.2.1`). Extra sshd nodes are `web01`
(`192.0.2.10`) and `web02` (`192.0.2.11`). Replace those with your own
hosts and with the address each source actually sees.

## 1. What you are installing

| Role | Runs on | Job |
|---|---|---|
| Collector | usually the main sshd server | pulls archives, serves the localhost dashboard |
| Local source | the collector host itself | reads that host's sshd journal |
| Remote source | every other sshd node | writes a read-only spool; the collector fetches it |

One collector can pull many sources. A second collector can join later
with its own key and its own archive. Sources never push, and collectors
never write to a source.

## 2. Requirements

On the collector and on every source:

- Linux with systemd and OpenSSH
- Python 3.11 or newer
- root, `sudo`, or `doas`

On the collector only:

- Flask, for the dashboard (`python3-flask` or `pip install flask`)
- enough free disk for the archive (`min_free_gib`, default 10)

Clone or copy this repository onto the main sshd server:

```sh
git clone https://github.com/greenfan/sshd_audit.git
cd sshd_audit
```

## 3. Start the service on the main sshd server

Install the collector, the localhost dashboard, and local journal
collection. Run as root, or with sudo:

```sh
sudo ./scripts/install-collector.sh --user collector --home /var/lib/ssh-audit
```

If the `collector` account does not exist yet:

```sh
sudo useradd --system --user-group --home-dir /var/lib/ssh-audit --shell /usr/sbin/nologin collector
sudo ./scripts/install-collector.sh --user collector --home /var/lib/ssh-audit
```

The installer:

- copies the package into `/var/lib/ssh-audit`
- creates `keys/collector_rsa` if it is missing
- writes a local-only `config.toml` when no config exists
- installs the kex drop-in and reloads sshd
- enables `ssh-audit-collect.timer` and `ssh-audit-web.service`
- runs one collection pass
- installs `/usr/local/bin/ssh-audit`

Confirm the first host is healthy:

```sh
sudo -u collector /usr/local/bin/ssh-audit status
sudo -u collector /usr/local/bin/ssh-audit events --hours 1
systemctl status ssh-audit-collect.timer ssh-audit-web.service
```

`OK` means the last collect succeeded. `events=0` means the journal read
worked and was empty. A blank cipher or kex on older sessions is expected
until those sessions reconnect after the drop-in.

Open the dashboard through SSH, not on a public port:

```sh
ssh -fN -L 8711:127.0.0.1:8711 collector.example
```

Then browse `http://127.0.0.1:8711/`.

If Flask is missing, collection still works and the web unit will fail
until Flask is installed and `ssh-audit-web.service` is restarted.

## 4. Add another sshd node

Do this once per extra server. Pick a source name that matches
`[a-z0-9][a-z0-9_-]{0,31}` and an export minute from 0 to 14 so nodes do
not all export on the same second.

On the collector, copy the public key and note the address this node will
see:

```sh
sudo cat /var/lib/ssh-audit/keys/collector_rsa.pub
```

`from=` must be that seen address. A node on the same LAN may see
`192.0.2.1`. A node on the public internet may see a NAT address instead.
Do not guess.

Copy this repository to the node, then as root:

```sh
sudo ./scripts/install-source.sh web01 4 /path/to/collector_rsa.pub 192.0.2.1
```

That creates the locked-down `sshaudit` account, forces the collector key
to read-only SFTP of `/var/spool/ssh-audit`, installs the exporter and
kex drop-in, runs one export, and enables the export timer.

Pin the node host key from a trusted path, not from the collector's first
connection:

```sh
ssh-keyscan -t ed25519 192.0.2.10
```

On the collector, add the source to `/var/lib/ssh-audit/config.toml`:

```toml
[sources.web01]
mode = "scp"
host = "192.0.2.10"
user = "sshaudit"
from = "192.0.2.1"
export_minute = 4
host_key = "ssh-ed25519 AAAA...paste-the-pinned-host-key..."
```

If the node listens on a non-default port, add `port = 2222`.

Collect immediately and check status:

```sh
sudo -u collector /usr/local/bin/ssh-audit collect
sudo -u collector /usr/local/bin/ssh-audit status
```

`web01` should move to `OK`. Repeat for `web02` with a different export
minute, for example `7`.

## 5. Add another collector

A second collector is another archive host. It does not replace the first
one. Each collector keeps its own key, config, archive, and dashboard.

On the new collector host, clone the repository and install as in
section 3, using that host's own service user and runtime directory.

Copy the **new** collector public key to every source that should report
to it. On each source, run `install-source.sh` again with the new key and
with the address **that source** sees for the new collector:

```sh
sudo ./scripts/install-source.sh web01 4 /path/to/collector-b_rsa.pub 192.0.2.2
```

The source installer appends the new collector key. It does not remove
the first collector. Each key is restricted to its own `from=` address
and to read-only SFTP of the same spool.

On the new collector, add every source with a pinned host key, then:

```sh
sudo -u collector /usr/local/bin/ssh-audit collect
sudo -u collector /usr/local/bin/ssh-audit status
```

Both collectors can pull the same spool. Sources prune their own batches
by age; they do not wait for acknowledgements.

To collect a source with the new collector only, omit that source from
the first collector's config or set `enabled = false`.

## 6. Join checklist

After any change:

1. Source export timer is enabled: `systemctl is-enabled ssh-audit-export.timer`
2. Source spool has `INDEX.json`: `ls /var/spool/ssh-audit`
3. Collector config has the source name, host, pinned `host_key`, and `from=`
4. `ssh-audit collect` prints `OK` for that source
5. Dashboard source tile matches `ssh-audit status`

## 7. Daily commands

```sh
/usr/local/bin/ssh-audit status
/usr/local/bin/ssh-audit keys --days 7
/usr/local/bin/ssh-audit events --kind auth-fail --hours 48
/usr/local/bin/ssh-audit events --source web01 --hours 6
```

Collection runs at `:00`, `:15`, `:30`, and `:45`. Each source exports on
its own minute inside that cycle.

## 8. If something fails

| Symptom | Check |
|---|---|
| `NOT COVERED` | source missing from config, or `enabled = false` |
| `FAILING` with host key error | pinned `host_key` missing or wrong |
| `FAILING` with scp error | `from=` is not the address the source sees; collector key not installed; port wrong |
| `FAILING` exporter stale | source timer not running; run `ssh-audit-export.service` once |
| local source `FAILING` | collector user cannot read the journal; re-login or restart after install |
| dashboard empty | collect has not succeeded yet; Flask missing; tunnel not on `127.0.0.1:8711` |
| blank cipher or kex | session started before the drop-in; reconnect and collect again |

Do not raise sshd to `DEBUG` or `VERBOSE`. The only extra logging is the
drop-in in `sshd_config.d/zz-ssh-audit-kex.conf`.

## 9. Next

- Label accepted keys in the `[keys]` table of `config.toml`
- Read `README.md` for the security model, verification rules, and cipher join
- Keep live host lists, fingerprints, and collector private keys off any public copy of this repository
