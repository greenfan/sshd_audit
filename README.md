# ssh-audit

ssh-audit keeps a quiet archive of sshd logins. `LogLevel` stays at `INFO`. A dashboard on localhost shows each login with the cipher, key exchange, and key type that OpenSSH used.

Repository: [github.com/greenfan/sshd_audit](https://github.com/greenfan/sshd_audit)

For extra servers and extra collectors, follow [QUICKSTART.md](QUICKSTART.md).

## Start

You need Linux, systemd, OpenSSH, and Python 3.11 or newer. The dashboard also needs Flask.

On the main sshd server:

```sh
git clone https://github.com/greenfan/sshd_audit.git
cd sshd_audit
sudo ./scripts/install-collector.sh --user collector --home /var/lib/ssh-audit
sudo -u collector /usr/local/bin/ssh-audit status
```

To add another sshd server, copy this tree there and run:

```sh
sudo ./scripts/install-source.sh web01 4 /path/to/collector_rsa.pub 192.0.2.1
```

`192.0.2.1` is the address that server sees when the collector connects. Then add `web01` to `/var/lib/ssh-audit/config.toml` with its pinned host key, and run `ssh-audit collect`.

## Dashboard

![Dashboard overview with source health, activity chart, accepted keys, and origins](docs/dashboard-overview.png)

![Accepted keys, origins, and recent activity with cipher, key exchange, and login key type](docs/dashboard-activity.png)

The screenshots use example names and documentation addresses.

From your workstation:

```sh
ssh -fN -L 8711:127.0.0.1:8711 collector.example
```

Then open http://127.0.0.1:8711/.

## Daily use

```sh
ssh-audit status
ssh-audit keys --days 7
ssh-audit events --kind auth-fail --hours 48
```

## How it works

Each remote server writes new sshd journal lines into a read-only spool. The collector pulls those files over SFTP, checks size, checksum, and event count, then stores them. The collector host can also read its own journal. Host keys are pinned in `config.toml`.

OpenSSH records the chosen cipher and key exchange only when asked. Each server therefore has:

```
LogVerbose kex.c:kex_choose_conf():*,kex.c:choose_kex():*
```

`LogLevel` remains `INFO`. The login key type comes from the ordinary `Accepted publickey` line.

## License

MIT. See `LICENSE`.
