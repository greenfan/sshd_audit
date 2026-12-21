#!/bin/sh
# Install the collector and localhost dashboard.
#   install-collector.sh [--user USER] [--home DIR] [--python PATH]
# Defaults: USER is the invoking account, HOME is /var/lib/ssh-audit.
set -eu

user=${SSH_AUDIT_USER:-}
home=${SSH_AUDIT_HOME:-/var/lib/ssh-audit}
python=${SSH_AUDIT_PYTHON:-/usr/bin/python3}

while [ $# -gt 0 ]; do
    case $1 in
        --user) user=$2; shift 2 ;;
        --home) home=$2; shift 2 ;;
        --python) python=$2; shift 2 ;;
        -h|--help)
            echo "usage: install-collector.sh [--user USER] [--home DIR] [--python PATH]"
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done

if [ -z "$user" ]; then
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        user=$SUDO_USER
    else
        user=$(id -un)
    fi
fi
group=$(id -gn "$user")

here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/.." && pwd)

priv() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif [ -n "${SSH_AUDIT_PRIV:-}" ]; then
        $SSH_AUDIT_PRIV "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    elif command -v doas >/dev/null 2>&1; then
        doas "$@"
    else
        echo "need root, sudo, doas, or SSH_AUDIT_PRIV" >&2
        exit 1
    fi
}

journal_line=
if getent group systemd-journal >/dev/null 2>&1; then
    journal_line="SupplementaryGroups=systemd-journal"
fi

render() {
    sed -e "s|@USER@|$user|g" -e "s|@GROUP@|$group|g" -e "s|@HOME@|$home|g" \
        -e "s|@PYTHON@|$python|g" -e "s|@JOURNALGROUP@|$journal_line|g" "$1"
}

"$python" -c 'import sys, tomllib; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
    || { echo "$python must be Python 3.11 or newer" >&2; exit 1; }

if ! "$python" -c 'import flask' 2>/dev/null; then
    echo "warning: Flask is not installed for $python; collection will work, the dashboard will not" >&2
fi

id "$user" >/dev/null 2>&1 || { echo "user $user does not exist" >&2; exit 1; }

priv install -d -m 700 -o "$user" -g "$group" "$home" "$home/lib" "$home/archive" "$home/state" "$home/keys" "$home/web" "$home/web/templates"
priv rm -rf "$home/lib/ssh_audit"
priv cp -R "$src/src/ssh_audit" "$home/lib/ssh_audit"
priv chown -R "$user:$group" "$home/lib"
priv find "$home/lib" -type d -exec chmod 755 {} \;
priv find "$home/lib" -type f -exec chmod 644 {} \;

if [ ! -f "$home/keys/collector_rsa" ]; then
    tmpkey=$(mktemp)
    rm -f "$tmpkey"
    ssh-keygen -q -t rsa -b 4096 -N "" -C "ssh-audit-collector" -f "$tmpkey"
    priv install -m 600 -o "$user" -g "$group" "$tmpkey" "$home/keys/collector_rsa"
    priv install -m 644 -o "$user" -g "$group" "$tmpkey.pub" "$home/keys/collector_rsa.pub"
    rm -f "$tmpkey" "$tmpkey.pub"
fi

if [ ! -f "$home/config.toml" ]; then
    local_name=$(hostname -s 2>/dev/null | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_-' '-' | cut -c1-32)
    case $local_name in
        [a-z0-9]*) ;;
        *) local_name=collector ;;
    esac
    tmpcfg=$(mktemp)
    cat > "$tmpcfg" <<EOF
# Local-only starter config written by install-collector.sh.
# Add remote sources after each node is installed. See QUICKSTART.md.

[central]
home = "$home"
key = "keys/collector_rsa"
min_free_gib = 10

[sources.$local_name]
mode = "local"
initial_backfill = "30d"

[keys]
EOF
    priv install -m 600 -o "$user" -g "$group" "$tmpcfg" "$home/config.toml"
    rm -f "$tmpcfg"
    echo "wrote local-only $home/config.toml for source $local_name"
fi

priv install -m 644 -o "$user" -g "$group" "$src/web/app.py" "$home/web/app.py"
priv install -m 644 -o "$user" -g "$group" "$src/web/templates/index.html" "$home/web/templates/index.html"
priv install -m 644 "$src/README.md" "$home/README.md"
priv install -m 644 "$src/QUICKSTART.md" "$home/QUICKSTART.md"

wrapper=$(mktemp)
cat > "$wrapper" <<EOF
#!/bin/sh
export SSH_AUDIT_CONFIG="$home/config.toml"
export PYTHONPATH="$home/lib"
exec "$python" -m ssh_audit "\$@"
EOF
priv install -m 755 "$wrapper" /usr/local/bin/ssh-audit
rm -f "$wrapper"

if getent group systemd-journal >/dev/null 2>&1; then
    priv usermod -aG systemd-journal "$user" || true
fi

if [ -f "$src/sshd_config.d/zz-ssh-audit-kex.conf" ] && [ -x /usr/sbin/sshd ]; then
    priv install -d -m 755 /etc/ssh/sshd_config.d
    priv install -m 644 "$src/sshd_config.d/zz-ssh-audit-kex.conf" /etc/ssh/sshd_config.d/zz-ssh-audit-kex.conf
    priv /usr/sbin/sshd -t
    priv systemctl reload ssh 2>/dev/null || priv systemctl reload sshd
fi

tmp=$(mktemp -d)
render "$src/systemd/ssh-audit-collect.service.in" > "$tmp/ssh-audit-collect.service"
render "$src/systemd/ssh-audit-collect.timer.in" > "$tmp/ssh-audit-collect.timer"
render "$src/systemd/ssh-audit-web.service.in" > "$tmp/ssh-audit-web.service"
priv install -m 644 "$tmp/ssh-audit-collect.service" "$tmp/ssh-audit-collect.timer" "$tmp/ssh-audit-web.service" /etc/systemd/system/
rm -rf "$tmp"

priv systemctl daemon-reload
priv systemctl enable --now ssh-audit-collect.timer ssh-audit-web.service
priv systemctl try-restart ssh-audit-web.service
priv systemctl start ssh-audit-collect.service || true
echo "installed collector for user $user in $home"
echo "public key: $home/keys/collector_rsa.pub"
echo "next: ssh-audit status    then add remote nodes with scripts/install-source.sh"
