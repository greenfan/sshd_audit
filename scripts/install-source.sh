#!/bin/sh
# Install the exporter on a Linux source. Run as root on the source:
#   install-source.sh SOURCE MINUTE COLLECTOR_PUBKEY_FILE COLLECTOR_ADDR [PYTHON]
# MINUTE (0-14) staggers this source's export inside the 15-minute cycle.
# COLLECTOR_ADDR is the address this source will see on collector connections.
# Re-run with another collector public key to join that collector; existing
# collector keys are kept.
set -eu
source=$1 minute=$2 pubkey=$3 from=$4
python=${5:-/usr/bin/python3}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
spool=/var/spool/ssh-audit
home=/var/lib/sshaudit
lib=/usr/local/lib/ssh-audit
ak="$home/.ssh/authorized_keys"

case $source in
    [a-z0-9]*) ;;
    *) echo "bad source name $source" >&2; exit 1 ;;
esac
case $minute in
    [0-9]|1[0-4]) ;;
    *) echo "minute must be 0-14" >&2; exit 1 ;;
esac
[ -f "$pubkey" ] || { echo "missing collector public key $pubkey" >&2; exit 1; }

"$python" -c 'import sys, tomllib; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
    || { echo "$python must be Python 3.11 or newer" >&2; exit 1; }

sftp=
for p in /usr/lib/openssh/sftp-server /usr/lib/ssh/sftp-server /usr/libexec/openssh/sftp-server /usr/libexec/sftp-server; do
    [ -x "$p" ] && { sftp=$p; break; }
done
[ -n "$sftp" ] || { echo "no sftp-server on this host" >&2; exit 1; }

# Login-only account: no password, no writable home, key forced to read-only SFTP of the spool.
getent passwd sshaudit >/dev/null || useradd --system --user-group --home-dir "$home" --shell /bin/sh sshaudit
usermod -p '*' sshaudit
install -d -o root -g root -m 755 "$home" "$home/.ssh"

keyblob=$(awk 'NF >= 2 { print $1 " " $2; exit }' "$pubkey")
[ -n "$keyblob" ] || { echo "could not read a public key from $pubkey" >&2; exit 1; }
line=$(printf 'restrict,from="%s",command="%s -R -d %s" %s' "$from" "$sftp" "$spool" "$(cat "$pubkey")")
touch "$ak"
tmpak=$(mktemp)
# Keep other collector keys. Replace only a previous line for this same key.
awk -v blob="$keyblob" 'index($0, blob) == 0 { print }' "$ak" > "$tmpak"
printf '%s\n' "$line" >> "$tmpak"
cat "$tmpak" > "$ak"
rm -f "$tmpak"
chmod 644 "$ak"

install -d -o root -g sshaudit -m 2750 "$spool"
install -d -m 755 "$lib"
rm -rf "$lib/ssh_audit"
cp -R "$root/src/ssh_audit" "$lib/ssh_audit"
find "$lib" -type d -exec chmod 755 {} \;
find "$lib" -type f -exec chmod 644 {} \;

if [ -f "$root/sshd_config.d/zz-ssh-audit-kex.conf" ]; then
    install -d -m 755 /etc/ssh/sshd_config.d
    install -m 644 "$root/sshd_config.d/zz-ssh-audit-kex.conf" /etc/ssh/sshd_config.d/zz-ssh-audit-kex.conf
    /usr/sbin/sshd -t
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
fi
sed -e "s/@SOURCE@/$source/g" -e "s|@PYTHON@|$python|g" "$root/systemd/ssh-audit-export.service.in" \
    > /etc/systemd/system/ssh-audit-export.service
sed "s/@MINUTE@/$minute/g" "$root/systemd/ssh-audit-export.timer.in" \
    > /etc/systemd/system/ssh-audit-export.timer
systemctl daemon-reload
systemctl enable --now ssh-audit-export.timer
systemctl start ssh-audit-export.service
echo "installed exporter for $source (sftp-server $sftp, from $from, minute $minute)"
echo "next: pin this host key on the collector and add a [sources.$source] entry"
