#!/usr/bin/env sh
set -eu

case ${1:-} in
	""|-*|*[!a-zA-Z0-9_-]*|managed-tls) echo "usage: $0 <service name without .service>" >&2; exit 1 ;;
esac
app=$1
user=$(systemctl show -p User --value "$app.service")
case $user in
	""|root|0|managed-tls) echo "Set a separate unprivileged User in $app.service" >&2; exit 1 ;;
esac
[ -r /etc/managed-tls.toml ] || { echo "missing /etc/managed-tls.toml" >&2; exit 1; }
echo 'u managed-tls -' | systemd-sysusers -
install -m 0755 target/release/managed-tls-manager /usr/local/bin/
units=/etc/systemd/system
install -m 0644 systemd/managed-tls.service systemd/managed-tls@.socket "$units/"
install -Dm 0644 systemd/app.conf "$units/$app.service.d/managed-tls.conf"
systemctl daemon-reload
systemctl enable "managed-tls@$app.socket"
systemctl restart "managed-tls@$app.socket" managed-tls.service "$app.service"
