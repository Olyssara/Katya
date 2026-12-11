#!/usr/bin/env bash
# Installs katya-controller or katya-node. Usage: sudo ./deploy/install.sh controller|node
# After installing, initialize the vault/identity (controller) or node identity,
# then `systemctl enable --now <unit>`.
set -euo pipefail

role="${1:-}"
case "$role" in
controller | node) ;;
*)
	echo "usage: $0 controller|node" >&2
	exit 2
	;;
esac

if [[ $EUID -ne 0 ]]; then
	echo "run as root" >&2
	exit 1
fi

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"

make -C "$repo_dir" build
if ! id -u katya >/dev/null 2>&1; then
	useradd --system --home /var/lib/katya --shell /usr/sbin/nologin katya
fi
install -d -o katya -g katya -m 0700 /var/lib/katya /etc/katya

if [[ $role == controller ]]; then
	install -m 0755 "$repo_dir/bin/katya-controller" /usr/local/bin/
	install -m 0644 "$repo_dir/deploy/katya-controller.service" /etc/systemd/system/
	systemctl daemon-reload
	echo "Next: initialize /etc/katya/vault-pass (0400), run 'katya-controller vault init' and 'genkey',"
	echo "then 'systemctl enable --now katya-controller'."
else
	install -m 0755 "$repo_dir/bin/katya-node" /usr/local/bin/
	install -m 0644 "$repo_dir/deploy/katya-node.service" /etc/systemd/system/
	systemctl daemon-reload
	echo "Next: run 'katya-node init' and pin the controller identity, then 'systemctl enable --now katya-node'."
fi
