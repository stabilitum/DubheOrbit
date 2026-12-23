#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Run manually before ADMS-V1 deployment on an APT-based Debian/Ubuntu host.
# - Installs Nginx from the configured distribution repositories.
# - Does not create site configuration, deploy certificates, or start ADMS_RDaemon.
# - Network side effect: refreshes APT indexes and downloads packages.
# - System side effect: installs the nginx package and enables its systemd unit when available.
# - Complexity: O(p), where p is the package-manager work required by the host.

readonly NGINX_PACKAGE="nginx"

if [[ "$#" -ne 0 ]]; then
  printf 'usage: sudo bash scripts/install/init-server.sh\n' >&2
  exit 2
fi

if [[ "${EUID}" -ne 0 ]]; then
  printf 'init-server.sh must be run as root.\n' >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  printf 'init-server.sh currently supports only APT-based Debian/Ubuntu systems.\n' >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

printf '[init-server] updating APT package indexes\n'
apt-get update

printf '[init-server] installing %s\n' "${NGINX_PACKAGE}"
apt-get install -y --no-install-recommends "${NGINX_PACKAGE}"

if command -v systemctl >/dev/null 2>&1; then
  printf '[init-server] enabling Nginx systemd unit\n'
  systemctl enable nginx
fi

printf '[init-server] installed version: '
nginx -v

printf '[init-server] next step: deploy scripts/nginx/adms-v1.conf.template with scripts/nginx/install-config.sh\n'
