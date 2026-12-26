#!/bin/bash
# Run through make release from the repository root.
set -euo pipefail
umask 022
mkdir -p release
work=$(mktemp -d release/build.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
install -m755 pvpnex pvpnexctl pvpnexd install.sh uninstall.sh "$work/"
install -m644 dist/pvpnexd.service dist/pvpnex-preboot-killswitch.service \
    dist/systemd-time-wait-sync-pvpnex-override.conf LICENSE NOTICE.md "$work/"
bash tools/notices.sh >"$work/THIRD_PARTY_NOTICES.txt"
(
    cd "$work"
    sha256sum pvpnex pvpnexctl pvpnexd pvpnexd.service pvpnex-preboot-killswitch.service \
        systemd-time-wait-sync-pvpnex-override.conf install.sh uninstall.sh LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt > SHA256SUMS
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
        -czf ../pvpnex-local.tar.gz .
)
(cd release && sha256sum pvpnex-local.tar.gz | tee pvpnex-local.tar.gz.sha256)
