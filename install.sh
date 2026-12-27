#!/bin/bash
# Deploy a trusted local release. No downloader or package manager.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
cd -- "$(dirname -- "$0")"
if (( EUID != 0 )); then echo 'Run as root from a trusted local release.' >&2; exit 1; fi
if (( $# )); then echo 'Usage: bash install.sh' >&2; exit 2; fi
for tool in sha256sum cmp nft ip systemctl getent groupadd flock; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
exec 9>/run/pvpnex-local-install.lock
flock -n 9
work=$(mktemp -d /var/tmp/pvpnex-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
files=(pvpnex pvpnexctl pvpnexd pvpnexd.service pvpnex-preboot-killswitch.service
    systemd-time-wait-sync-pvpnex-override.conf install.sh uninstall.sh LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt SHA256SUMS)
if [[ -f SHA256SUMS ]]; then
    cp -P -- "${files[@]}" "$work/"
else
    (cd release && sha256sum pvpnex-local.tar.gz | cmp - pvpnex-local.tar.gz.sha256)
    tar -xzf release/pvpnex-local.tar.gz --no-same-owner -C "$work"
fi
cd "$work"
for file in "${files[@]}"; do
    [[ -f $file && ! -L $file ]] || { echo "Invalid release member: $file" >&2; exit 1; }
done
# Only hash the expected files. Reject omissions, duplicates and extra paths.
sha256sum "${files[@]:0:${#files[@]}-1}" > actual
cmp actual SHA256SUMS || { echo 'Local release integrity check failed.' >&2; exit 1; }
[[ -d /run/systemd/system && -x /usr/sbin/nft ]]
if [[ -e /usr/lib/systemd/system/pvpnexd.service ]]; then
    echo 'Remove the distribution package before installing locally.' >&2
    exit 1
fi
# The old client uses the same policy routing table and manages host DNS.
for legacy in /usr/local/bin/pvpnd /usr/bin/pvpnd \
    /etc/systemd/system/pvpnd.service /usr/lib/systemd/system/pvpnd.service \
    /etc/systemd/system/pvpn-preboot-killswitch.service /usr/lib/systemd/system/pvpn-preboot-killswitch.service \
    /var/lib/pvpn/killswitch.state /etc/resolv.conf.pvpn.bak /etc/NetworkManager/conf.d/pvpn-dns.conf; do
    if [ -e "$legacy" ] || [ -L "$legacy" ]; then
        echo "Remove the old pVPN installation and recover its network settings first. See the migration guide." >&2
        exit 1
    fi
done
deployment_warning() {
    if (( $? != 0 )); then
        echo 'Incomplete installation. Check services, /usr/local/bin/pvpnex*, /etc/pvpnex, /var/lib/pvpnex and group pvpnex. Reinstall a trusted build from a local console. Uninstall deletes saved data.' >&2
    fi
    rm -rf -- "$work"
}
trap deployment_warning EXIT
created_group=no
if ! getent group pvpnex >/dev/null; then
    groupadd --system pvpnex
    created_group=yes
fi
install -d -m750 -o root -g pvpnex /etc/pvpnex
install -d -m700 -o root -g root /var/lib/pvpnex
if [ "$created_group" = yes ]; then
    getent group pvpnex | cut -d: -f3 > /var/lib/pvpnex/installer.gid
fi
if [[ ! -e /usr/local/bin/pvpnexd && ! -e /etc/systemd/system/pvpnexd.service ]]; then
    if [ ! -e /etc/pvpnex/config.toml ] && [ ! -L /etc/pvpnex/config.toml ] &&
       [ ! -e /var/lib/pvpnex/killswitch.state ]; then
        install -m 0600 -o root -g root /dev/null /var/lib/pvpnex/killswitch.state
        sync -f /var/lib/pvpnex
    fi
fi
units=/etc/systemd/system
install -d -m755 /usr/local/bin "$units/systemd-time-wait-sync.service.d"
# Replace complete files on the destination filesystem, including on upgrade.
deploy() {
    local temp
    temp=$(mktemp "$2.tmp.XXXXXXXX")
    if ! install -o root -g root -m "$3" "$1" "$temp" || ! mv -fT -- "$temp" "$2"; then
        rm -f -- "$temp"
        return 1
    fi
}
for bin in pvpnex pvpnexctl pvpnexd; do deploy "$bin" "/usr/local/bin/$bin" 755; done
for unit in pvpnexd.service pvpnex-preboot-killswitch.service; do deploy "$unit" "$units/$unit" 644; done
deploy systemd-time-wait-sync-pvpnex-override.conf "$units/systemd-time-wait-sync.service.d/pvpnex-override.conf" 644
systemctl daemon-reload
systemctl enable pvpnex-preboot-killswitch.service pvpnexd.service
if systemctl is-active --quiet pvpnexd.service; then
    /usr/local/bin/pvpnexd --guard-upgrade
fi
systemctl restart pvpnexd.service
for attempt in {1..30}; do
    if systemctl is-active --quiet pvpnexd && status=$(/usr/local/bin/pvpnexctl status 2>/dev/null); then
        case "$status" in
            *"Kill switch error:"*) echo "Kill switch warning. Check pvpnexctl status before using the network." >&2; exit 1 ;;
            *'configured on'*'effective inactive'*) echo 'Kill switch not active' >&2; exit 1 ;;
            *"Kill switch: configured "*) echo 'Local installation ready. Verify policy with pvpnexctl status.'; exit 0 ;;
        esac
    fi
    sleep 1
done
echo 'Daemon not ready. Check the local journal and reinstall the previous trusted release.' >&2
exit 1
