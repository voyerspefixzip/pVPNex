#!/bin/bash
# Final removal deletes application data. Accept --purge for older callers.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
(( EUID == 0 )) || { echo 'Run as root.' >&2; exit 1; }
case "$*" in
    ""|--purge) ;;
    *) echo 'Usage: bash uninstall.sh [--purge]' >&2; exit 2 ;;
esac
exec 9>/run/pvpnex-local-install.lock
flock -n 9
units=/etc/systemd/system
if [[ -e /usr/lib/systemd/system/pvpnexd.service ]]; then
    echo 'Use the distribution package manager to remove pVPNex.' >&2
    exit 1
fi
if [[ -e $units/pvpnexd.service || -e $units/pvpnex-preboot-killswitch.service || -x /usr/local/bin/pvpnexd ]]; then
    echo 'Removing pVPNex deletes local configuration, saved credentials and caches.' >&2
    if ! /usr/local/bin/pvpnexd --help | grep -q -- --recover-for-removal; then
        echo 'Use the matching uninstaller for this older pvpnexd version.' >&2
        exit 1
    fi
    if [[ -e $units/pvpnexd.service ]] || systemctl is-active --quiet pvpnexd.service; then systemctl stop pvpnexd.service; fi
    if ! /usr/local/bin/pvpnexd --recover-for-removal; then
        echo "Network recovery failed. Boot units retained. Resolve the conflict and retry removal from the console." >&2
        exit 1
    fi
    for unit in pvpnexd.service pvpnex-preboot-killswitch.service; do
        if [[ -e $units/$unit ]]; then systemctl disable --now "$unit"; fi
    done
    rm -f /var/lib/pvpnex/killswitch.state
    rm -f /usr/local/bin/{pvpnex,pvpnexd,pvpnexctl}
    rm -f "$units"/{pvpnexd,pvpnex-preboot-killswitch}.service
    rm -f "$units/systemd-time-wait-sync.service.d/pvpnex-override.conf"
    rmdir "$units/systemd-time-wait-sync.service.d" 2>/dev/null || true
    # Only release an empty group created by this installation.
    gid_file=/var/lib/pvpnex/installer.gid
    if [ -f "$gid_file" ]; then
        gid=$(cat "$gid_file")
        entry=$(getent group pvpnex || true)
        case "$entry" in
            "pvpnex:x:$gid:")
                groupdel pvpnex || echo 'Group still in use. Review it before reinstalling.' >&2
                ;;
        esac
    fi
    rm -rf --one-file-system -- /etc/pvpnex /var/lib/pvpnex
    systemctl daemon-reload
else
    echo 'No local installation found. No data removed.'
    exit 0
fi
echo 'Local uninstall complete. Review pvpnex group membership before reinstalling.'
