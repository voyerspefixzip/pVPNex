#!/bin/bash
# Run through make packages on an amd64 Linux build machine.
set -euo pipefail
umask 022
version=$1
revision=${PACKAGE_REVISION:-1}
[[ $revision =~ ^[1-9][0-9]*$ ]] || { echo "Invalid PACKAGE_REVISION" >&2; exit 2; }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(rc|beta)[0-9]+)?$ ]] || { echo "Supply VERSION=X.Y.Z or X.Y.Z-rcN or X.Y.Z-betaN" >&2; exit 2; }
[[ $(go env GOOS)/$(go env GOARCH) == linux/amd64 && $(uname -m) == x86_64 ]]
for tool in dpkg-deb rpmbuild rpm; do command -v "$tool" >/dev/null; done
mkdir -p release
work=$(mktemp -d "$PWD/release/pkg.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
pkgver=${version/-rc/\~testing.rc}
# Keep upgrades monotonic for installations from the earlier rc series.
pkgver=${pkgver/-beta/\~testing.beta}
stage=$work/SOURCES/payload
units=$stage/usr/lib/systemd/system
docs=$stage/usr/share/doc/pvpnex-local
install -Dm755 -t "$stage/usr/bin" pvpnex pvpnexd pvpnexctl
install -Dm644 -t "$units" dist/pvpnex-preboot-killswitch.service
sed 's|^ExecStart=/usr/local/bin/pvpnexd$|ExecStart=/usr/bin/pvpnexd|' dist/pvpnexd.service >"$units/pvpnexd.service"
install -Dm644 dist/systemd-time-wait-sync-pvpnex-override.conf "$units/systemd-time-wait-sync.service.d/pvpnex-override.conf"
install -Dm644 docs/BUILD.md "$docs/BUILD.md"
install -m644 NOTICE.md "$docs/"
bash tools/notices.sh >"$docs/THIRD_PARTY_NOTICES.txt"
install -m644 LICENSE "$docs/copyright"
install -m755 -t "$work/SOURCES" dist/native/{preinst,postinst,prerm,postrm}
rpmbuild -bb --define "_buildhost localhost" --define "_topdir $work" --define "pvpnex_version $pkgver" --define "pvpnex_revision $revision" dist/native/pvpnex.spec
rpmfile="pvpnex-local-$pkgver-$revision.x86_64.rpm"
debfile="pvpnex-local_${pkgver}-${revision}_amd64.deb"
install -m644 "$work/RPMS/x86_64/$rpmfile" "release/$rpmfile"
install -Dm755 -t "$stage/DEBIAN" dist/native/{preinst,postinst,prerm,postrm}
cat >"$stage/DEBIAN/control" <<EOF
Package: pvpnex-local
Version: $pkgver-$revision
Architecture: amd64
Section: net
Priority: optional
Maintainer: pVPNex Releases <releases@pvpnex.invalid>
Depends: systemd, nftables, iproute2, ca-certificates, passwd
Conflicts: pvpn, pvpn-go, pvpn-local
Provides: pvpnex
Description: Independent Proton VPN terminal client and networking daemon
 Linux client with systemd units, terminal UI and CLI.
EOF
dpkg-deb --root-owner-group -Zxz --threads-max=2 --build "$stage" "release/$debfile"
(cd release && sha256sum "$debfile" "$rpmfile" | tee SHA256SUMS)
