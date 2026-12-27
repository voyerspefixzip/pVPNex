Name: pvpnex-local
Version: %{pvpnex_version}
Release: %{pvpnex_revision}
Summary: Independent Proton VPN terminal client and networking daemon
License: GPL-3.0-only
ExclusiveArch: x86_64
Requires: systemd, iproute2, nftables, shadow, ca-certificates, ca-certificates-mozilla
Requires(post): shadow, coreutils, systemd
Requires(preun): systemd, nftables
Conflicts: pvpn, pvpn-go, pvpn-local
AutoReqProv: no
Provides: pvpnex
# The Go executables are already stripped. Keep their exact tested bytes.
%global __os_install_post %{nil}
%global _build_id_links none

%description
Linux client with a systemd daemon, terminal UI and command-line client.

%install
mkdir -p "%{buildroot}"
cp -a "%{_sourcedir}/payload/." "%{buildroot}/"

%pre -f %{_sourcedir}/preinst
%post -f %{_sourcedir}/postinst
%preun -f %{_sourcedir}/prerm
%postun -f %{_sourcedir}/postrm

%files
%defattr(-,root,root,-)
/usr/bin/pvpnex
/usr/bin/pvpnexd
/usr/bin/pvpnexctl
/usr/lib/systemd/system/pvpnexd.service
/usr/lib/systemd/system/pvpnex-preboot-killswitch.service
/usr/lib/systemd/system/systemd-time-wait-sync.service.d/pvpnex-override.conf
/usr/share/doc/pvpnex-local
