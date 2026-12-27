# Security policy

## Supported version

Security fixes target the current pVPNex version, **1.0.0-beta2**.
This is an independent Linux client. Its maintainers handle reports about
this edition. The upstream pVPN project and Proton maintain their own
software separately.

Check [VERSION](VERSION) in a source snapshot. For an installation, run
`pvpnex --version`, `pvpnexctl --version` and `pvpnexd --version`. Include
all three versions if they differ. Use the [upgrade guide](docs/BUILD.md#service-upgrade)
to update all three programs together.

## Private reporting

Use **Security → Report a vulnerability** on the pVPNex repository if the
private form is available. If it is unavailable, wait for a verified private
channel. Keep sensitive findings out of public issues, discussions and
pull requests. The release author address is not a support inbox.

In a private report, include the version, installation method, Linux
distribution, kernel, affected feature, expected and observed behavior,
impact and a minimal example with synthetic data. For network issues,
include the connection phase, DNS manager, LAN mode, and configured and
effective kill switch states.

Remove usernames, IP addresses, hostnames and other network identifiers.
Never attach passwords, keys, tokens, one-time codes, session files, raw
logs or packet captures. Avoid screenshots containing account details.
The [release summary](README.md#release-changes) groups past changes
by feature.

## Trust boundaries

`pvpnexd` is a privileged service. Root and every member of the `pvpnex`
group share control of the account, tunnel, firewall and preferences.
Grant membership only to trusted VPN administrators. IPC checks peer
credentials. The encrypted session and its key live together in a
root-only directory. Anyone who controls the host as root can access both.

Use a local console for installation and recovery. Locally built packages are unsigned by default. For signed downloads,
verify the fingerprint and signatures as described in VERIFY.txt. Compare checksums with a trusted independent copy and review the
[build and verification steps](docs/BUILD.md#build-from-source). A checksum
delivered alongside an archive cannot establish who produced it.

## Checking protection

Run `sudo pvpnexctl status`. Check the connection state, both kill switch
fields and any warning separately. **Configured on** describes a preference.
**Effective active** reports a check of the running outbound firewall.
It does not verify every packet path, the next boot or the separate tunnel
ingress policy.

- Fresh configurations use strict filtering. An intentional disconnect in
  non-strict mode allows direct traffic until protection resumes. Disabling
  the kill switch allows direct traffic during setup, outages and teardown.
- Early protection depends on the enabled boot service, its state marker,
  readable storage and functioning nftables. Traffic before the service runs,
  including earlier boot stages, is outside its scope.
- A running daemon checks policy periodically. Kernel delays, storage
  failures or other firewall managers can interrupt protection. A stopped
  daemon cannot repair policy. Treat unexpected inactivity or a warning as
  a reason to stop sensitive traffic and [check the installation](docs/BUILD.md#verify-the-installation).
- Stopping the daemon preserves active filtering, including in non-strict
  mode. During an [upgrade](docs/BUILD.md#service-upgrade) of a running
  daemon, a temporary firewall can block SSH, LAN and forwarded traffic.
  Use a local console. If startup fails, this guard can remain active.
- If restoring network settings fails during removal, the uninstaller
  retains active filtering. Explicit [offline recovery](docs/BUILD.md#offline-recovery)
  can release filtering despite a DNS conflict once tunnel removal is
  confirmed. Check the result locally before resuming sensitive traffic.

## Network traffic

**Before connecting.** API bootstrap uses DNS over HTTPS to Cloudflare,
then Quad9 on failure. Each contacted resolver sees the source IP and the
query for `vpn-api.proton.me`. The API uses separate hostname verification.
If bootstrap fails, the idle daemon retries with backoff using the same
resolvers. There is no static API address fallback. The optional `--check-api` probe
contacts Proton without signing in. It does not verify tunnel connectivity.

**While connected.** WireGuard authenticates the VPN peer. Stealth adds
an outer TLS layer for camouflage without authenticating the cover site.
Network observers can still see connection metadata. The tunnel uses
Proton DNS. This version routes IPv4 through the VPN and blocks ordinary
public IPv6 in its VPN routing table. Direct LAN exceptions and explicitly
allowed control traffic have separate rules.

### Direct LAN access

Fresh configurations permit directly attached private and link-local IPv4
networks, including matching virtual bridges. Dual mode adds IPv6 unique-local
and link-local traffic and scoped discovery. On untrusted networks choose
**Settings → Allow LAN → Off** and save from a local console. Review DHCPv6
separately. A LAN grant can permit communication outside the tunnel. It
does not open a listening service or replace the host firewall. Topology
changes can take time to reach the firewall.

An active kill switch blocks direct TCP and UDP traffic to DNS ports 53
and 853 before LAN grants. Loopback and VPN traffic remain available.
A service on an allowed LAN can carry DNS over other ports. Resolver
monitoring alone cannot prevent off-tunnel queries while filtering is off.

## Port forwarding

Forwarding is off by default. Enabling it can expose a service listening
on the tunnel or a wildcard address to anyone reaching the assigned port.
Check the protocol, port and local listeners. Enforce access restrictions
in the application and host firewall. Remote mappings can take time to
expire. See [ingress controls](docs/PROJECT_SPEC.md#feature-application-and-ingress-security).

## Session and certificate limits

Disconnecting, closing the TUI or stopping the daemon leaves the saved
session in place. **Log Out** attempts remote revocation and local cleanup.
Check any errors. If revocation is unconfirmed, review active sessions
in your Proton account. Removing this version deletes local credentials without
requesting remote revocation. A server-side session can outlive the files.

A subsequent authenticated check can detect a revoked session. An outage
or rate limit can delay detection. Token rotation interrupted before local
storage can require signing in again. Session revocation makes no separate
request to delete a WireGuard certificate.

Maintainers should review the embedded Local Agent CA bundle before
January 2032 and whenever the provider changes its chain. Verify the
server domain and chain with a test account. See [tunnel identity and
renewal](docs/PROJECT_SPEC.md#tunnel-and-identity).

## DNS and policy monitoring limits

The resolved backend checks the resolver stub, not the per-link routing
domain table. More specific split DNS domains on other interfaces may
take precedence. Application-managed DoH and nonstandard LAN resolvers
are not identified by port-based DNS rules. Review trusted LAN exceptions
and per-link DNS settings before relying on this setup.

Connected status reports detected rule and route drift at monitor intervals.
An earlier rule can be intentional. The monitor does not delete foreign rules
or guarantee the path between samples. Do not rely on routing alone when
filtering is disabled. IPv4 reverse-path filtering depends on the effective
per-interface settings and does not provide IPv6 neighbor protection.
