# pVPNex architecture

This document describes **1.1.0**. Three Linux programs share the
[Go module](../go.mod). The terminal UI (`pvpnex`) and CLI (`pvpnexctl`)
send requests to a single system service (`pvpnexd`).
See [build and recovery](BUILD.md) and [security policy](../SECURITY.md).

## Files and services

| Resource | Purpose |
| --- | --- |
| `/run/pvpnex/pvpnex.sock` | Local control socket shared by authorized clients |
| `/etc/pvpnex/config.toml` | Shared preferences, normally `root:pvpnex` with mode 0660 |
| `/var/lib/pvpnex/` | Root-only persistent state, including the encrypted session, its key and caches |
| `pvpnex-preboot-killswitch.service` | Early filtering when the saved enable marker exists |
| `pvpnexd.service` | Runtime network management and policy monitoring |

Native packages use `/usr/bin`. Local archive installs use `/usr/local/bin`.
Both install the boot service and time synchronization override. The
shipped daemon unit uses `Restart=always` and a five-second restart delay,
subject to systemd limits. An explicit service stop suppresses restart
and preserves active filtering. Upgrades of a running daemon install
a temporary nftables guard before restarting it. The replacement daemon
releases the guard after verifying the policy or honoring an explicit
off setting. Failed network restoration during uninstall retains filtering.
See [upgrade](BUILD.md#service-upgrade) and [removal](BUILD.md#uninstall)
for what persists across each operation.

## Control plane

The TUI and CLI connect to pvpnexd over a Unix socket. The daemon verifies
kernel peer credentials and rechecks group membership for commands and
event delivery. Root and trusted pvpnex members share an account and
network policy. The daemon serializes connection changes and settings writes.
It merges edited preferences into current disk state, preserving connection
history and untouched LAN settings. Atomic rename publishes a new file.
The login screen can change only the kill switch through its dedicated UI.
An authorized IPC client has full administrator privileges within pVPNex.

The in-tree HTTP client handles SRP through go-srp, second factor, token
refresh and certificate issuance. The only external bootstrap resolvers are
Cloudflare and Quad9, in that order, for vpn-api.proton.me. No static API
fallback exists. See [security policy](../SECURITY.md) for trust boundaries.
Clients check the daemon's root identity. The daemon allows up to 64
concurrent IPC clients. Each peer has a queue of 32 pending events.
Messages are limited to 8 MiB. Writes time out after ten seconds, and
the daemon sets a 30-minute idle read timeout. A slow peer can be disconnected.
The API client limits response bodies to 64 MiB.

## Connection sequence

The daemon checks the account and server, then schedules a connection.
Acceptance of the request only means that setup can begin. Smart mode
starts with WireGuard and can request fresh credentials for Stealth if
the first attempt fails. Cancellation, failed teardown and feature policy rejection stop
the attempt.

The daemon installs tunnel ingress restrictions, creates the interface,
applies policy routes, negotiates features through the Local Agent and
configures Proton DNS. With the kill switch enabled it verifies firewall
and route policy before reporting success. It verifies resolver state
regardless of the kill switch preference. The status response distinguishes
the tunnel state, configured policy, current firewall check and warnings.
The TUI and CLI read this shared state.

## Tunnel and identity

WireGuard and Stealth use pvpnex0, table and mark 0x705650 and route protocol
197. UDP port 51820 remains a WireGuard endpoint port. The daemon checks for
conflicting policy routes before setup and only sweeps tagged routing state.
The interface name is reserved. Do not use it for another tunnel.
The nftables verifier compares ordered matches and verdicts with generated
policy and checks the API address set. Unrecognized JSON fails verification.
While the kill switch is configured on, a daemon watchdog re-verifies the
live table on a ten-second schedule. During connection attempts it tracks
the most recent successful table transaction under the firewall writer lock.
The guard never waits for a handshake or acquires a connection lock while
holding the writer lock. Slow kernel or filesystem operations can delay
repairs. A normal non-strict disconnect invalidates the active snapshot.
In this state, preference saves and checks repair only the boot marker,
generated rules and policy snapshot. Reconnecting or enabling strict mode
restores runtime protection.
Failed enforcement and a disabled preboot unit remain visible through the
kill-switch status error until resolved. Preboot rules and the marker are
written before the daemon replaces the runtime table. If a write fails,
the daemon reports the error and still tries to apply the runtime policy.
During a server, protocol or feature switch, the daemon suppresses the
old connection's internal Disconnecting and Disconnected transitions.
The client follows the new attempt and its result.

Stealth uses Go crypto/tls as unauthenticated cover for WireGuard.
Closing the transport interrupts pending TCP dials, TLS handshakes and
retry delays. A reopened transport has a new lifetime, so an old receiver
cannot acquire the replacement stream. The separate Local Agent connection uses go-vpn-lib with mutual TLS inside
the tunnel to 10.2.0.1:65432, the selected server domain and the embedded
CA bundle in internal/vpn/localagent.go. No remote CA configuration is used.
The connection monitor checks every ten seconds and attempts renewal at the
earlier of RefreshTime and 15 minutes before expiry. It checks the returned
key pair and validity before reconnecting with new credentials. Renewal can
interrupt traffic. Issuance failures keep the current tunnel until retry,
expiry or a terminal agent error. A successful request alone does not
guarantee a successful reconnect.

Custom PVPNEX_SOCKET paths must be absolute and clean. Use a dedicated
root-owned directory with the expected controller group and mode 0750
(or root-only 0700 when the group is absent). An existing custom parent
is validated without changing its owner or permissions.

## DNS

Detection checks NetworkManager first, then systemd-resolved, then the
direct file backend. NetworkManager uses the resolved D-Bus backend
when available. Otherwise
a NetworkManager configuration snippet must produce exclusive Proton DNS
in resolv.conf. The direct backend requires a regular unmanaged file.
Manager conflicts and DNS setup errors abort connection. The connection
monitor rechecks resolver file contents on its ten-second tick. With
automatic reconnect enabled, resolver drift triggers a reconnect after
safe teardown. Conflicts during restoration stop the attempt. The kill
switch blocks off-tunnel DNS ports in output and forward chains before
LAN exceptions, independently of polling. The direct backend
preserves external edits and the original backup on conflict. An administrator
must then reconcile /etc/resolv.conf and /etc/resolv.conf.pvpnex.bak before retry.
The direct backend syncs the backup before replacing the resolver file.
See [DNS backup recovery](BUILD.md#dns-backup-recovery) for crash handling.
No libnm dependency is required. The firewall allows DHCPv4 broadcast.
Unicast renewals outside permitted LAN routes may need to wait for rebinding.

## Routing and LAN policy

Ordinary unmarked traffic consults the VPN routing table before the main
table. Transport traffic uses a separate mark. The VPN table routes IPv4
through the tunnel and blocks public IPv6. The VPN endpoint, approved LAN
routes and control traffic have specific handling. Other software can
install higher-priority rules. The connected monitor checks routing
policy every ten seconds even with the kill switch off. Detected drift
produces a status warning. The monitor leaves external rules in place.

The daemon derives the preset from changed preferences. A route qualifies
only within an assigned subnet on its own up interface and an approved
private or link-local range. Exclude tunnel, point-to-point, loopback and
indirect routes. Subtract overlapping gateway destinations, dropping a
candidate if subdivision exceeds 256 pieces. The VPN table retains its
IPv6 blackhole and reserves 10.2.0.1 for tunnel services on overlapping LANs.
Dual mode permits scoped discovery multicast at hop limit 255 even during
preboot. Saved unicast grants never authorize preboot LAN access.

The daemon monitors main routes, addresses and links. While protected,
it compares grants against the current topology at startup and every ten
seconds to catch missed notifications. After an intentional non-strict
disconnect, network changes leave runtime filtering off.

## Account lifecycle

The status IPC returns `not_authenticated`, `session_pending` or `session_offline`
until the daemon has a verified account. The last two states preserve saved
credentials and allow the dedicated firewall action. Clients must not use
the server cache as proof of login. The TUI polls local status, retries IPC
and discards account and password fields on loss. Start the matching TUI
again after upgrades. Older clients may misinterpret new status values.

Opening a TUI can request an account check via verify_session on the status
command. The daemon schedules these checks in the background and limits them
to once per 30 seconds, and also checks verified accounts every five minutes
using the existing Proton /vpn/v2 endpoint. The status reply is always a local
snapshot. A background check can update the next poll after revocation. The normal local status poll
makes no external request.
Startup validation retries use exponential backoff. Temporary errors retain
the previous verified account or hold startup in a waiting state. A permanent
authentication failure clears the account, in-memory server list and stored
tokens. A session generation prevents late certificate request errors from
invalidating a replacement login.

Pending two-factor credentials are scoped to the requesting socket and
username. They expire after two minutes and are cleared on peer close.
The TUI sends the password only in the initial request. An existing identity
cannot be silently replaced by a second login.

Logout attempts remote revocation and local cleanup independently.
Automatic session rejection and its cleanup retries preserve enabled
filtering, including in non-strict mode. Only an explicit logout can
request non-strict firewall removal during session cleanup.
Pending local cleanup remains visible after logout and is retried in
the background. A failed connection attempt remains visible until
another attempt, an explicit disconnect or logout.
Removing the installation deletes local credentials without contacting
the provider to revoke the session. See [session limits](../SECURITY.md#session-and-certificate-limits).

## Server selection and preferences

The shared settings file stores canonical server names under
`server.favorites`. The daemon validates additions against the verified
account's server list. The `favorite-add`, `favorite-remove` and
`favorite-toggle` settings scopes update one name per disk transaction.
The limit of 1,000 entries applies to new additions only. The read-only
`favorites` IPC command requires the same administrator role as `settings`
and returns only favorite names and the last country. Removing an offline
entry is supported. Favorites and startup preferences
do not require a new certificate or a new tunnel.

The existing `connection.auto_connect` switch defaults to false.
When enabled, `connection.auto_connect_last` selects the exact last
successful server instead of the usual Best selection. Missing fields
default to false. The `auto-connect` settings scope updates both flags
together. The last target must still be online and eligible for this
account and the requested features. It never falls back to another exit.
Clients can use `connect best` or `connect last` without changing startup
preferences. The server list includes scores for consistent ranking.

The TUI sorts display copies of the eligible servers. Load (the default)
and Name share a direction. Best always sorts by ascending score, then
ascending load. A country card uses its lowest eligible load for Load
and its top-ranked server for Best and quick connect. Country names
follow the current UI language's collation, including when loads are
equal. Country codes break ties between equivalent translations.
Changing the view order does not write settings or alter automatic selection.

## Feature application and ingress security

The daemon orders explicit connection and settings commands separately
from the lock that protects tunnel setup and rollback. A valid replacement
cancels the pending attempt before waiting for that lock. The daemon acknowledges the queued target immediately. Only the newest
worker may start network setup after cleanup and a session recheck. Status and state events
report the pending destination during route discovery. Internal teardown
does not announce a user disconnect. A failed switch keeps enabled filtering
active even in non-strict mode.

The daemon validates and persists edits before interrupting a pending
attempt. Filters and unrelated preferences can be merged during setup.
A changed protocol or certificate profile (including NetShield) retires
the monitor, forwarder and old connection. Firewall changes during setup
also restart the pending attempt under the updated policy. Disabling
automatic reconnect interrupts retry waits without stopping a healthy
tunnel or preventing the first planned certificate rotation attempt.

A successful settings response confirms persistence and scheduling.
If the daemon already wrote the configuration file but applying or
reconnecting failed, the error response sets `saved` to true. Clients must
use the merged preferences returned by the daemon for their saved
baseline while still showing any apply error. This preserves changes
made by another client to fields the current user did not edit. An absent or
false `saved` means persistence is unconfirmed. If `Config.Save` renamed the
file but failed to sync its directory, settings are still reported as saved
with the durability error attached. The connection result arrives
separately via events. The optional IPC field DisconnectAfterSave suppresses
that attempt when saving edits for logout. Clients should upgrade
with the daemon.

The existing Proton clientconfig endpoint is queried before certificate
issuance on a new connection with features requested. Explicit negative
flags deny forwarding and Moderate NAT or suppress SplitTCP. An absent
flag leaves the plan, server and Local Agent checks in effect. An unavailable
configuration prevents new paid NAT requests. Accelerator alone may proceed
with the requested default on a transient lookup failure. Reconnects within
a profile retain the negotiated flags. Policy rejection ends the attempt.
The agent can clear a temporary restriction during the initial handshake.

Before creating either tunnel, the daemon replaces `inet pvpnex_ingress`
atomically with an empty set of grants. It filters input and forwarded
traffic from `pvpnex0` independently of the outbound kill switch. It allows
established replies and related ICMP errors. New local IPv4 traffic is allowed only
to 10.2.0.2 on a leased protocol and port, excluding destination NAT.
No new incoming forwarded flow is permitted. The guard can remain dormant
after disconnect. The outbound kill switch status does not attest to this
separate table. External privileged firewall changes remain outside this
guarantee.

The NAT-PMP client uses a zero pair for the first mapping. It requests a 60-second
lease and accepts equal internal and external ports from 1024 through
65535 with positive lifetimes up to the requested limit. It renews each
protocol at half its lifetime with its assigned pair. Lease expiry uses
the request start time and timed nftables elements. A new grant requires
a successful firewall transaction. When forwarding stops, the daemon
revokes local access and waits for the worker to request deletion of known
mappings before the tunnel closes. A missing reply can leave a remote lease until expiry.
A crash leaves timed elements until expiry or replacement. Local filtering
does not identify the listening process or constrain public source IPs.
