# pVPNex

**1.1.0** · [Build and install](docs/BUILD.md) · [Security](SECURITY.md) ·
[Architecture](docs/PROJECT_SPEC.md) · [Recover network access](docs/BUILD.md#offline-recovery)

pVPNex is an unofficial Proton VPN client for Linux. Use `pvpnex` for the
terminal interface or `pvpnexctl` for the command line. The system service
`pvpnexd` owns the tunnel, so closing a terminal leaves the VPN running.

Development started from [YourDoritos/pVPN](https://github.com/YourDoritos/pVPN)
at commit [`5682e01986ed1461acf51466107d62961a03c378`](https://github.com/YourDoritos/pVPN/commit/5682e01986ed1461acf51466107d62961a03c378).
pVPNex is maintained independently of the upstream project and Proton.
See [NOTICE.md](NOTICE.md) for attribution and licensing.

## ⚠️Pre-installation warning⚠️

pVPNex is a **_vibe-coded_** distribution by GPT 6.3 Astra, use at your own risk. DO NOT use if you distrust AI generated code or if you don't want to review the code yourself.
This repository is built mainly for my own use. The public repository doesn't show all commits.

## Release changes

Since 1.0.0, **3** opens Favorites and **4** opens Settings. Use **f** to
toggle a favorite and **←/→** to jump 20 servers at a time. Use **n** to cycle
through Load, Name and Best. **r** reverses Load or Name. Auto Connect
can use the best server or the last successful one. Switching servers or
protocols can interrupt a pending connection.

The CLI now asks before replacing an active tunnel, including when you
specify a server by name. Update unattended switch commands to include
`--yes`. See [Favorites and Auto Connect](#favorites-and-auto-connect).

Upgrades of a running daemon temporarily block non-loopback output and forwarding.
Use a local console because this includes SSH and LAN traffic.

These changes cover the work on pVPNex since the fork. Some address
issues encountered during development of this edition.

- Improved connection checks and recovery during reconnects and server changes.
- Strengthened DNS and routing safeguards, including DNS recovery after a power loss.
- Made kill switch behavior more consistent during startup, disconnects and service restarts.
- Tightened local access controls, sign-in handling and storage of saved sessions.
- Restricted incoming tunnel traffic and improved port forwarding cleanup.
- Fixed stale connection and firewall indicators and clarified when settings take effect.
- Improved upgrades, removal and restoration of host network settings.

## Before installing

> **Keep a local console available.** A fresh install enables strict filtering.
> You may lose internet or SSH access before signing in. Save the
> [recovery instructions](docs/BUILD.md#offline-recovery) offline first.

Use a Linux system with systemd, WireGuard, nftables, iproute2 and a supported
[DNS configuration](docs/BUILD.md#dns-prerequisites). The native packages
target x86-64. See the [build guide](docs/BUILD.md#build-from-source) for
toolchain requirements and tested platforms.

- **Coming from pVPN?** Follow the [migration guide](docs/BUILD.md#migrating-from-pvpn).
  The clients share system network resources and cannot run together.
- **Already using pVPNex?** [Upgrade in place](docs/BUILD.md#service-upgrade)
  with the same installation method to keep settings and login. Starting
  with beta1, normal removal deletes local settings, credentials and caches.
  Log out first if you want to request remote session revocation.
- **On an untrusted network?** Fresh configurations allow directly attached
  private IPv4 and link-local networks outside the VPN. Review
  [LAN access](#kill-switch-exceptions) before relying on the tunnel.

## Getting started

1. [Build the software](docs/BUILD.md#build-from-source) as an ordinary user.
   Install either a [native package](docs/BUILD.md#native-packages) or
   the [local archive](docs/BUILD.md#deploy-a-local-tar-archive).
2. Run `sudo pvpnexctl status`. Check the effective firewall state and any
   warnings. Follow the [post-install checks](docs/BUILD.md#verify-the-installation)
   to grant control to a trusted administrator.
3. Start a new login session and run `pvpnex`. Sign in with your Proton
   account. For command-line sign-in, run `pvpnexctl login` in a terminal
   and respond to the prompts. Keep passwords and codes out of shell arguments.

All members of the `pvpnex` group control the same VPN session and network
policy. A saved login may need time to verify. If verification is unavailable,
check the service and DNS before trying to sign in again.

## Using pVPNex

The default Smart mode tries WireGuard first and can fall back to Stealth.
To list online servers in Germany and then request the fastest available
server across all countries, run the following commands.

```sh
pvpnexctl servers DE
pvpnexctl connect fastest
pvpnexctl status
```

The server list filter applies only to that listing. To request a specific
country and protocol, use `pvpnexctl connect DE --protocol wireguard`.
Connection setup is asynchronous. Check `pvpnexctl status` again after the
request. Use `pvpnexctl disconnect` to end the tunnel.

| Action | Result |
| --- | --- |
| Close the TUI with **Ctrl+C** | The daemon, account and active tunnel remain in place. |
| Disconnect | The tunnel closes. Strict mode keeps the kill switch active. |
| Choose **Log Out** in Settings | The daemon attempts remote revocation and clears local session data. |
| Restart the daemon | The tunnel is interrupted. The TUI retries its service connection. Auto-connect is off by default. |

## Keybindings

| Where | Keys |
| --- | --- |
| Main view | **1** Status, **2** Servers, **3** Favorites, **4** Settings |
| Login | **Ctrl+K** requests a kill switch change. Confirm with **y** to apply immediately. |
| Status | **d** disconnects or cancels an attempt. **Esc** also cancels while connecting. |
| Servers | **/** searches, **Enter** selects, **Esc** goes back. In a server list, **↑/↓** move one server and **←/→** jump back or forward 20 servers, stopping at either end. |
| Sorting | **n** cycles through Load, Name and Best. **r** reverses Load or Name. Best always shows the best match first. |
| Quick connect | **q** selects the best server in the selected country or current list. **Q** uses the last country and current filters. When connected, check the target and press **y** to switch or **Esc** to cancel. |
| Favorites | Highlight a server and press **f** to add or remove it immediately. A leading `*` marks a favorite. In Favorites, **Enter** connects and **Esc** returns to Servers. |
| Server filters | **t** Tor, **s** Streaming, **p** P2P, **c** Secure Core |
| Settings | **s** saves. When leaving with edits, **s** saves, **n** or **Enter** discards, **Esc** stays. |

Servers and Favorites share a display order for the current TUI session.
The default is lowest load first. Name sorts alphabetically. Country
cards use the lowest eligible load or the translated country name.
Best uses the provider score, then load. Sorting keeps the highlighted
item selected. **q** and **Q** still choose by Best in every display mode.

## Settings

The daemon stores preferences in `/etc/pvpnex/config.toml`. Use Settings
to change them. Confirm sensitive changes when prompted and press **s**
to save. A saved change can fail to apply. Check the error, correct the
cause, retry with **s** and check Status. Discarding a draft cannot undo
a change already saved on disk.

### Favorites and Auto Connect

Favorites are shared by the TUI and CLI on this machine. You can save up
to 1,000 servers. Larger existing lists remain readable and removable.
The Favorites tab shows online servers available to the account under
the current filters.
Clear filters if a server is missing. The CLI can list or remove a saved
favorite even when it is offline. Replace the example name with one shown
by `pvpnexctl servers`.

```sh
pvpnexctl favorites add 'DE#123'
pvpnexctl favorites list
pvpnexctl favorites connect 'DE#123'
pvpnexctl favorites remove 'DE#123'
pvpnexctl favorites toggle 'DE#123'
pvpnexctl favorite 'DE#123'  # same toggle
```

Use **4 → Auto Connect**, change the mode with **←/→** and press **s**.
The setting applies on the next daemon startup with a verified session.
Changing it does not interrupt a tunnel. Automatic retries after connection
loss are controlled separately by **Reconnect**.

| Auto Connect | CLI | Behavior |
| --- | --- | --- |
| Off (default) | `pvpnexctl auto-connect off` | Wait for a manual connection. |
| Best | `pvpnexctl auto-connect best` | Prefer the last country and saved filters, then relax optional filters and finally the country. Existing On settings keep this behavior. |
| Last Connected | `pvpnexctl auto-connect last-connected` | Use the most recent successful server. If there is no history or it is unavailable, wait for a manual selection. |

Run `pvpnexctl auto-connect` to check the saved mode. For a one-time
request, use `pvpnexctl connect best` or `pvpnexctl connect last`. Like **Q**
in Servers, manual **best** keeps the filters when looking beyond the
last country and skips the currently connected server.

When connected, **Enter**, **q** and **Q** ask before replacing the
tunnel. Quick selection skips the current server. In the CLI, all
`connect` targets and `favorites connect` ask for confirmation when
connected. For scripts, append `--yes` to authorize a switch. Without
that flag a noninteractive switch fails and leaves the tunnel running.
Port forwarding always requires an eligible P2P server.

### Kill switch status

On the login screen, green means the kill switch is on and red means it
is off. An amber warning indicates a firewall error or a mismatch between
the saved setting and the live firewall. The text also identifies each
state on terminals without color.

**Configured** is the saved preference. **Effective** reports the daemon's
check of the live firewall. Check both fields and any boot or enforcement
warning. An active firewall alone does not establish a VPN connection.

| Setting | Behavior after an intentional disconnect |
| --- | --- |
| On, strict (default) | Filtering stays active, including across a normal daemon stop. |
| On, non-strict | Runtime filtering stops. The saved preference applies again on connection, daemon startup or boot. |
| Off | Traffic can use the ordinary network directly. |

When a session expires or is revoked, filtering stays active even in
non-strict mode. Sign in again to reconnect. To allow direct traffic,
use `pvpnexctl disconnect` in non-strict mode, or confirm Ctrl+K on the
login screen to disable the saved Kill Switch setting.

Stopping or restarting the daemon preserves active filtering even in
non-strict mode. Use the client's disconnect command for an intentional
non-strict disconnect before stopping the service if you need direct access.

Both kill switch options default to enabled when omitted. Strict mode only
applies when the kill switch is on. **Ctrl+K** at login requires a running
daemon. Disabling the kill switch can expose traffic outside the tunnel.

### Kill switch exceptions

Choose **Settings → Allow LAN**, change the mode and save with **s**.
Use a local console. Removing a LAN exception can interrupt SSH.

| Mode | Eligible directly attached networks |
| --- | --- |
| Off | No LAN exception |
| IPv4 (fresh configuration) | RFC 1918 and IPv4 link-local |
| IPv4 + IPv6 | The IPv4 ranges plus IPv6 unique-local and link-local |

Matching virtual bridges can qualify. A missing or empty `allowed_lan`
in an existing configuration keeps LAN access off. Upgrades preserve
custom IPv4 lists until you select another mode. DHCPv6 is independent
and off by default. See [network boundaries](SECURITY.md#network-traffic)
for bootstrap and DNS exceptions.

### Changing VPN features

While Status shows Connecting, choose another server to replace the pending
attempt. Saving a new protocol restarts the attempt on the same server.
The daemon waits for the previous tunnel to finish cleanup before starting
the next one. Language, filters and automatic connection preferences can
be saved during setup without restarting it.

Saving a new protocol or changing VPN Accelerator, Moderate NAT, Port
Forwarding or NetShield can restart a live tunnel and change its forwarded
port. Check Status after reconnection. Availability depends on the plan
and server. With Kill Switch off, traffic can leave the VPN during a switch.
With filtering enabled, a failed switch keeps runtime filtering active,
including in non-strict mode.

- VPN Accelerator is on by default. NetShield DNS filtering starts off.
  Tunnel DNS uses Proton's `10.2.0.1`. Legacy custom resolvers are ignored.
- Moderate NAT and Port Forwarding are off by default and mutually exclusive.
  Port Forwarding requires an eligible P2P server. Disconnect first if the
  current server is unsuitable.
- **A forwarded port can expose a listening application to the internet.**
  Check `sudo ss -lntup` and use only the port and protocols shown in Status.
  Read the [exposure limits](SECURITY.md#port-forwarding) before enabling it.

The interface supports English, German and French. It follows the system
locale by default. Pick a language in Settings or see the
[translation guide](internal/i18n/locales/README.md) for custom builds.

## Distribution and licensing

This repository contains release snapshots and documentation updates.
There is no built-in updater. The [contribution policy](CONTRIBUTING.md)
excludes third-party pull requests. Report sensitive issues
[privately](SECURITY.md#private-reporting).

This modified distribution is provided under the [GNU GPL version 3](LICENSE)
without warranty. See [NOTICE.md](NOTICE.md) for the original credits,
modification date and redistribution requirements.

Auto Connect applies at daemon startup and session initialization. Reconnect controls subsequent recovery decisions on the current tunnel.
