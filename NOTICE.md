# Origin, modifications and distribution

pVPNex is based on [YourDoritos/pVPN](https://github.com/YourDoritos/pVPN),
starting at commit [`5682e01986ed1461acf51466107d62961a03c378`](https://github.com/YourDoritos/pVPN/commit/5682e01986ed1461acf51466107d62961a03c378).
Credit for the original program belongs to YourDoritos and the original
contributors. Existing copyright and license notices remain in effect.
This independently maintained edition has no affiliation with Proton or
endorsement from the original project.

**Modified release 1.0.0-beta1, 2026-12-26.**
This edition uses the standalone Go module `pvpnex`, separate system paths
and an independent release history. Changes cover VPN connectivity, DNS,
routing, firewall policy, boot recovery, local access, account management,
the terminal interface and installation tools. See the
[beta1 summary](README.md#fixes-through-100-beta1) for an overview.

The complete GNU General Public License version 3 is in [LICENSE](LICENSE).
The original packaging identifies the upstream work as GPL-3.0-or-later.
This combined distribution uses GPL version 3 without warranty. Earlier
permissions from the original authors remain available for their work.
Nothing in the contribution policy limits rights under the license.

Third-party components retain their own notices and licenses. The source
dependency versions and checksums are in go.mod and go.sum. Binary builds
include a generated THIRD_PARTY_NOTICES.txt with dependency license texts.
When redistributing binaries, provide the matching complete corresponding
source, including required dependency sources, build and installation
scripts and applicable notices, under GPL section 6. A checksum or a list
of module names alone does not provide those sources.
