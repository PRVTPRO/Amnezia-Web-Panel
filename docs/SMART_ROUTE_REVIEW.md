# Shared Smart Route review

The panel starts a background task automatically. No extra unit files,
installation paths or server lists are required on the panel host. Each pass
uses the panel's current inventory, SSH trust settings and jump hosts. It
selects installed, enabled Smart Route plugins even without a split instance.
Disabled and uninstalled plugins are skipped.

## Installation and upgrades

After startup the first check runs after 90 seconds. Subsequent checks run
every 15 minutes. Aggregator version 4 replaces version 3 even when the
old renderer already contains the review marker. A missing marker also
triggers migration. Both paths use backup and compilation checks. Foreign
updaters are refused. A new installation receives the current validated
supplement when available. Inventory and policy changes trigger another
publication. If only some nodes fail, the next pass retries those nodes.
The same approval list in the same daily window reuses its validation
result. Changing an SSH address, port or login triggers a new publication
even when the panel identifier stays the same.

The panel checks approved assignments once per daily window starting at
22:00 UTC. Host aggregation remains scheduled at 23:00 UTC. Publishing
does not apply routes. During a build the host ignores missing, malformed,
future or expired supplemental data. Local forced exits still win. A
rejected assignment may independently be covered by another source.

## State and approvals

The default private directory is `DATA_FILE` with `.smartroute` appended.
Set `SMARTR_REVIEW_DIR` to use another writable persistent directory.
Keep this directory private and outside the public web root. For containers,
mount the directory or its parent to preserve decisions across replacement.

The first active installation initializes `policy.json` as `[]`. No private
prefixes are bundled. Ordinary Smart Route sources continue to supply the
base. Discovery checks up to eight global IPv4 /24s per daily window starting
at 00:30 UTC. It excludes overlaps with merged and forced lists on responding
hosts. GeoLite2 is conditionally downloaded once per panel. RIPE registry,
routing and authorization checks use public network identifiers. No client
traffic is inspected.

Inspect `report.json` for pending candidates. Check physical location
independently. To approve a candidate, atomically add its `row` to the JSON
array in `policy.json`: `[canonical IPv4 /24, numeric origin ASN, RIPE
organization ID]`. Use at most 16 distinct prefixes. Remove a row to revoke
approval. Discovery does not edit this file. `state.json` records decisions;
`verified.json` contains the last successful timestamps of accepted rows.
Temporary source failures may reuse a previous success for less than 36
hours. A rejection clears that approval's cached verification immediately.

Use one scheduler per inventory. If migrating an experimental external
worker, stop its timers first and point the panel at its approved policy
directory. A panel-only rollback stops new publications; to withdraw the
supplement before rollback, publish an empty policy and allow a successful
host rebuild and application. Expiration is evaluated at build time.

## Data sources and credits

Smart Route combines these address-database projects and registries. The
same list is exposed in the panel under Smart Route plugin parameters:

| Project | Data used |
| --- | --- |
| [RIPE NCC](https://www.ripe.net/) | delegated stats, RIPEstat country list, RDAP |
| [ipdeny.com](https://www.ipdeny.com/) | aggregated RU IPv4 zones |
| [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks) | RU IPv4 list |
| [herrbischoff/country-ip-blocks](https://github.com/herrbischoff/country-ip-blocks) | legacy fallback RU IPv4/IPv6 lists |
| [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | DB-IP and GeoLite2 country CSV lists |
| [hydraponique/countrydb](https://github.com/hydraponique/countrydb) | RU IPv4 lists |
| [kyoresuas/ru-direct](https://github.com/kyoresuas/ru-direct) | full, standard and lite IPv4 lists |
| [tolkonepiu/ru-ipranges](https://github.com/tolkonepiu/ru-ipranges) | merged IPv4 list |
| [Davoyan/mihomo-rule-sets](https://github.com/Davoyan/mihomo-rule-sets) | RU and BY IPv4 list |
| [hydraponique/roscomvpn-geoip](https://github.com/hydraponique/roscomvpn-geoip) | direct RU and BY list |
| [bgp.tools](https://bgp.tools/) | BGP announcements of curated RU ASNs |

The Davoyan and RosComVPN lists are optional sources (`required: false`):
a fetch or parse failure falls back to the source's last known good snapshot
or skips it, and the nightly build still finishes from the remaining sources.
Both files mix IPv4 and IPv6; IPv6 lines are skipped by the
`cidr-lines-mixed` parser while malformed non-CIDR lines reject only that
source.

## Plugin history

- **v11 / aggregator 5 (2027-01-02):** added Davoyan/mihomo-rule-sets and
  hydraponique/roscomvpn-geoip direct lists (RU and BY, optional), mixed
  IPv4/IPv6 parser, plugin parameters in the panel (versions, data sources,
  change history).
- **v10 / aggregator 4 (2026-12-26):** shared verified `/24` list, host
  version probe, resilient `status.json` and card version display.
- **v9 / aggregator 3 (2026-11-30):** nightly aggregator with curated ASNs,
  per-source LKG snapshots and the 95% coverage guard.
