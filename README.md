# rirstats

`rirstats` downloads, parses and queries the "delegated-extended" statistics files that
the five Regional Internet Registries publish every day:
[AFRINIC](https://www.afrinic.net/), [APNIC](https://www.apnic.net/),
[ARIN](https://www.arin.net/), [LACNIC](https://www.lacnic.net/) and
[RIPE NCC](https://www.ripe.net/).

Those files list every IPv4 block, IPv6 prefix and AS number range each registry has
delegated, with the country it is registered to, the date, the status and an opaque-id
that ties all resources of one holder together. `rirstats` turns them into answers:

* which prefixes or ASNs are registered to a country, aggregated, ready for a firewall
  or router (plain CIDR, nftables set, `ipset restore`, BIRD prefix set);
* which registry, country and holder an IP address or ASN belongs to;
* everything held under one opaque-id;
* counts and address space per registry or country (IPv4 in /24s, IPv6 in /32s);
* what changed between two snapshots: new delegations, returns, transfers.

It is a single Python package with no dependencies beyond the standard library.
Only the `fetch` command touches the network; every other command works on local files.

## Install

Python 3.10 or newer.

```sh
pip install "rirstats @ https://github.com/thanhan92f1/rirstats/releases/download/v0.1.0/rirstats-0.1.0-py3-none-any.whl"
```

Or download `rirstats.pyz` from the [releases page](https://github.com/thanhan92f1/rirstats/releases)
and run it directly: `python3 rirstats.pyz --help`. Each release has a `SHA256SUMS` file.
The package is not published on PyPI.

From a checkout: `pip install .`

## Usage

### Download the data

```sh
rirstats fetch                 # all five registries
rirstats fetch apnic ripe      # just these
```

Files go to `$RIRSTATS_CACHE`, or `~/.cache/rirstats` (`%LOCALAPPDATA%\rirstats\cache`
on Windows); `--cache-dir` overrides it. Downloads are conditional
(`If-Modified-Since`), so running `fetch` from cron costs little when nothing changed.
When the registry publishes a `.md5` file next to the data, the download is checked
against it; a mismatch leaves the previous copy in place. A file is only replaced
after it has been fully downloaded and looks like a statistics file. Use
`--url REGISTRY=URL` to use a different mirror and `--no-md5` to skip the check.

Every query command reads the cache by default. Use `-d PATH` (repeatable) to read
specific files or directories instead, for example an archived snapshot. Files ending
in `.gz` or `.bz2` are decompressed on the fly.

### Prefixes and ASNs of a country

```console
$ rirstats country VN --type ipv6 --aggregate
2001:db8::/35

$ rirstats country VN --type ipv4
prefix          registry  cc  status     date        opaque_id
192.0.2.0/26    apnic     VN  allocated  2010-01-05  A9100001
192.0.2.64/26   apnic     VN  allocated  2012-07-20  A9100001
192.0.2.128/26  apnic     VN  assigned   2015-03-10  A9100002
192.0.2.192/27  apnic     VN  assigned   2015-03-10  A9100002

$ rirstats country VN --type asn --aggregate
AS64496-AS64501
```

IPv4 records are given as a start address and an address count that need not be a
power of two (a count of 96 is a /26 plus a /27); `rirstats` splits each one into the
minimal list of CIDR blocks. `--aggregate` then merges adjacent and overlapping blocks
across records. Several countries can be given at once: `rirstats country VN,LA,KH`.

By default only `allocated` and `assigned` resources are listed; `--status` changes
that (`--status reserved`, `--status all`). `--registry apnic,ripe` limits the
registries.

### Firewall and router formats

`-f/--format` takes `text`, `csv`, `json`, `plain`, `nft`, `ipset` or `bird`. The last
three are always aggregated. `--set-name` sets the name (default `rirstats_<cc>_<v4|v6>`).

```console
$ rirstats country VN -f nft
set rirstats_vn_v4 {
	type ipv4_addr
	flags interval
	elements = {
		192.0.2.0/25,
		192.0.2.128/26,
		192.0.2.192/27,
	}
}

$ rirstats country VN --type ipv6 -f ipset | sudo ipset restore
$ rirstats country VN -f bird --set-name vn_v4 > /etc/bird/vn_v4.conf
$ rirstats country VN --type asn -f bird --set-name vn_asns
define vn_asns = [
  64496..64501
];
```

The nftables output is a set definition to place inside a `table` block (or include
from one). The ipset output creates a `hash:net` set; IPv4 and IPv6 need separate sets.

### Who holds this address or ASN?

```console
$ rirstats lookup 192.0.2.200 AS64499
192.0.2.200
  registry   apnic
  cc         VN
  type       ipv4
  block      192.0.2.128/26,192.0.2.192/27 (start 192.0.2.128, 96 addresses)
  status     assigned
  date       2015-03-10
  opaque-id  A9100002
  source     delegated-apnic-extended-latest:12

AS64499
  registry   apnic
  ...
```

Queries may be IPv4 or IPv6 addresses, prefixes (the network address is looked up) or
AS numbers (`AS64496`, `64496` or asdot `1.10`). Available and reserved space is
reported too. The exit status is 1 if any query was not found.

### Everything held by one organisation

```console
$ rirstats org A9100001
type  resource         registry  cc  status     date
asn   AS64496-AS64499  apnic     VN  allocated  2010-01-05
ipv4  192.0.2.0/26     apnic     VN  allocated  2010-01-05
ipv4  192.0.2.64/26    apnic     VN  allocated  2012-07-20
ipv6  2001:db8::/36    apnic     VN  allocated  2011-08-08

4 records: 128 IPv4 addresses (0.5 x /24), 0.0625 x IPv6 /32, 4 ASNs

$ rirstats org A9100001 -f plain --aggregate
AS64496-AS64499
192.0.2.0/25
2001:db8::/36
```

Opaque-ids are assigned by each registry and only mean something within it; they are
compared case-insensitively.

### Statistics

```console
$ rirstats stats
registry  ipv4_records  ipv4_addresses  ipv4_slash24  ipv6_records  ipv6_slash32  asn_records  asn_count
apnic                4             256           1.0             2         0.125            2          6
arin                 1             128           0.5             1          0.25            1          2
ripencc              2             256           1.0             1           0.5            1          8
TOTAL                7             640           2.5             4         0.875            4         16

$ rirstats stats --by country --sort ipv4 --top 20
$ rirstats stats --cc VN,TH --by country -f csv
```

`ipv6_slash32` counts IPv6 space in /32 equivalents: a /29 is 8, a /48 is 1/65536.

### Changes between snapshots

Keep old copies of the files (they are also archived by every registry) and compare:

```console
$ rirstats diff old/ new/
- returned    asn  AS64500-AS64501  apnic VN assigned A9100002
~ transferred asn  AS64510-AS64511  registry arin -> ripencc, cc US -> GB, opaque-id f00dcafe01 -> ripe-org-0003, date 2005-01-01 -> 2026-12-10
+ delegated   asn  AS65544-AS65547  ripencc NL assigned 2026-12-18 ripe-org-0002
~ transferred ipv4 192.0.2.224/27  cc JP -> VN, opaque-id A9100003 -> A9100002, date 2016-01-01 -> 2026-12-05
+ delegated   ipv4 203.0.113.0/25  apnic VN assigned 2026-12-15 A9100004
* changed     ipv6 2001:db8:8000::/33  status allocated -> assigned
summary: 2 delegated, 1 returned, 2 transferred, 1 changed
```

Only delegated (allocated/assigned) records are compared, matched on resource type and
start across all registries, so a block moving between registries shows up as one
transfer. Kinds: `delegated` (new), `returned` (gone, or back to available/reserved),
`transferred` (registry, country or opaque-id changed) and `changed` (size, date or
allocated/assigned status changed). Filter with `--kind`, `--cc`, `--type` and
`--registry`; `-f csv` and `-f json` give machine-readable output.

### Exit status

0 on success, 1 when a query matched nothing (like `grep`), 2 on errors (missing data,
bad arguments, download or checksum failures).

## Data source and terms

The data comes from the RIRs' public statistics, published on their FTP/HTTPS servers:

| Registry | URL used by `rirstats fetch` |
|---|---|
| AFRINIC | `https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest` |
| APNIC | `https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest` |
| ARIN | `https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest` |
| LACNIC | `https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest` |
| RIPE NCC | `https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest` |

The format is documented by the registries (for example APNIC's and RIPE NCC's
descriptions of the "RIR statistics exchange format"). Each registry publishes these
files openly, but the data remains theirs and is subject to their terms of use: please
read and follow the terms of each registry whose data you use, credit the source when
you redistribute results, and do not fetch more often than needed (the files change
once a day).

This repository contains no registry data. The test fixtures are synthetic files in the
same format that use only documentation resources (RFC 5737 IPv4, RFC 3849 IPv6 and
RFC 5398 AS numbers).

## Limitations

* **Country means registration country, not location.** The `cc` field is the country
  the holder registered with the RIR. Addresses may be used anywhere in the world, and
  large networks often announce space far from that country. Use a geolocation database
  if you need location; do not treat `country` lists as precise geo-blocking.
* **Transfers.** Files show the current holder only. `diff` infers transfers by
  comparing snapshots: when a block is split or merged as part of a transfer, the pieces
  appear as a size change plus new delegations rather than as one transfer. Registry
  transfer logs (published separately by the RIRs) are authoritative.
* **Delegation, not routing.** A delegated block may not be announced in BGP, and an
  announced block may be sub-assigned to someone else. Opaque-ids identify the RIR
  member, not end users.
* Registries publish at different times of day, so the five files are rarely from the
  same moment. Inter-RIR transfers can briefly appear in two files or in none.
* Every command loads the selected files fully into memory; all five registries
  together take a few hundred MB of RAM. Limit with `--registry` or `-d` if needed.

## Development

```sh
pip install -e ".[dev]"
pytest
ruff check .
mypy
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the [MIT licence](LICENSE).
