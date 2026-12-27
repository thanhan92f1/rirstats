# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-28

### Added

- Parser for the RIR "delegated" and "delegated-extended" statistics format: version
  line, summary lines, resource records with opaque-id and extension fields; `.gz` and
  `.bz2` input; malformed lines reported with file and line number, or fatal with
  `--strict`.
- Minimal CIDR splitting of IPv4 `start + count` records, IPv6 `start/prefixlen`, ASN
  ranges, and aggregation of prefixes and ASN ranges.
- `fetch`: conditional download (`If-Modified-Since`) of the five registries' latest
  files into a cache directory, verification against published `.md5` files, atomic
  replacement, `--url` mirror overrides.
- `country`: prefixes or ASNs registered to one or more countries, with status and
  registry filters and `--aggregate`.
- `lookup`: registry, country, status, date and opaque-id for IP addresses, prefixes
  and AS numbers.
- `org`: every resource sharing an opaque-id, with a size summary.
- `stats`: record counts and address space per registry or country (IPv4 /24 and IPv6
  /32 equivalents).
- `diff`: delegations, returns, transfers (including inter-RIR) and other changes
  between two snapshots.
- Output as text, CSV and JSON, plus plain CIDR lists, nftables sets, `ipset restore`
  input and BIRD prefix/int sets.
- Wheel, sdist and single-file zipapp release artefacts with SHA256SUMS.

[0.1.0]: https://github.com/thanhan92f1/rirstats/releases/tag/v0.1.0
