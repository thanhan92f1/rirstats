# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/rirstats/security/advisories/new)
rather than in a public issue. Include the version, the command you ran and, if
relevant, a minimal input file that triggers the problem.

You can expect an acknowledgement within a week. Once a fix is released the advisory
will be published with credit to the reporter, unless you prefer otherwise.

## Scope notes

- rirstats parses files downloaded from the internet. Inputs are treated as untrusted
  text; problems such as crashes, excessive memory use or wrong output on crafted files
  are in scope.
- `fetch` only follows `http`/`https` URLs, verifies the published MD5 when available
  and replaces cached files atomically. MD5 detects corruption and incomplete mirror
  updates; it is not a cryptographic authenticity check. Prefer HTTPS mirrors.
- Firewall output (nftables, ipset, BIRD) is generated from registry data. Review lists
  before loading them into production filters.
