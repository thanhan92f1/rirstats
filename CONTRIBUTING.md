# Contributing

Thanks for your interest in rirstats. Bug reports, format quirks found in real files and
pull requests are welcome.

## Reporting a parsing problem

If a registry file does not parse as expected, open an issue with the registry name,
the file date and the offending line(s). A few lines are enough; please do not attach
whole files.

## Development setup

```sh
python -m venv .venv
. .venv/bin/activate          # .venv\Scripts\activate on Windows
pip install -e ".[dev]"
pytest
ruff check .
mypy
```

## Guidelines

- The package must keep working with the Python standard library only (3.10+).
- Only the `fetch` command may use the network. Tests must never touch the network;
  use the fake opener in `tests/test_fetch.py`.
- Test fixtures are synthetic. Use documentation resources only: IPv4 from RFC 5737
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), IPv6 from RFC 3849 (2001:db8::/32)
  and AS numbers from RFC 5398 (64496-64511, 65536-65551). Do not commit real registry
  files.
- Add tests for every behaviour change, keep `ruff check` and `mypy --strict` clean, and
  add an entry under an "Unreleased" heading in `CHANGELOG.md`.
- Keep pull requests focused; one topic per pull request.
