# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-08

### Added

- Bulk URL scanning from a file (`--file urls.txt`) or standard input (`--file -` or positional `-`), ignoring blank lines and `#` comments.
- Compact one-line summary output via `--quiet` (`<url> <grade> <score>/100`).
- Standard `NO_COLOR` environment variable support alongside `--no-color`.
- Unit and CLI tests covering `--file`, stdin, `--quiet`, and `NO_COLOR`.
- Example URL list (`examples/urls.txt`) and scheduled GitHub Actions workflow (`examples/github-action.yml`).
- Project documentation: `CHANGELOG.md`, `CONTRIBUTING.md`, and GitHub issue templates.

## [0.1.0] - 2026-12-08

### Added

- Initial release of `headerscan`: zero-dependency Go CLI to audit HTTP security headers, redirect chains, cookie flags, and information-leak headers.
- Scoring from `0` to `100` (`A+` through `F`), `--min-grade` CI gating, `--json` output, and `--timeout` control.

[0.2.0]: https://github.com/rfc1180/headerscan/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rfc1180/headerscan/releases/tag/v0.1.0
