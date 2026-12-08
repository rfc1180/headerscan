# headerscan

[![CI](https://github.com/rfc1180/headerscan/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/headerscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Go CLI to audit HTTP security headers, redirect chains (`http://` → `https://`), cookie flags (`Secure`, `HttpOnly`, `SameSite`), and information-leak headers (`Server`, `X-Powered-By`) — a fast terminal alternative to securityheaders.com.

## Checks

- **HTTPS & Redirects** — verifies final HTTPS transport and tracks redirect hops
- **Strict-Transport-Security** — checks `max-age >= 31536000` and `includeSubDomains`
- **Content-Security-Policy** — flags missing policies or `'unsafe-inline'` / `'unsafe-eval'`
- **X-Content-Type-Options** — expects `nosniff`
- **Clickjacking Protection** — `X-Frame-Options` (`DENY` / `SAMEORIGIN`) or CSP `frame-ancestors`
- **Referrer-Policy** — verifies strong referrer policies
- **Permissions-Policy** — checks feature restriction headers
- **Cross-Origin-Opener-Policy** — checks `same-origin` / `same-origin-allow-popups`
- **Set-Cookie Flags** — audits `Secure`, `HttpOnly`, and `SameSite` on returned cookies
- **Information Leakage** — flags `X-Powered-By`, `X-AspNet*`, and versioned `Server` headers

Scores each URL from `0` to `100` (`A+` through `F`) with concise fix hints.

## Install

### Homebrew

```sh
brew install rfc1180/tap/headerscan
```

### Go

```sh
go install github.com/rfc1180/headerscan@latest
```

### Prebuilt binaries

Download macOS / Linux tarballs from [Releases](https://github.com/rfc1180/headerscan/releases).

## Usage

```sh
headerscan https://example.com
headerscan http://example.com https://api.example.com --min-grade B
headerscan --file examples/urls.txt --quiet
cat examples/urls.txt | headerscan - --min-grade B --quiet
headerscan https://example.com --json
```

Lines starting with `#` and blank lines are ignored when reading from `--file` or stdin (`-`). See [`examples/`](examples/) for a sample URL list and scheduled GitHub Actions workflow.

### Example output

```text
https://example.com  [B 80/100]  HTTP 200
  ✓ HTTPS & Redirects          15/15  Direct HTTPS
  ✓ Strict-Transport-Security  15/15  Strong HSTS policy (max-age=31536000; includeSubDomains)
  ! Content-Security-Policy    12/20  Allows 'unsafe-inline'
      Fix: Replace unsafe directives with nonces or hashes
  ✓ X-Content-Type-Options     10/10  nosniff enabled
  ✓ Clickjacking Protection    10/10  Protected via X-Frame-Options (DENY)
  ✓ Referrer-Policy            10/10  Strong referrer policy (strict-origin-when-cross-origin)
  ! Permissions-Policy          0/5   Header missing
      Fix: Set Permissions-Policy to restrict camera, microphone, geolocation
  ! Cross-Origin-Opener-Policy  0/5   Header missing
      Fix: Set Cross-Origin-Opener-Policy: same-origin
  · Set-Cookie Flags            5/5   No cookies set
  ! Information Leakage         0/5   Exposes server/runtime details: Server: nginx/1.24.0
      Fix: Remove X-Powered-By and hide version numbers in Server
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--file` | `""` | Read target URLs from a file (one per line; `-` for stdin) |
| `--quiet` | `false` | Print compact one-line summary (`<url> <grade> <score>/100`) |
| `--min-grade` | `""` | Minimum passing grade (`A+`, `A`, `B`, `C`, `D`, `F`); exits `1` if below |
| `--timeout` | `10s` | Per-URL HTTP request timeout |
| `--json` | `false` | Emit structured JSON output |
| `--no-color` | `false` | Disable ANSI colors (also honors standard `NO_COLOR` env var) |
| `--version` | `false` | Print version and exit |

Exit codes: `0` pass, `1` request error or grade below `--min-grade`, `2` invalid usage.

## Related

- [certwatch](https://github.com/rfc1180/certwatch) — TLS certificate expiry and chain monitor
- [httpprobe](https://github.com/rfc1180/httpprobe) — HTTP endpoint latency and timing probe

## License

MIT © 2026 rfc1180
