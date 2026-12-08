# Contributing to headerscan

Thank you for your interest in contributing to `headerscan`!

## Development Setup

`headerscan` uses only the Go standard library (zero third-party dependencies).

```sh
git clone https://github.com/rfc1180/headerscan.git
cd headerscan
go vet ./...
go test -v -race ./...
```

## Guidelines

- **Keep it zero-dependency**: stick to the Go standard library unless there is a compelling reason discussed in an issue first.
- **Write tests**: add `httptest`-based unit or CLI tests for new checks, flags, or bug fixes, and verify `go test -v -race ./...` passes.
- **Follow Go conventions**: run `gofmt` and `go vet ./...` before opening a pull request.
- **Keep PRs focused**: prefer small, atomic commits with clear conventional commit messages (`feat:`, `fix:`, `test:`, `docs:`).

## Reporting Bugs & Requesting Features

Please use the [GitHub issue templates](https://github.com/rfc1180/headerscan/issues/new/choose) and include reproduction steps, expected vs. actual output, and your `headerscan --version`.
