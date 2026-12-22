# Contributing to ops-kit

Thanks for helping. Small, focused pull requests are easiest to review.

## Before you open a pull request

- Use Go `1.26.12` or newer and run `make check` (a `gofmt` check, `go vet ./...` and `go test -race ./...`; CI adds `-count=1`). It must pass. While you work, `make check-fast` is quicker: no race detector, and `-short` skips the slow tests.
- `make check` needs `make`. The `-race` flag needs cgo, so it also needs a C compiler on your `PATH`: the Xcode command-line tools on macOS, `gcc` on Linux, and `gcc` on Windows (for example MinGW-w64 from MSYS2, or `scoop install gcc make`). Without `make` or a compiler you can run the three steps by hand (`gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`), but the race run is part of the check, so CI will still run it.
- If your change touches `go.mod` or `go.sum` (a new, removed or upgraded module), regenerate the notices file and commit it with the change: `go run ./internal/noticegen -o THIRD_PARTY_NOTICES`. `go test ./internal/noticegen` fails when the file is out of date.
- Read the invariants in [AGENTS.md](AGENTS.md) and the [Review Charter](docs/north-star/review-charter.md). Every change is reviewed against them: no Bash in runtime hot paths, no committed symlinks, no plaintext secrets written to config files, no personal data, and the rule and skill size budgets.
- Add or update tests with the change. Update the README or an ADR in [docs/adr](docs/adr/) when behaviour or a decision changes.
- Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a pull request.

## Install the git gate

The repository checks staged files and commit messages with its own gate. Build the binary, put it on your `PATH`, then run this once in your clone:

```bash
go build -o opskit ./cmd/opskit    # then move `opskit` onto your PATH
opskit git-gate install            # writes .githooks and sets core.hooksPath
```

The gate rejects credentials, personal home paths, private IP addresses, email addresses that are not placeholders, and AI attribution trailers in commit messages.

## No personal data in commits

- Commit with your GitHub noreply address (`<id>+<username>@users.noreply.github.com`; GitHub: Settings, Emails, "Keep my email addresses private" and "Block command line pushes that expose my email"). Check `git config user.email` before your first commit.
- Keep real names, machine names, home directories, internal hostnames, IP addresses and tokens out of code, tests, docs and commit messages. Use placeholders such as `example.invalid` or `198.51.100.7`.

## Pull requests

- One topic per pull request, with a description of what changed and why.
- Describe how you tested it, and name the platforms (macOS, Linux, Windows) you ran it on.
- Expect review against the charter; changes that add shims, duplication or per-harness special cases are sent back.
