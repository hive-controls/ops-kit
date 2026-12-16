# Go Pack Conventions

- Prefer stdlib and explicit error returns (`fmt.Errorf("...: %w", err)`); never ignore returned errors silently except explicit cleanup defers where safe.
- Keep `CGO_ENABLED=0` static portability intact; guard OS-specific assumptions (`runtime.GOOS != "windows"` for POSIX permission bits).
- Propagate `context.Context` into I/O, subprocesses, and HTTP calls with bounded timeouts.
- Run `go vet ./...` and `go test -race -count=1 ./...` after edits; keep functions cohesive and avoid package import cycles.
