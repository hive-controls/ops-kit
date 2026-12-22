EXEEXT  := $(shell go env GOEXE)
BINARY  := opskit$(EXEEXT)
BINDIR  ?= $(HOME)/.local/bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

# Go's test cache reuses a package's last result while its code, and the files inside the module
# and the environment variables its tests read, are unchanged. CI always passes -count=1 and never
# uses -short. The packages in UNCACHED_PKGS always run again (-count=1), for one of three reasons:
#   - its result depends on something the cache does not see: noticegen runs `go list` over the
#     whole build, which changes with any package's imports;
#   - its tests change directory into a new temporary folder, whose name is part of the cache key,
#     so the cache never matches: cmd/opskit, policy, repos, syncer;
#   - its tests touch tens of thousands of paths outside the module (temporary folders, PATH
#     lookups for git), and checking each of them on a cache lookup takes longer than running the
#     tests, on Windows by minutes: adopt, approvals, cockpit, daemon, doctor, fleet, gitgate,
#     hookrt, mcp.
UNCACHED_PKGS := $(addprefix github.com/hive-controls/ops-kit/,internal/noticegen \
	cmd/opskit internal/policy internal/repos internal/syncer \
	internal/adopt internal/approvals internal/cockpit internal/daemon internal/doctor \
	internal/fleet internal/gitgate internal/hookrt internal/mcp)
CACHED_PKGS    = $(filter-out $(UNCACHED_PKGS),$(shell go list ./...))

.PHONY: build install test test-race test-fast vet fmt-check check check-fast snapshot

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/opskit

install:
	mkdir -p "$(BINDIR)"
	tmp="$(BINDIR)/$(BINARY).tmp.$$$$"; \
	if CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o "$$tmp" ./cmd/opskit && chmod 0755 "$$tmp" && mv -f "$$tmp" "$(BINDIR)/$(BINARY)"; then \
		"$(BINDIR)/$(BINARY)" daemon restart --if-installed || { echo "installed $(BINDIR)/$(BINARY), but the daemon restart failed: the daemon is NOT running (see above)" >&2; exit 1; }; \
	else \
		rm -f "$$tmp"; \
		exit 1; \
	fi

test:
	go test $(CACHED_PKGS)
	go test -count=1 $(UNCACHED_PKGS)

test-race:
	go test -race $(CACHED_PKGS)
	go test -race -count=1 $(UNCACHED_PKGS)

# The fast tier, for iterating: no race detector, and -short skips the slow tests (each says
# what it covers). Run `make check` once before pushing.
test-fast:
	go test -short $(CACHED_PKGS)
	go test -short -count=1 $(UNCACHED_PKGS)

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "not formatted; run: gofmt -w ."; gofmt -l .; exit 1; }

check: fmt-check vet test-race

check-fast: fmt-check vet test-fast

snapshot:
	goreleaser release --snapshot --clean
