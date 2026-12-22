EXEEXT  := $(shell go env GOEXE)
BINARY  := opskit$(EXEEXT)
BINDIR  ?= $(HOME)/.local/bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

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
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

# The fast tier, for iterating: no race detector, and -short skips the slow tests (each says
# what it covers). Run `make check` once before pushing.
test-fast:
	go test -short -count=1 ./...

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "not formatted; run: gofmt -w ."; gofmt -l .; exit 1; }

check: fmt-check vet test-race

check-fast: fmt-check vet test-fast

snapshot:
	goreleaser release --snapshot --clean
