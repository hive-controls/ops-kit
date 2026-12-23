# ops-kit (`opskit`) Engineering Guide

- **North Star & Product Intent:**
  `ops-kit` is the minimal, vendor-neutral agent-operations kernel across macOS, Linux, and Windows. Every design choice must pull toward six principles:
  1. **Universal Harness Plane — No Silos:** Author rules, skills, MCPs, and hooks once canonically and project cleanly to *every* harness. Never fragment repos with per-harness allowlists or opt-outs; solve scale through canonical pointers and universally small targets (e.g., `<= 32 KiB` repo instructions across all runtimes).
  2. **Minimal Kernel, Clean Scope:** Keep `ops-kit` universal. Personal topology and private packs belong in overlays; repo specifics in `.opskit/`; domain apps in external repos/MCPs.
  3. **Integrated by Design:** Solve problems at the right abstraction boundary with a single source of truth — delete or unify rather than shim, bolt on flags, or duplicate across adapters.
  4. **Mechanical Enforcement & Honest State:** Enforce security and hygiene at deterministic boundaries (Go AST, staged-blob `git-gate`, zero-shell MCP proxy, secret refs), never prompt prose; report honest mechanism state (`absent | present-inert | armed | live`).
  5. **Local-First & Token-Disciplined:** Stay instant and 100% functional offline (optional Cockpit pairing), keeping always-on context aggressively bounded in every session.
  6. **Adopters First:** Some adopters are not developers. Install is one step, and managing a setup is possible from a visible UI; the fine-grained commands stay underneath.
- **Architecture, Vision & Review Charter:** See [Review Charter](docs/north-star/review-charter.md), [Architecture & Invariants](docs/north-star/architecture.md), and [ADRs](docs/adr/) ([ADR-0001](docs/adr/0001-v1-foundation-decisions.md)–[ADR-0006](docs/adr/0006-agents-as-pack-content.md); [ADR-0007](docs/adr/0007-cockpit-v2-control-plane.md), Accepted; [ADR-0008](docs/adr/0008-remote-approval-queue.md), Proposed; [ADR-0011](docs/adr/0011-cockpit-passkey-sign-in.md), Proposed; [ADR-0013](docs/adr/0013-public-repo-state-check.md), Proposed). Every PR and code-review agent MUST evaluate changes against [docs/north-star/review-charter.md](docs/north-star/review-charter.md).
- **Sibling repository:** [ops-cockpit](https://github.com/hive-controls/ops-cockpit) is the optional server and web app that implement the wire contract in `cockpitapi/`. It pins this module, so a contract change is released here first. `opskit` works fully without it.
- **Stack:** Go `1.26.12`, single static binary (`./cmd/opskit`), stdlib `os.Args` + `flag.FlagSet` dispatch, embedded JSON Schemas (`schema/`).
- **Non-Negotiable Invariants:**
  1. Zero Bash in runtime hot paths; zero committed git symlinks across repos.
  2. Never write plaintext secret values into harness config files on disk (`equip.yaml` stores references only).
  3. Preserve user comments and foreign keys in shared configs (`hujson` for JSONC, `yaml.v3` Node for YAML, content-owned section patching for TOML, key-scoped merge for JSON) backed by CAS + `0600` backups.
  4. Zero PII, personal paths, private IPv4s, or credentials anywhere in the repo (`internal/denylist` CI gate).
  5. Core rules `<= 1,500` est. tokens / `<= 5,500` bytes; core skill metadata `<= 600` est. tokens / `<= 2,200` bytes (`internal/budget` CI gate).
- **Verification:** `make check` (`gofmt` check + `go vet ./...` + `go test -race -count=1 ./...`) must pass before pushing. `make check-fast` is the same without the race detector and with `-short`, which skips the slow tests.
- **Testing & CI:** A flaky test is a defect: find its cause and fix it; never answer one with a longer timeout, a retry or a skip. Tests must not depend on which shell is first on PATH, or on chance (no random data in an assertion). Iterate with `make check-fast`; run `make check` once before pushing, and group small related changes into one pull request: every push starts a full CI run. Native Windows tests run on `main` and on a pull request with the `cross-os` label (add it when a change touches OS-specific behaviour: paths, links, file locks, shells, services); native macOS tests run on `main`.
