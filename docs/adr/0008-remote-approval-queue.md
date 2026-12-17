# ADR-0008: Remote Approval Queue — Passkey-Verified, Daemon-Originated Single-Use Overrides

- **Status:** Proposed
- **Date:** 2026-12-14
- **Decided 2026-12-16 (`not-understood`):** [ADR-0009](0009-policy-floor-shell-analysis.md) deletes `unparsed-shell` and `indirect-shell-exec` and replaces them with `not-understood`; the maintainers decided it MAY be approved remotely, with the full text shown, on the terms of Decision 9.1a; `analysis-budget` is never approvable. Decision 9, Decision 3.3, Decision 6, the negative controls N6 and N18, the residual-risk section and the Non-Goals are adjusted to match.
- **Note 2026-12-17 (`not-understood` is not built):** the [amendment to ADR-0009](0009-policy-floor-shell-analysis.md#amendment-2026-12-17-step-4-outcome) dropped the walk that would have produced `not-understood`, so `unparsed-shell` and `indirect-shell-exec` are not deleted. Where this ADR says they are, read that they stay and are never remotely approvable. Whether the terms of Decision 9.1a carry over to them is open, and is decided before this ADR is accepted.
- **Scope:** Threat model and security contract for approving a locally blocked agent action from a browser or phone through the optional Cockpit companion server: daemon-originated pending requests, WebAuthn (passkey) assertions verified by the local daemon against a TTY-enrolled public key, signed override tokens re-verified at consume time, the per-machine opt-in and rule allowlist, trust-material placement, CLI verbs, `opskit doctor` mechanism states, negative-control tests, and the mapping of all prerequisites onto the hardening steps **1a / 1b / 1c** and Cockpit delivery **step 7**. Server architecture (hosting, session auth, token tiers, route table, SPA) is owned by [ADR-0007](0007-cockpit-v2-control-plane.md) (`docs/adr/0007-cockpit-v2-control-plane.md`).
- **Relation to ADR-0005 Decision 4.2:** this is the dedicated security ADR that 4.2 called for, **scoped to single-use approvals only**. Remote rollout *execution* (`upgrade`, `fleet update`) remains deferred and unchanged (see [Amends / Relates](#amends--relates)).

---

## Context

`ops-kit` blocks dangerous agent actions mechanically in `internal/policy` (`policy.Evaluate`, `internal/policy/policy.go`). A human grants a one-shot exception with `opskit override` from an interactive terminal (`runOverrideWithDeps`, `cmd/opskit/hook.go`). The Cockpit programme (ADR-0007; the approval-queue topic in `docs/north-star/cockpit-v2-plan.md` and `docs/north-star/roadmap.md`) wants the same exception granted remotely from a browser or phone. That is the only path by which something *off* the workstation can turn a local `deny` into `allow`, which makes it the most sensitive feature in the programme.

### Verified Current State (read from code and throwaway tests, 2026-12-14)

| # | Fact | Evidence |
|---|---|---|
| F1 | Override tokens are **unsigned** JSON files `override.<hex>.json` (`0600`) in `~/.opskit/`; any regular, unexpired file with matching `rule_id` + `action_digest` is honoured. | `internal/policy/override.go` (`OverrideToken`, `consumeOverrideAt`) |
| F2 | `ActionDigest = sha256(rule_id ‖ 0x00 ‖ action_key ‖ 0x00 ‖ lower(abs(scope_root)))`. | `override.go` `ActionDigest` |
| F3 | Minting checks for a stdin TTY and no known agent executable in the ancestry, plus `--reason`; it never reads a keystroke, and `--ttl` has no upper bound. | `requireInteractiveHumanTTY`, `runOverrideWithDeps`; `internal/proctree/proctree.go` |
| F4 | Single-use consumption races: the "lost race" branch after `os.Remove` tests a shadowed `err` and is dead, so two consumers can both match. | `consumeOverrideAt` |
| F5 | `secret-file-access` and `override-tamper` are `Overridable: false`, yet are skipped when listed in `.opskit.yaml` `policy.disabled_rules`. | `internal/policy/rules.go` (`!disabled[...]`) |
| F6 | `override-tamper` matches only paths containing `/.opskit/override`, resolved against the hook's cwd; the AST walker does not track `cd`, so `cd ~/.opskit && rm override.abc.json` is allowed. No rule covers `trusted-hooks.json`, `trusted-lifecycle-hooks.json` or `daemon.token`. | `isOverrideArtifactPath` (`rules.go`); no `cd` handling in `internal/policy` |
| F7 | `ActionKey` is **coarse** for many rules (`git:push:force`, `git:reset:hard`, `git:clean:force`, `unparsed-shell` (deleted by ADR-0009, which keys `not-understood` on the digest of the exact text), `ast:depth`, bare `mkfs`); force pushes to different remotes, branches or URLs produce the **same digest** (verified by test). | `rules.go`, `ast.go` `ActionKey:` literals |
| F8 | Evaluation is **first-finding-wins** and an override for that finding allows the **whole command**. Verified by test: with a `git-force-push` override, `git push --force origin main` (skips `git-protected-push`), `git push --force origin x && cat .env` (skips the floor rule `secret-file-access`) and `git push --force origin x; rm -rf /` all return `allow`. The floor holds only when its finding comes first, arrives via the tool `Paths` field, or is in a single simple command. | `policy.go` `Evaluate`; `ast.go` `evalShellSnippet`, `walkStmt` (`BinaryCmd` X before Y) |
| F9 | The Cockpit event stream is wake-only: `parseSSEStream` never reads `data:` and any non-heartbeat event triggers one generic wake (corrected: the daemon now wakes only on its own typed events, ADR-0007 Decision 5.2). | `internal/daemon/stream.go` |
| F10 | No `daemon.remote_overrides` (nor `daemon.remote_rollout`) exists; the `daemon` schema block is `additionalProperties: false`. | `schema/profile.schema.json` |
| F11 | The server can already run prompts locally: relay turns carry `turn.Prompt` into harness wake payloads, with `LaunchIfDown` from `daemon.launch_if_down`. | `internal/daemon/relay.go` (`pollAndDispatch`, `executeTurn`, `buildWakePayload`) |
| F12 | Every Cockpit bearer tier and `<data-dir>/daemon.token` is resolvable on the workstation, so **all bearer material is agent-reachable**. | `internal/cockpit/client.go`; `internal/daemon/wakehttp.go` |
| F13 | Four copies of the human-presence gate: `cmd/opskit/hook.go`, inline in `cmd/opskit/gitgate.go`, `internal/enroll/enroll.go` (`defaultIsAgentAncestor`, `SetOverlayTrust`), and `cmd/opskit/adopt.go` — the last **fails open** when ancestry inspection errors, lets `--yes-recommended` apply without a TTY, and leaves `--trust-overlay` ungated. Overlay trust is a plain `trusted_adopt_rules` field in `profile.yaml`, never checked at read time. `RecordTrustedHooksAll` forces ledger `version: 2` and round-trips through a typed struct (drops unknown keys). | files named; `internal/gitgate/trust.go` |

**Consequence until hardening step 1b lands:** because of F8, the blast radius of **one** approval — terminal or remote — is **any command** whose first finding matches the approved rule, not one allowlisted command. Remote approvals must not ship before 1b.

---

## Threat Model

### Assets and Trust Boundaries

| ID | Asset | | ID | Boundary | Enforced by |
|---|---|---|---|---|---|
| A1 | The guarded action (exact blocked command in its scope) | | TB1 | Agent ↔ `opskit` hook/policy/daemon (**same OS user**) | Policy engine path/AST rules only |
| A2 | Approval trust material (enrolled keys, pinned RP ID/origin, opt-in + allowlist pin) | | TB2 | Daemon ↔ Cockpit server | TLS + `machine`-tier bearer; server is **untrusted transport** |
| A3 | Override tokens | | TB3 | Server ↔ browser SPA | Nothing: the server serves the JavaScript |
| A4 | Pending-request records | | TB4 | Browser ↔ authenticator | WebAuthn origin ↔ RP ID binding, UP/UV |
| A5 | The human's authenticator and attention | | TB5 | Screen ↔ human | Nothing ("what you see is what you sign") |
| A6 | Audit trail; A7 bearer tokens (agent-reachable, F12) | | | | |

### Threat Actors

| Actor | Capability assumed | Mitigations | Residual |
|---|---|---|---|
| **Prompt-injected local agent** | Arbitrary tool calls as the user, subject to `internal/policy`; reads all tokens/config; may write files the engine cannot see (a script it then runs). | Cannot produce a passkey assertion. Requests re-derived by the daemon (D3). Command digest (D6). Every-finding evaluation and protected paths (1b). Rate limits (D9). | **Unchanged from today:** forging an unsigned *terminal* token via an invisible write (D7.4). Social engineering / approval fatigue. |
| **Compromised Cockpit server** | API, DB, stream, notifications and SPA bundle. | Daemon verifies against a **locally pinned** key and a **locally computed** challenge (D2, D5); cannot invent requests (D3); stream wake-only (D4). | Mislabelling (WYSIWYS). With relay enabled it can *create* the injected agent (F11). Enrolling its own key at enrolment time (TOFU, D10). DoS. |
| **Stolen human session cookie** | Acts as the human in the SPA. | Approve needs a UV passkey assertion; the cookie alone yields nothing the daemon accepts. | Deny (DoS); read DLP-redacted previews. |
| **Stolen `machine` or admin token** | Calls the machine API. | Approve/deny routes are session-only (D4); fake requests have no local record (D3); records immutable and machine-bound (ADR-0007). | Server-side DoS. |
| **Malicious/mistaken second operator** | Own account and passkey. | Credentials pinned **per workstation from its TTY** (D10); approvals record the credential id. | An enrolled operator can still mis-approve. |
| **Network attacker** | Read/modify traffic. | Origin-bound assertion (browser) + origin check (daemon); daemon-random single-use challenge. | DoS. |
| **Replay** | Old assertion or copied token. | Challenge binds `request_id`, `machine_id`, `nonce`, expiry; record `pending → approved → consumed` once (D7). | Same-user rewrite of the local record (same residual as row 1). |
| **Compromised SPA bundle** | Chooses the challenge passed to `credentials.get` and the text shown. | Signature only authorises a daemon-originated request. | **Not closed** (Residual Risk). |

---

## Proposed Architecture Decisions

### Decision 1 — Server Is Untrusted Transport; Daemon Is the Verifier

1. Nothing stored on or produced by the server is sufficient to approve. The only authorising factor is a WebAuthn assertion by a human whose key was enrolled on *this* workstation from its terminal (D10).
2. The daemon performs every authoritative check; server-side verification is an optional early reject, never relied on.
3. **Asymmetry:** denials need no proof (fail-safe) and are honoured unsigned; approvals always need a verified assertion.

### Decision 2 — Locally Computed Challenge

```
challenge = SHA-256( LP("opskit-remote-approval/v1") ‖ LP(request_id) ‖ LP(machine_id)
                     ‖ LP(rule_id) ‖ LP(action_digest) ‖ LP(command_digest)
                     ‖ LP(expires_at /* RFC 3339 UTC, daemon clock */) ‖ LP(nonce /* 16 random bytes */) )
LP(x) = uint32_be(len(x)) ‖ x
```

`command_digest` (D6) and `nonce` extend the ratified field list because `action_digest` alone authorises a class of commands (F7). The daemon uploads `challenge` only so the SPA can pass it to the authenticator; at verification it recomputes from its own record and ignores any server copy.

### Decision 3 — Daemon-Originated Requests Only

1. **Hand-off.** When remote approvals are effective (D11) and `policy.Evaluate` denies with an allowlisted, overridable finding, the hook writes the **raw inputs** (`tool_name`, exact `command`, `paths`, `cwd`, `repo_root`, `harness`) to `<data-dir>/approvals/inbox/<random>.json` (`0600`, atomic) and appends to the denial: request id, an 8-hex **approval code** (first 4 bytes of `challenge`), expiry, and "retry the identical command after approval". No network, within the hook budget.
2. **Re-derivation.** The daemon trusts none of the inbox file's conclusions: it rejects a `repo_root` absent from `<data-dir>/repos.json`; re-runs `policy.Evaluate` with the repo's effective policy and **no `OverridesDir`**; computes `command_digest` itself; and requires that **every** finding (1b's all-findings result) is overridable, allowlisted, and neither floor nor opaque (D9). Against today's first-finding engine (F8) this check would see only the first finding and admit `git push --force origin x; cat .env` as an allowlisted request — which is why 1b is blocking.
3. **Record and upload.** The daemon writes `<data-dir>/approvals/requests/<request_id>.json` (`state: pending`, all challenge inputs, DLP-redacted preview via `internal/redact`; for `not-understood` the complete exact text, and only when the redactor would change nothing in it: otherwise no request is created and the text is not uploaded, see D9.1a) and uploads it (D4).
4. The server cannot invent an approvable request; an agent can create one only by attempting a real action through the real engine — no more than it can do today.

### Decision 4 — Routes, Wake-Only Stream, Session-Only Decisions

Route names are owned here; ADR-0007's route table carries a "later step" row pointing to this list.

| Route | Caller / auth | Purpose |
|---|---|---|
| `POST /v1/approvals` | daemon, `machine` tier | Upload a request: `request_id`, `machine_id`, `rule_id`, `action_key`, preview, approval code, `challenge`, `expires_at`. Immutable once stored; bound to the uploading machine identity. |
| `GET /v1/approvals`, `GET /v1/approvals/{id}` | daemon (`machine`, own machine only) or human session | Daemon pulls decided approvals; SPA renders the queue. |
| `POST /v1/approvals/{id}/approve` | **human session + CSRF only**, never a bearer | Store the raw assertion (`credential_id`, `authenticator_data`, `client_data_json`, `signature`, `user_handle`, base64url). |
| `POST /v1/approvals/{id}/deny` | **human session + CSRF only** | Store a denial. |
| `POST /v1/approvals/{id}/status` | daemon, `machine` tier | Report `applied`, `consumed`, `expired`, `rejected(<check>)`, or a local CLI `denied` (fail-safe, so no session needed). |
| `POST /v1/approval-enrolments`, `GET /v1/approval-enrolments/{id}` | daemon/CLI, `machine` tier | Create an enrolment intent; fetch the completed response (D10). |
| `POST /v1/approval-enrolments/{id}/complete` | **human session + CSRF only** | Submit the registration and proof-of-possession responses. |

On approve or deny the server emits an `approvals` event on the stream, which accepts the `machine` tier per ADR-0007 Decision 5.3. **The stream stays wake-only (F9):** any wake, or the `daemon.poll_seconds` timer, triggers `GET /v1/approvals`, then local verification (D5).

### Decision 5 — What the Daemon Verifies in an Assertion

| # | Check | Defends against |
|---|---|---|
| V1 | `request_id` resolves to a local `pending` record; `machine_id` is local; local clock `< expires_at`. | Invented requests, replay, cross-machine replay, stale approvals. |
| V2 | Rule still allowlisted and state still `armed`/`live` (D11). | Approval landing after the operator narrowed or disabled the feature. |
| V3 | `credential_id` is in this machine's pinned, non-revoked set. | Keys not enrolled here (second operator, attacker); revoked devices. |
| V4 | `clientDataJSON` parses; `type == "webauthn.get"`. | Registration responses replayed as approvals. |
| V5 | `base64url-decode(challenge)` equals the **recomputed** D2 challenge (`crypto/subtle.ConstantTimeCompare`). | Signature over another request; server challenge substitution. |
| V6 | `origin` equals the pinned origin exactly (e.g. `https://cockpit.example.com`); `crossOrigin` absent/`false`; `topOrigin` absent. | Lookalike origins; cross-origin iframes. |
| V7 | `authenticatorData` ≥ 37 bytes; `[0:32] == SHA-256(rp_id)`. | Assertions for another relying party. |
| V8 | Flags `[32]`: UP (`0x01`) and UV (`0x04`) set; BE/BS (`0x08`/`0x10`) recorded, optionally enforced (Q4); ED (`0x80`) tolerated, not interpreted. | Silent signing; signing without PIN/biometric. |
| V9 | `signCount = uint32_be([33:37])`: if stored ≠ 0 and new ≤ stored → reject (possible clone); both 0 → counter unsupported (common for synced passkeys — UNVERIFIED per provider), rely on V1/V5. | Cloned authenticators where counters work. |
| V10 | Signature over `authenticatorData ‖ SHA-256(clientDataJSON)` with the pinned key and pinned algorithm: ES256 (-7) `crypto/ecdsa.VerifyASN1`; EdDSA (-8) `crypto/ed25519.Verify`; RS256 (-257) `crypto/rsa.VerifyPKCS1v15`+SHA-256; others rejected. Key = SPKI DER via `crypto/x509.ParsePKIXPublicKey`; algorithm fixed at enrolment, never read from the approval. | Forgery; algorithm substitution. |

**Stdlib boundary.** All of V1–V10 need only `crypto/{sha256,ecdsa,ed25519,rsa,x509,subtle}` and `encoding/{base64,binary,json}`. CBOR/COSE decoding (needed to read a key from an `attestationObject` or verify attestation) is not in the standard library; the design avoids it by transporting the key as SPKI DER from `AuthenticatorAttestationResponse.getPublicKey()` with `getPublicKeyAlgorithm()`, under `attestation: "none"`. **UNVERIFIED:** availability of those two calls in every browser and in-app web view operators will use, and whether RS256 is still needed by any common platform authenticator. No third-party WebAuthn library is proposed.

**RP ID consequences.** A passkey is bound to the RP ID chosen at creation and usable only from that domain or its subdomains. Moving Cockpit to another registrable domain **requires re-enrolling every device on every workstation** (WebAuthn "related origins" would avoid this; UNVERIFIED, not relied on). A parent RP ID (`example.com` for `cockpit.example.com`) survives subdomain moves — V6 still pins the exact origin, so only a TTY re-pin is needed — at the cost of letting any subdomain *request* assertions (rejected by V6, but a wider phishing surface for the human). WebAuthn needs a secure context: Cockpit must be served over HTTPS on a DNS name; IP addresses cannot be RP IDs, so every hosting option for Cockpit must include a name and certificate if approvals are wanted.

### Decision 6 — Command Digest Binding

`command_digest = SHA-256(LP("opskit-command/v1") ‖ LP(tool_name) ‖ LP(exact command bytes) ‖ LP(join(sorted(normalised paths))) ‖ LP(normalised cwd) ‖ LP(normalised repo_root))`. Remote tokens carry it and the hook requires equality at consume time, in addition to `rule_id` + `action_digest`, so an approval covers one exact command rather than the class F7 describes (verified: different remotes, branches and URLs share one force-push digest). A reformatted retry needs a new approval. For `not-understood`, "exact command bytes" is the whole text and nothing shorter or redacted can be bound (D9.1a).

`command_digest` complements but **does not replace** every-finding evaluation: it stops substitution of one command for another, but a compound command that was itself requested would still carry masked floor findings past the daemon's checks. The floor and allowlist are only mechanical once 1b evaluates every finding and requires an override to cover each (negative control N10).

### Decision 7 — Remote Tokens and Consume-Time Re-Verification

1. After V1–V10 pass, the daemon atomically moves the record `pending → approved`, writes `~/.opskit/override.<id>.json` (`0600`) with today's fields plus `kind: "remote"`, `request_id`, `machine_id`, `command_digest`, `nonce`, `request_expires_at`, `credential_id`, `authenticator_data`, `client_data_json`, `signature`, with `expires_at = min(request_expires_at, now + token_ttl)`, then reports `applied`.
2. At consume time a `kind: "remote"` token is honoured only if it re-verifies V3–V8 and V10 against the **current** ledger, using a challenge recomputed from its own fields with the **local** machine id; its `command_digest` matches; and the local record moves `approved → consumed` in the same exclusive claim that 1a introduces. Cost: one signature check plus two small reads, only on the deny path when a remote token exists.
3. Unknown `kind` fails closed; tokens without `kind` keep terminal semantics.
4. **Framing (ratified, with limits stated):** re-verification gives **instant revocation** (D10) and **catches daemon bugs** that would write a token without verifying, and the token is a self-contained audit record. It is **not forgery resistance**: unsigned terminal tokens share the directory (F1), so a same-user process that can write there forges a terminal token instead. Closing that needs token custody that does not rely on same-user file permissions (Q6), out of scope here.

### Decision 8 — Trust Material: Recommendations to hardening step 1c

The trust-ledger home and shape are decided **once, in 1c**; this ADR records requirements and a recommendation.

| Mechanism | Store | Verified at use? | Assessment |
|---|---|---|---|
| git-gate (`internal/gitgate/trust.go`) | `<data-dir>/trusted-hooks.json` v2, CAS, `RejectSymlinks`; config declares, ledger pins digest | Yes | Best fit; but its writer forces v2 and drops unknown keys (F13) |
| lifecycle hooks (`internal/hookrt/trust.go`) | `<data-dir>/trusted-lifecycle-hooks.json` v1, strict version check | Yes | Same pattern; a version bump breaks older readers |
| overlay trust (`internal/enroll`, `cmd/opskit/adopt.go`) | `trusted_adopt_rules` field in `profile.yaml` | **No** | Do not copy; candidate for migration into the ledger |

1. **Recommendation to 1c:** home approval trust in the git-gate ledger as a machine-scoped section `remote_approvals: {config_digest, rp_id, origin, credentials: [{id, label, alg, spki_b64, sign_count, enrolled_at, revoked_at}]}`, following its declare-then-pin pattern. **Conditions** (whatever home 1c picks): the writer preserves unknown keys; it refuses to write a lower version than it read; an older binary that drops the section leaves the feature `present-inert`, which `doctor` reports.
2. **Protected paths (owned by 1b):** the future approvals and trust material (`<data-dir>/approvals/**` and the ledger section's file) join 1b's single protected-path table. `profile.yaml` need not be protected: an edit only changes the declared config, which then fails the pinned digest and goes inert.
3. **Human-presence gate (owned by 1c):** step 7's TTY verbs use 1c's single shared gate, including its keystroke requirement. **Recommendation to 1c:** I do propose that 1c also require a typed confirmation — typing the machine id or a displayed code, not just pressing Enter — on the **existing** trust-granting verbs (`git-gate trust`, `hook trust`, overlay trust, `override`), because F3 shows a terminal opened by OS automation passes the current gate. Step 7's own verbs require it regardless (D10, D12).
4. **Honest limit:** path protection is enforced on tool paths and shell AST arguments; a write by a script the agent created and ran is invisible to it. Every file-based trust store in `ops-kit` shares this limit.

### Decision 9 — Approvability Floor, Allowlist and Rate Limits

1. **Never remotely approvable** (schema- and runtime-rejected): every floor rule in 1a's rule table, every `Overridable: false` finding, and `analysis-budget` (permanent deny, no action key). The former opaque rules `unparsed-shell` and `indirect-shell-exec` are deleted by [ADR-0009](0009-policy-floor-shell-analysis.md); their replacement `not-understood` is approvable only as D9.1a says. This is enforced only once 1b evaluates every finding (F8).

1a. **`not-understood` (maintainer decision 2026-12-16): approvable remotely, with the full text shown.** It is on the allowlist only when the operator lists it (the list is empty by default, as today). The request carries the complete, exact command text, and the phone shows all of it, together with the first reason the analyser could not understand it, before the approve control is enabled. If the text was redacted, truncated or is over the preview limit, the request cannot be approved remotely and the terminal override is the way. The approval binds to the digest of the exact text (D6). Accepted risk: the human judges text the analyser could not, so this rule rests on human diligence more than any other on the allowlist.
2. **Allowlist:** `daemon.remote_approvals.rules`, explicit rule IDs, empty by default, no wildcards.
3. **Limits (daemon-enforced, mirrored by the server):** `max_pending` (default 3); `max_requests_per_hour` (default 10); a denied `command_digest` cannot be re-requested for 15 minutes; `request_ttl_seconds` default 300 (max 900); `token_ttl_seconds` default 120 (max 300, well under 1a's 1-hour override cap). No batch or standing approvals. Excess requests are dropped locally with an audit line and never reach the server.

### Decision 10 — Enrolment, Revocation, Devices, Recovery

**Ceremony (`opskit approvals enroll --label <text>`, 1c gate + typed code):**

1. CLI mints `enrolment_id` and 16 random bytes `E`; `reg_challenge = SHA-256(LP("opskit-approval-enrol/v1") ‖ LP(enrolment_id) ‖ LP(machine_id) ‖ LP(E))`; uploads the intent.
2. In the SPA the human starts "Enrol this device for machine *X*"; the SPA calls `navigator.credentials.create` (`rp.id` = pinned RP ID, `challenge = reg_challenge`, algorithms [-7, -8, -257], `userVerification: "required"`, `attestation: "none"`), then immediately `credentials.get` over a second CLI challenge (proof of possession), and completes the enrolment.
3. The SPA shows an enrolment code derived from `reg_challenge`; the human types it at the TTY. The CLI verifies the registration (`type == "webauthn.create"`, challenge, origin, RP ID hash, UP+UV) and the proof-of-possession assertion (V4–V10 against the delivered SPKI), prints the SPKI SHA-256 fingerprint, and the human confirms it matches the SPA's locally computed fingerprint by typing `yes`. Only then does the CLI CAS-write the credential.

**Trust-on-first-use (adjudicated as accurate).** The fingerprint comparison detects substitution *between* SPA and workstation (tampered server DB/API, network attacker). It cannot detect a compromised SPA at enrolment: with `attestation: "none"` the SPA can generate its own key pair and show that key's fingerprint. **Precondition:** enrol only against a deployment whose build the operator has just verified; re-enrol after any suspected compromise. The durable guarantee is that **a server compromised after enrolment cannot approve.** Hardware attestation would close this for roaming keys but needs CBOR/COSE and vendor roots (Q1).

**Revocation:** `opskit approvals revoke <credential-id>|--all` (no TTY; reducing trust is fail-safe, audited). Outstanding tokens signed by a revoked credential stop working immediately (D7.2). Server-side revocation is advisory.
**Multiple devices:** enrolled separately per workstation with labels; any one non-revoked credential may approve (no quorum in v1, Q7).
**Recovery:** lost device → revoke; lost all devices or the Cockpit host → `opskit override` at the terminal always works; domain move → re-enrol (D5).

### Decision 11 — Configuration and Mechanism State

```yaml
daemon:
  remote_approvals:              # new object, additionalProperties: false
    enabled: false               # per machine, default off
    rp_id: cockpit.example.com
    origin: https://cockpit.example.com
    rules: [git-force-push]      # explicit; empty by default
    request_ttl_seconds: 300     # 60..900
    token_ttl_seconds: 120       # 30..300
    max_pending: 3               # 1..10
    max_requests_per_hour: 10    # 1..60
```

- Schema: `rules.items` safe-kebab with a `not: {enum: [...]}` of floor IDs and `analysis-budget`; the runtime check (D9.1) is authoritative.
- **Effective state** = declared block ∩ ledger: `canonical_hash(block)` must equal the pinned `config_digest`, set by `opskit approvals trust` (1c gate + typed machine id). Any edit makes the feature inert until re-pinned; `opskit approvals disable` (no TTY) is the fail-safe off switch. `fleet.yaml` `seed:` must never set this block. Credentials live only in the ledger.

| `doctor` state | Condition |
|---|---|
| `absent` | No block and no ledger section. |
| `present-inert` | Declared but not effective, with the exact reason: disabled; digest ≠ pin; no credential; empty allowlist; section dropped by an older writer; `machine`-tier auth failing; daemon down; binary lacks 1a/1b/1c. |
| `armed` | Pinned, ≥ 1 credential, daemon running, upload and `GET /v1/approvals` authenticated within the last poll window. |
| `live` | `armed` **and** a verified assertion within 30 days — a real approval or `opskit approvals test` (no-op request, full V1–V10, mints no token). |

### Decision 12 — CLI Verbs

The "every UI action has a CLI verb" rule is set by ADR-0007 and `docs/north-star/cockpit-v2-ui-spec.md`.

| Verb | Gate | Purpose |
|---|---|---|
| `opskit approvals status` / `list` / `show <id>` / `audit` | none | State, credentials, limits; local records by state; audit log. |
| `opskit approvals deny <id>` | none | Fail-safe local denial, reported via the status route. |
| `opskit approvals approve <id> --reason` | 1c gate | **Decision needed (Q3).** Recommended: thin alias minting a *terminal* override for the record's rule/action/scope, bound to its `command_digest`, marking the request `approved-locally`. No new authority path. |
| `opskit approvals enroll` / `trust` | 1c gate + typed confirmation | D10 / D11. |
| `opskit approvals revoke` / `disable` / `test` | none | D10 / D11 / `live` self-test. |

### Decision 13 — Audit Trail

Local append-only `<data-dir>/approvals/audit.jsonl` (`0600`, in 1b's protected-path table): `requested`, `dropped(rate)`, `uploaded`, `rejected(<check>)`, `approved-verified(credential_id, flags, sign_count)`, `token-written`, `consumed`, `expired`, `denied(source)`, `enrolled`, `revoked`, `pinned`; previews DLP-redacted. The server keeps its own log; disagreements (server "approved", daemon `rejected(V5)`) are the strongest compromise signal and surface in `doctor` and the Mechanism Status Board. A same-user agent can truncate the local log via an invisible write; the server copy is the independent witness.

---

## End-to-End Flow

| # | Hop | Who verifies what |
|---|---|---|
| 1 | Agent tool call → `opskit hook` → `policy.Evaluate`. | **Hook:** every finding denied, overridable, allowlisted; state `armed`/`live`; limits. |
| 2 | Hook writes the inbox file; returns denial + request id + approval code. | **Hook:** atomic `0600` write, no network. |
| 3 | Daemon re-evaluates (no `OverridesDir`), computes `command_digest`, `nonce`, `challenge`; writes the record. | **Daemon:** repo enrolled; re-derived findings; floor/opaque; limits. |
| 4 | `POST /v1/approvals`. | **Server:** `machine` tier, machine binding, immutability. |
| 5–6 | Human opens the queue; SPA calls `credentials.get`; human unlocks the authenticator. | **Server:** session. **Browser:** origin ↔ RP ID. **Authenticator:** UP + UV. **Human:** preview (TB5). |
| 7 | `POST /v1/approvals/{id}/approve`; server emits an `approvals` wake. | **Server:** session + CSRF only. |
| 8–9 | Daemon pulls, verifies V1–V10, `pending → approved`, writes token, reports `applied`. | **Daemon:** everything authoritative. |
| 10–11 | Agent retries the identical command; hook re-verifies, `approved → consumed`, `allow`; both sides audit. | **Hook:** signature vs current ledger, command digest, exclusive claim. |

```mermaid
sequenceDiagram
    autonumber
    participant AG as Agent
    participant HK as opskit hook (policy)
    participant DM as opskit daemon
    participant SV as Cockpit server
    participant SPA as Browser SPA
    participant AU as Authenticator
    actor HU as Human

    AG->>HK: tool call (command)
    HK->>HK: Evaluate every finding, allowlisted, armed
    HK->>DM: inbox file (raw inputs)
    HK-->>AG: deny + request id + approval code
    DM->>DM: re-Evaluate, command_digest, nonce, challenge
    DM->>SV: POST /v1/approvals (machine tier)
    SV-->>HU: optional notification (no authority)
    HU->>SPA: open queue (session)
    SPA->>AU: credentials.get(challenge, rpId, UV required)
    HU->>AU: biometric or PIN
    AU-->>SPA: assertion
    SPA->>SV: POST /v1/approvals/{id}/approve (session + CSRF)
    SV-->>DM: SSE approvals (wake only)
    DM->>SV: GET /v1/approvals (machine tier)
    DM->>DM: V1-V10, pending to approved, write remote token
    DM->>SV: POST /v1/approvals/{id}/status applied
    AG->>HK: retry identical command
    HK->>HK: re-verify, command digest, approved to consumed
    HK-->>AG: allow
    DM->>SV: POST /v1/approvals/{id}/status consumed
```

---

## Residual Risk — "What You See Is What You Sign"

The authenticator signs an opaque challenge and shows only the relying party and account; the SPA chooses both the challenge and the rendered text. A compromised server or SPA can show request A while obtaining a signature over the challenge of malicious pending request B. D5–D7 all hold and B executes. B must genuinely exist locally (D3), which needs an agent to attempt it — **and with relay dispatch enabled the compromised server can inject that prompt itself (F11)**. The practical precondition is then **a compromised server plus one approval tap** (adjudicated as accurate).

| Mitigation | Closes or narrows? |
|---|---|
| Command digest, allowlist, single use, short TTL (D6, D9; mechanical only after 1b) | **Narrows** blast radius; does not address mislabelling. |
| Full text shown before approve is enabled for `not-understood` (D9.1a) | **Narrows** mislabelling for that rule only; the human, not the analyser, judges the text, and a compromised SPA can still show other text (the row above is unchanged). |
| Approval code in the hook's denial text vs the code the SPA shows | **Narrows** — only if the human watches the transcript through a channel the server does not control and the agent cannot mimic the hook's line. |
| Daemon-signed previews verified by the SPA | **Narrows** only against a tampered DB with an honest SPA. |
| Out-of-band confirmation through a notifier not hosted on Cockpit (SMS acceptable here as notification only) | **Narrows most** — two independent compromises, still dependent on human diligence. |
| Separately hosted, integrity-pinned approval page | **Moves** trust to that host. |
| Authenticator-displayed transaction text | Would close; no widely supported WebAuthn mechanism (UNVERIFIED). |
| Approve at the terminal | **Closes**, at the cost of remoteness. |

Remote approval is **strictly weaker than the terminal** against a compromised Cockpit; user-facing docs and `doctor` output for `armed`/`live` must say so.

## Adjacent Risk — Relay Prompt Path (Recommendations Only)

1. **Relay-started sessions non-approvable by default** (`allow_relay_tainted: false`): requests from a session the daemon woke or launched for a relay turn are marked tainted and refused remotely. **Open design problem:** the hook payload carries no harness session/thread id today, so matching a block to a relay-started session needs per-harness design before this can be enforced; until then step 7 must document the gap.
2. Treat `daemon.launch_if_down` and relay dispatch as their own opt-ins with `doctor` states in a future ADR.
3. Relay turns never carry approval material or request ids as instructions.

---

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| SMS or any server-verified one-time code as the factor | Server verifies it, so a compromised server approves; SIM-swap; provider dependency; stores a phone number. **Acceptable only as an authority-free notification.** |
| TOTP verified by the daemon | The shared secret sits on a disk the agent can read (F12). |
| Plain "Approve" button behind session auth | The server is the authority. |
| Signed approval payloads pushed over the stream | Makes the stream an authority channel; pull-then-verify has the same latency with less surface. |
| Agent or CLI submits requests directly to Cockpit | The requester would choose what is displayed and bound; requests must be daemon-originated. |
| Loopback enrolment page served by `opskit` | A `localhost` credential cannot be used on the Cockpit origin. |
| Server-side passkey verification only | Equivalent to the plain button against a compromised server. |

## Negative-Control Tests

Hermetic: keys generated in-test, synthetic `authenticatorData`/`clientDataJSON` built byte-exact; no browser, network or host `$HOME`. Each test must fail if its check is removed.

| # | Case | Expected | Owner |
|---|---|---|---|
| N1 | Forged `kind: remote` token (bad, missing, or non-enrolled signature) | `deny` | 7 |
| N2 | Same approval delivered twice; assertion reused for another request | `rejected(V1)` / `rejected(V5)` | 7 |
| N3 | Wrong `machine_id` in challenge; token copied across machines | `rejected(V5)` / `deny` | 7 |
| N4 | Approval after request expiry; token after its expiry | `rejected(V1)` / `deny` | 7 |
| N5 | Non-allowlisted rule; rule removed between request and approval | not requested / `rejected(V2)` | 7 |
| N6 | Floor rules and `analysis-budget` in config or in an inbox file | schema error; never requested or approved | 7 |
| N18 | `not-understood`: not allowlisted; text redacted, truncated or over the preview limit; text edited after the request | not requested / not approvable remotely / `rejected(V1)` or `deny` (digest) | 7 |
| N7 | Never-originated `request_id`; inbox file whose claims disagree with re-evaluation | `rejected(V1)`; re-derived values used | 7 |
| N8 | Config edited without re-pin; ledger section dropped; ledger symlink; version downgrade; agent tool/shell write (absolute **and** `cd`-relative) to protected paths | `present-inert` / fail closed / policy `deny` | 1b, 1c, 7 |
| N9 | Each of V4–V10 negated individually | `rejected(<check>)` | 7 |
| N10 | **Compound command masking:** override for the first finding of `git push --force origin x && cat .env`, `…; rm -rf /`, `…; echo > ~/.opskit/override.x.json`, and `git push --force origin main` | `deny` (every finding evaluated and covered); remote request never created | **1b (required before 7)** |
| N11 | Command substitution: approved `git push --force origin feature`, executed `git push --force origin main` | `deny` (command digest) | 7 |
| N12 | Concurrent consume of one token | exactly one `allow` | 1a |
| N13 | Stream event whose `data:` carries an approval | ignored | 7 |
| N14 | Deny then approve for one request | stays `denied` | 7 |
| N15 | Rate limits and deny cooldown | `dropped(rate)`, nothing uploaded | 7 |
| N16 | Revoked credential with an outstanding token | `deny` | 7 |
| N17 | Trust-granting verbs under an agent ancestor, without a TTY, on ancestry-inspection error, or without the typed confirmation | refused (fail closed) | 1c |

---

## Prerequisites and Delivery Mapping

Every prerequisite has exactly one owner. Names match the hardening track and ADR-0007's delivery steps.

| Item | Owner |
|---|---|
| Race-free single-use consumption via exclusive claim file (F4) | **1a** |
| Permanent non-disableable floor via one rule table (F5) | **1a** |
| Override TTL cap, 1 hour maximum (F3) | **1a** |
| **BLOCKING:** evaluate every finding; an override must cover each (F8, N10) | **1b** |
| One protected-path table: override files, both trust ledgers, `daemon.token`, future approvals/trust material (D8.2) | **1b** |
| Close relative-path bypasses of the tamper rule (`cd ~/.opskit && rm …`, `… touch override.<id>.json.claim`) (F6) | **1b** |
| One shared human-presence gate replacing the four copies, failing closed (F13, N17) | **1c** |
| Keystroke requirement in that gate; typed confirmation on trust verbs (recommendation, D8.3) | **1c** |
| TTY trust-pinning of policy weakening (`disabled_rules`, `allow_direct_main`, …) | **1c** |
| Trust-ledger home and shape, unknown-key preservation, no version downgrade (D8.1) | **1c** |
| Server contract (session-only decisions, immutable machine-bound requests, D4 routes, `machine`-tier stream, HTTPS on a DNS name) | **ADR-0007**, built in step 7 |
| Approvals build (D1–D13, N1–N16), staged 7a local plumbing (schema, inbox, records, verifier, CLI, `doctor` to `present-inert`) → 7b server integration, enrolment, remote tokens, `armed`/`live` → 7c hardening (out-of-band channel, relay taint, BE/BS policy) | **Step 7**, not before 1a, 1b and 1c have merged |

## Non-Goals

Remote command execution of any kind; remote `upgrade` / `fleet update`; remote approval of floor or non-overridable rules or of `analysis-budget`, and of `not-understood` unless allowlisted and shown in full (D9.1a); remote enrolment, allowlist changes or re-pinning; batch or standing approvals; any server-verifiable approving factor; making terminal tokens unforgeable by a same-user process (Q6).

## Open Questions

1. **Enrolment trust:** accept trust-on-first-use with the verified-deploy precondition, or require a separately hosted page or hardware attestation first?
2. **Default allowlist:** recommendation is git-only rules (`git-force-push`, `git-protected-push`, `git-destructive-worktree`), `destructive-fs` off.
3. **CLI approve:** ship `opskit approvals approve` as a thin alias over `opskit override`, or document `opskit override` as the equivalent?
4. **Synced vs device-bound passkeys:** accept BE/BS credentials or require device-bound ones?
5. **Relay taint:** confirm default non-approvable and fund the per-harness session-matching design.
6. **Token custody:** commission a follow-up ADR so terminal tokens are not forgeable by same-user file writes?
7. **Quorum:** require two credentials for some rules?
8. **RP ID:** exact Cockpit host or a parent domain?

---

## Amends / Relates

- **[ADR-0005](0005-distribution-updater-fleet-lifecycle.md) Decision 4.2:** this is the dedicated security ADR 4.2 called for, **scoped to single-use approvals only**: local `profile.yaml` opt-in defaulting off, a strict rule-ID allowlist, no authority from `fleet-index.yaml` prose, plus TTY pinning and passkey verification. Remote rollout **execution** remains deferred and unchanged; `daemon.remote_rollout` stays unimplemented. A future remote-rollout ADR should reuse this pattern (untrusted transport, locally originated intent, locally verified human signature, TTY-pinned opt-in).
- **ADR-0007** (`docs/adr/0007-cockpit-v2-control-plane.md`) owns the server, the `machine` tier, the stream's tier acceptance (Decision 5.3) and the route table row pointing to D4. Any approval-queue flow in `docs/north-star/cockpit-v2-plan.md` or `docs/north-star/cockpit-v2-ui-spec.md` that conflicts with this ADR (requests submitted by agents, approvals pushed over the stream, a `daemon.remote_overrides` flag) is superseded on adoption.

## Consequences

- Once enrolled, neither the Cockpit server nor any bearer token is sufficient to turn a local `deny` into `allow`.
- Remote approval is strictly weaker than the terminal against a compromised Cockpit (WYSIWYS; TOFU enrolment) and no weaker than today against a local agent (D7.4) — **provided 1a, 1b and 1c land first**; without 1b one approval releases any command led by an approved finding.
- The prerequisites strengthen the terminal path too: every-finding evaluation, one protected-path table, one human-presence gate.
