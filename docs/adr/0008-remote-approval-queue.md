# ADR-0008: Remote Approval Queue — Passkey-Verified, Daemon-Originated Single-Use Overrides

- **Status:** Proposed
- **Date:** 2026-12-14
- **Decided 2026-12-16 (`not-understood`):** [ADR-0009](0009-policy-floor-shell-analysis.md) deletes `unparsed-shell` and `indirect-shell-exec` and replaces them with `not-understood`; the maintainers decided it MAY be approved remotely, with the full text shown, on the terms of Decision 9.1a; `analysis-budget` is never approvable. Decision 9, Decision 3.3, Decision 6, the negative controls N6 and N18, the residual-risk section and the Non-Goals are adjusted to match.
- **Note 2026-12-17 (`not-understood` is not built):** the [amendment to ADR-0009](0009-policy-floor-shell-analysis.md#amendment-2026-12-17-step-4-outcome) dropped the walk that would have produced `not-understood`, so `unparsed-shell` and `indirect-shell-exec` are not deleted. Where this ADR says they are, read that they stay and are never remotely approvable. Whether the terms of Decision 9.1a carry over to them is open, and is decided before this ADR is accepted.
- **Decided 2026-12-21 (owner decisions O1 to O7):** the owner answered the [open decisions](#the-owners-decisions-2026-12-21); O4 differs from the recommendation: every session is offered, the ones the daemon launched included. The status stays Proposed until phone approval is switched on.
- **Machine side armable 2026-12-21 (S6b):** the constant that kept the machine side off is gone. A machine reaches `armed` once a person switched phone approval on, listed at least one rule and enrolled a passkey, and the daemon has pulled from a Cockpit recently, on a host where a harness's shell was measured (SECURITY.md, phone approval). On any other host, Linux and macOS today, the state is `present-inert` with that reason. Offers stay limited to the measured shell (ADR-0009). The status stays Proposed until the live proof on a real machine.
- **Where the texts differ:** where Decision 11's state table or Decision 12's verbs differ from SECURITY.md (phone approval) or the [2026-12-20 amendment](#amendment-2026-12-20-build-plan), SECURITY.md and the amendment hold.
- **Amendment 2026-12-20 (build plan):** the [amendment at the end of this ADR](#amendment-2026-12-20-build-plan) replaces Decision 4's session-only wording (A10, A11), Decision 8.1 (A8), Decision 9.1a (A3), `max_pending` in Decision 9.3 and Decision 11 (A7), and Decision 11's `profile.yaml` block (A8). It also records that hardening 1a, 1b and 1c are met (A1, A2). The status stays Proposed.
- **Amended by [ADR-0011](0011-cockpit-passkey-sign-in.md) (Proposed, 2026-12-22):** passkey sign-in to the Cockpit changes the actor rows "Stolen human session cookie", "Compromised Cockpit server" and "Compromised SPA bundle", the threat rows "Prompt fatigue", "Wrong or hostile server" and "Hijacked Cockpit, with web push on", and the owner's sentence. Once a passkey prompt is routine on every visit, a Cockpit that has been taken over can turn a sign-in unlock into the approval of the one pending request; today it can raise that prompt too, but the person would not expect it. The owner accepted this as the default; approving with a separate device-bound security key is the documented option for mechanical separation, a procedure today and not a setting. Sign-in passkeys are separate from approval passkeys, and the server never trusts an approval passkey for sign-in. The rows below still describe the Cockpit without passkey sign-in, which is not built; ADR-0011's threat table gives each row as it will be.
- **Decided 2026-12-22, not yet built (one command for phone approval):** the owner approved `opskit approvals on` and `opskit approvals off` as the one-step entry point. `on` asks which rules a phone may approve, each one chosen explicitly (no default, no "all"), then enrols the phone: it runs today's `trust --rule` and `enroll` in order, each with its own terminal gate and typed confirmation, and each confirmation shows what it pins. `off` is `trust --off`: phone approval is switched off and the phone stays enrolled, so switching on again needs no new enrolment. It is a wrapper and keeps every rule of this ADR; the policy floor must refuse `approvals on` and `approvals off` in an agent's tool call, as it refuses `trust`, `enroll` and `revoke`. It is its own slice, with an independent review of the floor change.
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

> **Amended 2026-12-20:** approve, deny and enrolment-complete use a new person-only tier (`RequirePerson`), and the admin token cannot decide. Where this decision says "human session + CSRF only" read the [amendment](#amendment-2026-12-20-build-plan), A10 and A11.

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
| V2 | Rule still allowlisted and the trust file still arms (on, the rule listed, a usable passkey; D11). | Approval landing after the operator narrowed or disabled the feature. |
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

> **Item 1 below is replaced (2026-12-20):** approval trust lives in its own file, `<data-dir>/approvals-trust.json`, not in the git-gate ledger. See the [amendment](#amendment-2026-12-20-build-plan), A8.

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

1a. **Replaced 2026-12-20 (see the [amendment](#amendment-2026-12-20-build-plan), A3 and A4): `not-understood` is not built, and no text the checker could not read is approvable by phone.** The earlier text is kept below as history. **`not-understood` (maintainer decision 2026-12-16): approvable remotely, with the full text shown.** It is on the allowlist only when the operator lists it (the list is empty by default, as today). The request carries the complete, exact command text, and the phone shows all of it, together with the first reason the analyser could not understand it, before the approve control is enabled. If the text was redacted, truncated or is over the preview limit, the request cannot be approved remotely and the terminal override is the way. The approval binds to the digest of the exact text (D6). Accepted risk: the human judges text the analyser could not, so this rule rests on human diligence more than any other on the allowlist.
2. **Allowlist:** `daemon.remote_approvals.rules`, explicit rule IDs, empty by default, no wildcards.
3. **Limits (daemon-enforced, mirrored by the server):** `max_pending` (default 3; **replaced 2026-12-20: one pending request per machine, see the [amendment](#amendment-2026-12-20-build-plan), A7**); `max_requests_per_hour` (default 10); a denied `command_digest` cannot be re-requested for 15 minutes; `request_ttl_seconds` default 300 (max 900); `token_ttl_seconds` default 120 (max 300, well under 1a's 1-hour override cap). No batch or standing approvals. Excess requests are dropped locally with an audit line and never reach the server.

### Decision 10 — Enrolment, Revocation, Devices, Recovery

**Ceremony (`opskit approvals enroll --label <text>`, 1c gate + typed code):**

1. CLI mints `enrolment_id` and 16 random bytes `E`; `reg_challenge = SHA-256(LP("opskit-approval-enrol/v1") ‖ LP(enrolment_id) ‖ LP(machine_id) ‖ LP(E))`; uploads the intent.
2. In the SPA the human starts "Enrol this device for machine *X*"; the SPA calls `navigator.credentials.create` (`rp.id` = pinned RP ID, `challenge = reg_challenge`, algorithms [-7, -8, -257], `userVerification: "required"`, `attestation: "none"`), then immediately `credentials.get` over a second CLI challenge (proof of possession), and completes the enrolment.
3. The SPA shows an enrolment code derived from `reg_challenge` and the registered key's SPKI, so a completion by another key gives another code; the human types it at the TTY. The CLI verifies the registration (`type == "webauthn.create"`, challenge, origin, RP ID hash, UP+UV) and the proof-of-possession assertion (V4–V10 against the delivered SPKI), prints the SPKI SHA-256 fingerprint, and the human confirms it matches the SPA's locally computed fingerprint by typing `yes`. Only then does the CLI CAS-write the credential.

*Note 2026-12-22:* on a terminal the CLI also shows the enrolment link as a QR code, so the phone's camera can open it; the code holds the same link as the text, byte for byte, and nothing else. The code typed back at the terminal and the fingerprint comparison are unchanged, and they are what protect the enrolment.

**Trust-on-first-use (adjudicated as accurate).** The fingerprint comparison detects substitution *between* SPA and workstation (tampered server DB/API, network attacker). It cannot detect a compromised SPA at enrolment: with `attestation: "none"` the SPA can generate its own key pair and show that key's fingerprint. **Precondition:** enrol only against a deployment whose build the operator has just verified; re-enrol after any suspected compromise. The durable guarantee is that **a server compromised after enrolment cannot approve.** Hardware attestation would close this for roaming keys but needs CBOR/COSE and vendor roots (Q1).

**Revocation:** `opskit approvals revoke <credential-id>|--all` (no TTY; reducing trust is fail-safe, audited). Outstanding tokens signed by a revoked credential stop working immediately (D7.2). Server-side revocation is advisory.
**Multiple devices:** enrolled separately per workstation with labels; any one non-revoked credential may approve (no quorum in v1, Q7).
**Recovery:** lost device → revoke; lost all devices or the Cockpit host → `opskit override` at the terminal always works; domain move → re-enrol (D5).

### Decision 11 — Configuration and Mechanism State

> **Replaced 2026-12-20:** the switch, the allowlist, the limits and the pinned origin live in `<data-dir>/approvals-trust.json`, written only by gated verbs; `profile.yaml` gets no block, and `max_pending` is fixed at one. The block below is kept as history. The four `doctor` states still apply. See the [amendment](#amendment-2026-12-20-build-plan), A7 and A8.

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

The diagram's "optional notification (no authority)" is the Cockpit's web push: what it carries is in the owner's [decision O6](#the-owners-decisions-2026-12-21), and the threats it adds are in the amendment's [threat table](#threats-and-answers).

---

## Residual Risk — "What You See Is What You Sign"

The authenticator signs an opaque challenge and shows only the relying party and account; the SPA chooses both the challenge and the rendered text. A compromised server or SPA can show request A while obtaining a signature over the challenge of malicious pending request B. D5–D7 all hold and B executes. B must genuinely exist locally (D3), which needs an agent to attempt it — **and with relay dispatch enabled the compromised server can inject that prompt itself (F11)**. The practical precondition is then **a compromised server plus one approval tap** (adjudicated as accurate). Owner decision O4 (2026-12-21) offers every session, the ones the daemon launched included, so nothing narrows this for a session the server started: with session starts or relay turns on, a Cockpit that has been taken over can start or prompt a session, have it try a command the owner listed, and show false text for that one pending request. What still stands between it and an approval is the owner's list of rules (O5), the limits, and the person reading the request before the passkey unlock.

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

1. *(Not taken: owner decision O4 offers these sessions, and the daemon's session mark is only recorded.)* **Relay-started sessions non-approvable by default** (`allow_relay_tainted: false`): requests from a session the daemon woke or launched for a relay turn are marked tainted and refused remotely. **Open design problem:** the hook payload carries no harness session/thread id today, so matching a block to a relay-started session needs per-harness design before this can be enforced; until then step 7 must document the gap.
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

---

## Amendment (2026-12-20): build plan

This section was written after a build plan was checked against the code on `main`. It records where this ADR is out of date (A1 to A11), the flow that will be built, the threats, the order of the work, and the choices that belong to the owner. **The status stays Proposed.** Where this section and an earlier part of the ADR disagree, this section wins, and the earlier text carries a pointer here. Nothing is deleted.

Facts marked VERIFIED were read in the code on `main`. Facts marked ASSUMED were not, and are listed at the end of the section.

### What changed since the ADR was written

**A1. Hardening 1a and 1b have landed.** F4, F5 and F8 are fixed on `main`. Claims use an exclusive claim file. The permanent rules sit in one table (`internal/policy/registry.go`) that repository config cannot disable. `Decide` collects every finding, and an override must cover each one (`TestScopeCompoundCommandDeniedDespiteForcePushOverride`). F6 is narrowed by the guard-file rules (SECURITY.md, limit 9). The line "Remote approvals must not ship before 1b" is met.

**A2. Hardening 1c is met for this feature's verbs.** One human gate (`humanGate` in `cmd/opskit/humangate.go`: a terminal, no agent parent, a typed `yes`) serves `override`, `hook trust`, `git-gate trust`, `fleet trust` and `room owner`. The `opskit approvals` verbs that grant trust use it and add the typed codes of Decision 10. `adopt` keeps a separate check that skips on an ancestry error. It grants no approval trust and is tracked apart.

**A3. `not-understood` does not exist, and Decision 9.1a does not carry over.** `unparsed-shell` and `indirect-shell-exec` stay (see the note at the top of this ADR) and are never approvable by phone, whatever the allowlist says. `pipe-to-shell` is never approvable by phone either: the downloaded program is text the checker never reads. Today's reader also allows some text it cannot parse, and reads part of PowerShell text by name only (SECURITY.md, limit 6). So "the checker did not refuse it" does not mean "the checker read it". A request is created only when the text passes a positive test, the plain-text gate (A4). *Replaces Decision 9.1a and the `not-understood` parts of Decision 9, N6 and N18.*

**A4. The plain-text gate (new).** A command may be approved by phone only if all of these hold:

- It is printable ASCII only (0x20 to 0x7E). No tab, line break, control, format, bidirectional or look-alike character.
- It is at most 1,024 bytes, and `redact.DLP` leaves it unchanged.
- Bash: it parses with the bash reader alone, with no fallback, and is made only of simple commands joined by `&&`, `||` or `;`. Their words are literals or quoted literals: no `$`, no backtick, no redirection, no assignment, no glob, no subshell or block.
- PowerShell: the same shape, as the PowerShell reader reads it, with no part that is read by name only.

Anything else gets today's terminal override instruction. The gate is one function in `internal/policy`, with a table test that lists every node kind of each parser as allowed or refused. Its command part is a positive grammar: one table lists, for each allowed command, every option it may carry and the shape of each operand, and a word the table does not place is refused; SECURITY.md lists the table, and a test fails when the two differ.

**A5. Session binding (new).** The request and the token bind the harness session. Claude Code: `session_id`. Gemini CLI: `session_id` (documented, not observed). Antigravity: `conversationId` (seen in one measured payload). `command_digest` (Decision 6) gains `LP(harness) ‖ LP(session_id)`. A payload with no session id gets no phone request. This stops reuse by another session, by accident or by an honest agent. It does not stop a hostile process of the same user, which can already forge a terminal token (SECURITY.md, limit 9). The hook payload reader does not read a session id today; that is new work.

**A6. The hook never waits (new).** In no harness does the hook wait for a person. Antigravity runs the command when the hook times out (measured on macOS and Windows, ADR-0009 C16). Gemini CLI's timeout outcome is unknown. The projected hook timeout is at most 60 seconds (`hooks.timeout_seconds` in `schema/profile.schema.json`). The hook denies at once and the agent retries the identical command. `opskit approvals wait <id>` (not human-only; it only reads the local record) lets an agent wait inside a normal tool call.

**A7. One pending request per machine.** *Replaces `max_pending` (default 3) in Decision 9.3 and Decision 11.* With one pending request per machine, a hijacked server has no second request to swap in under the owner's tap. A second blocked command is told that one request is already waiting. The same command again while pending returns the same request id and uploads nothing.

**A8. Trust material lives in its own file, which also holds the switch and the allowlist.** *Replaces Decision 8.1, and Decision 11's `daemon.remote_approvals` block in `profile.yaml`.* The file is `<data-dir>/approvals-trust.json`. It is written by compare-and-swap, refuses symlinks, keeps unknown keys, never lowers its version, and is added to the guard files (`guardFileNames` in `internal/policy/guardfiles.go`). It holds `enabled`, `rules`, the limits, `rp_id`, `origin` (taken from `cockpit_url` when trust is pinned) and the credentials. Only the gated verbs `opskit approvals trust` and `enroll` write it. `revoke` and `disable` need no gate, because they only reduce trust. `profile.yaml` gets no block, so there is nothing to pin and no second source of truth. Reason: the git-gate ledger is still written through a typed struct that drops unknown keys (`internal/gitgate/trust.go`, `updateTrustLedger`, which also forces version 2). As built, the origin and RP ID are pinned per credential, in each credential's entry, at enrolment, not once at the top of the file.

**A9. Remote tokens use their own file prefix.** *Amends Decision 7.1.* The name is `override-remote.<id>.json` in the same folder as terminal tokens. An older binary scans only names that start with `override.` (`scanTokens` in `internal/policy/override.go`) and so ignores them: it fails closed. The guard rule already covers the name. One remote token covers every finding of the one exact command it was approved for (`covers: [{rule_id, action_digest}]`). It is consumed through the existing claim protocol, in the same `Commit`.

**A10. Routes, tiers and display.** *Amends Decision 4.* Approve, deny and enrolment-complete need a new server tier, `RequirePerson`: a signed-in session with the server's Origin, and never a bearer token, the admin token included. (Today's `RequireOwner` in the Cockpit admits the admin token and a session; person-only checks live in handlers.) The daemon reads with the read token at the API base URL and writes with the machine token at the ingest base URL, as every route does today (`cockpitapi/routes.go`). Uploaded requests carry the repository's folder name and the working folder relative to it, never an absolute path. From contract 1.10 a request also carries the pinned RP ID and the machine's credential ids, as hints for the browser's passkey prompt; the server stores and returns them without checking them, and the machine never trusts them back. The capability is `approvals` and the wake event is `approvals` (its data is the request id), both in contract 1.9. The stream stays wake-only.

**A11. The admin token can read, and nothing more.** On approvals, the admin token can do what the read tier does, read the queue. It can also upload a request, but only for a machine id that holds no machine token at that moment; for an id that holds one it gets 403 and nothing is stored. An id holds a machine token once the server has issued one for it, until the owner removes that machine from the server; a revoked, expired or never-used token still counts, and when in doubt the id counts as a real machine. The server records each request's uploader (`machine` or `admin`) from the credential, never from the body, and the pending and hourly limits count each uploader apart, so admin uploads never use up a machine's own limits, not even ones made before the id got its token. This assumes the admin token can neither issue nor revoke machine tokens nor remove a machine (ADR-0007 Decision 7.2: the server binary's own command issues them); an HTTP route for that on the admin tier would undo this rule. A screen marks an admin upload plainly as not from an enrolled machine, and no machine acts on a request it did not upload itself (V1). The admin token never decides, never reports a status and never creates an enrolment. It cannot approve, deny or complete an enrolment. Approve is refused twice over: the route is person-only, and no token can make a passkey signature. Deny is person-only too, although a deny is harmless, so that decisions follow one rule. The fail-safe local deny is `opskit approvals deny`. This differs from rooms, where the admin token is a second owner. The reason: on an agent machine every bearer token can be read (F12), so a token must not be able to decide.

Other decisions made while planning, with reasons, are not owner choices:

- No `opskit approvals approve` alias. `opskit override` is the terminal path, and every denial prints it. *Answers Open Question 3.*
- Request lifetime 5 minutes (60 to 900 seconds). Token lifetime 120 seconds (30 to 300).
- The server shows the repository name and the relative folder only.

### The flow that will be built

Before anything happens, the machine state is `armed` (the Decision 11 states, computed from the trust file and the daemon's `<data-dir>/approvals/state.json`). Otherwise no request is ever created.

1. **The agent runs a command.** The harness calls `opskit hook <harness> PreToolUse`. `Decide` runs as today.
2. **Floor verdict.** Allow: nothing changes. Deny: the hook checks, locally and with no network, that every finding is overridable, is in the trust file's `rules`, and is not on the never list (permanent rules, `analysis-budget`, `unparsed-shell`, `indirect-shell-exec`, `pipe-to-shell`); that the text passes the plain-text gate; that the payload has a session id; that no other request is pending on this machine; that the hourly limit is not reached; that this exact command is not in a refusal cooldown; and that the state is `armed`. If any check fails, the denial is today's denial plus one line: "phone approval: not offered (<reason>)". With no trust file the denial is byte-identical to today's.
3. **Request created.** The hook writes `<data-dir>/approvals/inbox/<request_id>.json` (atomic, `0600`): tool, exact text, paths, cwd, repo root, harness, session id and a 16-byte nonce. It computes the challenge (Decision 2 plus A5's fields). The denial names the request id, an 8-character approval code, the expiry, "run `opskit approvals wait <id>`, then retry the identical command", and the terminal override command, still printed whole.
4. **To the server.** The daemon reads the inbox once a second while enabled. It refuses a repo root that is not in `repos.json`, re-runs `Decide` with no overrides folder, recomputes every digest and the challenge from its own reading, and keeps only the nonce and the id from the file. It writes `approvals/requests/<id>.json` (`pending`), appends `requested` to `approvals/audit.jsonl`, and sends `POST /v1/approvals` with the machine token. On failure it retries until the request expires.
5. **The owner sees it (phone first).** The server stores the request, unchanged from then on, and sends an `approvals` wake. The Approvals nav item shows its dot (never a count). One card per request shows: the machine's label, the repository name, the folder within it, the harness and a short session id; the rules in words ("force push", "push to a protected branch"); the **whole command** in a monospace box that wraps and never scrolls sideways, with its length in characters; and the approval code, with "expires in m:ss" counted from the machine's expiry and a note when the server and machine clocks differ by more than 30 seconds. "Approve with passkey" is enabled only once the end of the command box has been on screen. "Refuse" is always enabled. There is no "approve all".
6. **Approve.** The page calls `navigator.credentials.get` with that request's challenge, the pinned RP ID, this machine's credential ids and `userVerification: "required"`. The person unlocks the passkey. The page posts the raw assertion (session cookie and Origin). The server stores it and sends a wake. The card says "Sent; waiting for <machine> to check it". **Refuse** is a person-only post; the card says "Refused".
7. **Back to the machine.** On the wake, or on the poll timer, the daemon asks the server for this machine's decided requests. For a refusal it marks the record `denied` and starts the 15-minute cooldown. For an approval it runs V1 to V10 against its own record and the trust file, moves `pending → approved` once, writes `override-remote.<id>.json` with expiry `min(request expiry, now + 120 s)`, and reports `applied`. A failed check is reported as `rejected(Vn)`. The server shows it, and `doctor` flags the disagreement.
8. **Waiting.** No hook waits. `opskit approvals wait <id>` reads the local record once a second, up to `--timeout` (default 120 s, at most 600 s). It prints one line: approved (retry now), refused, expired, or still waiting.
9. **What the agent sees.** The agent retries the identical command. `Decide` finds the remote token. `CheckOverrides` re-verifies the signature against the current trust file (so revocation works at once), checks that the command digest is equal (text, cwd, repo, session, tool, harness), checks the expiry, and claims the token in the same `Commit`. Result: allow. The daemon reports `consumed`. **The machine, not the server, makes every final check.**
10. **What is logged.** Locally, in `audit.jsonl`: requested, dropped(reason), uploaded, approved-verified(credential, flags, counter), token-written, consumed, expired, denied(source), rejected(check), enrolled, revoked, pinned. On the server: the request, its decision and each status, as the independent copy.

| Case | What happens |
|---|---|
| Owner is slow | The request expires at the machine's clock (default 5 minutes, at most 15). A later approval is `rejected(V1)`. The card says "expired before the machine got your answer". The wait prints "expired"; the agent can ask again. |
| Owner refuses | The record is `denied`, that exact command is in a 15-minute cooldown, and the wait prints "refused by the owner". A retry is denied with "refused at hh:mm; ask a person". |
| Machine offline | The request is kept locally and its upload retried until expiry. An answer that arrives later is pulled on return and checked. Past expiry, it is rejected. The card shows when the machine was last seen. |
| Cockpit unreachable | The state becomes `present-inert` (the daemon's state file goes stale after twice the poll interval). No new requests; today's denial plus one line. |
| Two requests at once | The second is not created. Its denial names the waiting request. Machines are independent of each other. |
| Same command twice | While one is pending: the same id, no new upload. After approval: the retry uses the token. |
| Session ends while waiting | The token is bound to that session id, so no other session can use it. It expires within 120 seconds and the daemon reports `expired`. |
| Phone revoked while pending | `rejected(V3)`, or at consume a failed re-verification: deny. |

Which harnesses can take part:

| Harness | Hook timeout | On timeout | Evidence |
|---|---|---|---|
| Claude Code | `hooks.timeout_seconds`, default 10, at most 60 | blocks (`onFailure: block`) | documented (ADR-0009 C15), not measured |
| Gemini CLI | the projected value (ASSUMED the same) | not known | documented only, not probed |
| Antigravity | the same | the command runs | measured, macOS and Windows |
| Codex, OpenCode, Kimi, Grok, Hermes, T3 | no hook projected (diagnostic in the README) | none | no floor, so nothing to approve; `doctor` names these as `absent` for approvals |

### Threats and answers

| Threat | What it gets | Why not more | What is left |
|---|---|---|---|
| Stolen machine token | Uploads requests as that machine; reports status | No local record, so `rejected(V1)`; approve and deny are person-only; no passkey | Fills the server's pending slots for that machine (denial of service). Can end its machine's pending requests, and can write the server's record of the outcome first. Revoke the token. |
| Stolen read token | Reads the queue: command text, repository name, relative folder | Phone requests pass `redact.DLP` unchanged, so no credential-shaped text; no absolute paths | Command texts are visible to every reader, as everything on the server already is |
| Stolen admin token | Reads; uploads requests for machine ids that hold no machine token | Cannot approve, deny, report a status, create or complete an enrolment (A11); no passkey; an upload for an id that holds a machine token is 403, and the limits count each uploader apart, so it cannot fill a real machine's slots or hour, even for an id that gets its token later | It can make cards for ids that are not machines. The screen marks them as admin uploads and no machine acts on them. Revoke the token. |
| Stolen login secret or session | Person routes | Approve still needs a user-verified passkey signature from a key pinned on that machine | It can refuse requests. With an enrolment open at the terminal it could register its own key, but the person at the terminal compares the fingerprint and types the code. |
| Hostile agent on the same machine writes its own approval | Nothing | It cannot sign. A forged `override-remote` file fails the signature check. The trust file and the approvals folder are guard files. | It can already forge a terminal token, or rewrite the trust file with a script (SECURITY.md, limits 1 and 9). Phone approval adds no new way and closes none. |
| Replayed approval | Nothing through the commands the floor reads; through a form it does not cover or a script, the same approved call once more | The challenge binds request id, machine id, nonce and expiry; the record moves `pending → approved → consumed` once; claim-file single use; the server's copy is ignored; two applied records for one call allow nothing | A script or another program running as the same user, or an agent's command in a form the floor does not cover (SECURITY.md, limits 1 and 9, and "Not covered" under the guard's files), can put an applied record back after its use; the daemon then writes its token again and the same approved call is allowed once more, within the request's lifetime. It can also put back an emptied or older `limits.json`, which resets the hourly count and the refusal cooldown. The single use and the limits rest on the policy floor guarding the approvals folder: it refuses the commands it reads that write the folder or a file in it, or make a link that names one; code alone cannot defend a file the same user can write. It is never a different call. |
| Command changed between ask and run | Nothing | The command digest covers the exact bytes, paths, cwd, repo, tool, harness and session, and the hook recomputes it at retry. A request is offered only where the shell that runs the text was measured (today Antigravity's `run_command` on Windows), so no Linux or macOS host and no other harness is offered, and `opskit doctor` says so | Nothing |
| Look-alike command on screen | Nothing | Printable ASCII only, one line, at most 1,024 bytes, full text shown before approve is enabled, length shown, the rules in words | Deceptive plain ASCII (a branch named like another) still rests on the person reading |
| Prompt fatigue | Nothing | One pending request per machine; 10 an hour per machine; a 15-minute cooldown after a refusal; a passkey unlock for every approval; no batch | A person who taps without reading |
| Wrong or hostile server | It can delay, refuse to deliver, and show false text for the one real pending request. With session starts or relay turns on, it can start or prompt a session, which is offered like any other (O4), have it try a command the owner listed, and show false text for that one pending request | It cannot invent a request (V1), cannot sign, and cannot swap the request under the tap (one pending). The machine checks everything. | It can **mislabel**, as the residual-risk section describes. What still stands between it and an approval is the owner's list of rules (O5), the limits (one pending request, 10 an hour, the cooldown after a refusal) and the person reading the request before the passkey unlock. See the sentence below and O1 and O4. |
| Network attacker | Nothing | TLS; the signature binds origin and RP ID (V6, V7) | Denial of service |
| Push service (the browser maker's), with web push on | When each request arrives; the server's address, its public key and its contact (`--web-push-contact`, by default the public origin); the device's subscription | The push is encrypted for the browser (RFC 8291) and padded to one size; it carries the request id, the expiry and the machine id, and no command, repository, folder or approval code; a push grants nothing | Timing metadata. It can delay or drop a push, and then the owner is not told (the Approvals nav dot still shows on the page). |
| Stolen push subscription (a backup, the database) | Nothing, without the server key | The push service refuses a message not signed by the key the subscription was made with (RFC 8292) | The server key is derived from the session key, so with the session key too: notifications on the owner's devices (noise, lures), and still no approval. With a new session key the server removes every subscription at start, and each browser drops its old one the next time its Approvals view opens. |
| Hijacked Cockpit, with web push on | Reach and timing: it serves the service worker, so it can show any text on the owner's devices at any hour and bring up its own page on a tap | It still cannot invent a request (V1), sign, or swap the one pending request (A7); a notification has no buttons and approves nothing | Timed lures towards the one real pending request, shown with false text: the mislabelling of the residual-risk section (O1), now with timing. Web push is **not** an out-of-band channel. |
| Stolen session or login secret, with web push on | It can add its own device, and so learn when requests arrive, or remove the owner's devices | The device routes are person-only; a device it adds is told nothing the queue does not already show; a removed device is gone from the device list | Silencing: the owner is not told until they look. After changing the login secret, run `ops-cockpit web-push forget --all` and turn notifications on again on each device. |
| Request forgery through the push endpoint (the browser hands the server the URL to call) | A person-tier caller can make the server send small encrypted POSTs to a public HTTPS host on port 443 | The URL must be `https` on port 443 with a DNS name as its host; when the socket connects, the address must be public unicast and outside the server's own networks; no redirects, no proxy; at most 10 devices; the page's device list shows a fixed failure word, never the push service's HTTP status | Small POSTs to at most 10 public hosts: one for each request a machine uploads, plus test pushes (one per device every 30 seconds, at most 10 a minute for the whole server, `429` beyond). A public address range routed to the server's network other than through one of its interfaces is not refused; an egress firewall closes that. |
| Hostile agent, through its machine | It chooses when the owner's phone buzzes, by causing real blocked commands | Fixed text, with only the machine id; a push only for a new pending request; one pending request per machine, ten an hour, the 15-minute cooldown after a refusal | Fatigue at night. Use the phone's own focus or do-not-disturb settings. |
| Stolen admin token, with web push on | No push | Only a request uploaded with a machine token is pushed | Nothing beyond the "Stolen admin token" row |
| Someone who sees the lock screen | That a request is waiting, when it expires, and the machine id after the fixed label "From machine:" | The text is fixed: no command, repository, folder, approval code or label | That a request exists, and which machine id asked |

**The sentence for the owner:** *The Cockpit cannot approve anything by itself, but you must trust it to show you the true command. A Cockpit that has been taken over could show you a harmless command while you approve the real pending one.* What that means in each deployment shape of the Cockpit's deployment guide:

- **A. One machine on loopback:** phone approval is not offered (`absent`). No phone reaches it; use the terminal.
- **B. A private network with a TLS front:** you trust the server host and the front, both on your own network.
- **C. A public host:** you trust that host **and every proxy or tunnel that terminates TLS in front of it**, because they serve the page you approve on.

A passkey needs a DNS name and a certificate that browsers trust. In shape B that can be the mesh VPN's name; in shape C it is the public name.

**Web push (O6) adds no authority.** A notification grants nothing and has no buttons: a tap only opens the Approvals view, where approving still needs the whole command on screen and the passkey unlock. Web push is **not** an out-of-band channel: the service worker that writes the notification is served by the Cockpit itself, so it does not narrow "what you see is what you sign", and that row of the residual-risk table stays as it is.

### Contract 1.9, in shape only

The wire contract (`cockpitapi`, today 1.8) gains version 1.9: the capability `approvals`, the wake event `approvals` (data: the request id only, never content), and these routes. Field-level types are fixed in the contract change, not here.

| Route | Tier | Notes |
|---|---|---|
| `POST /v1/approvals` | machine, bound to its id; admin only for an id with no machine token | Same id and same body: 200. Same id, different body: 409. Another machine's id: 403. Admin for an id that holds a machine token: 403. The server sets `uploader` from the credential; the pending and hourly limits count each uploader apart. From 1.10 the body also carries `rp_id` and `credential_ids` (required; hints for the browser's prompt, stored and returned as sent, checked against nothing; another value under a held id is 409). |
| `GET /v1/approvals` | read or person | Filters `machine_id`, `state`, `limit` (at most 100). |
| `GET /v1/approvals/{id}` | read or person | 404 for an unknown id. |
| `POST /v1/approvals/{id}/approve` | **person** | Stores the raw assertion as sent. 409 if already decided. |
| `POST /v1/approvals/{id}/deny` | **person** | 409 if already decided. |
| `POST /v1/approvals/{id}/status` | machine, own requests only | `applied`, `consumed`, `expired`, `rejected(Vn)`. `denied` from the machine, for `opskit approvals deny`, stays (Decision 4). Another machine: 403. |
| `POST /v1/approval-enrolments` | machine, bound to its id | An enrolment intent. |
| `GET /v1/approval-enrolments/{id}` | read or person | Includes the completion once done. |
| `POST /v1/approval-enrolments/{id}/complete` | **person** | 409 if already completed or expired. |

Limits: command text 1,024 bytes of printable ASCII (the server refuses anything else with 400, mirroring the plain-text gate); three pending requests per machine on the server (the machine's own limit is one); ten requests per machine per hour (429); both counted per uploader; lifetime at most 900 seconds; small caps on every assertion field and on the device label; enrolment lifetime at most 600 seconds; one open enrolment per machine (409); five enrolments per machine per hour (429). Conformance cases cover each route, the token tiers (approve and deny refused for read, machine and admin tokens and for a session without Origin), first-decision-wins, byte-identical storage of the assertion and the text, the limits except two, and the wake event carrying only an id. Two limits have no case, because the suite has one machine, which holds a token from the start: the hourly enrolment limit (only a machine token makes an enrolment) and the per-uploader count of the request limits (the admin token never uploads for that machine). When a server advertises `approvals`, those cases need a login secret and may not be skipped.

### Slices

| # | Repo | Content |
|---|---|---|
| S0 | kit | This amendment. The ADR stays Proposed. |
| S1 | kit | Hook side, local only: trust-file reader, plain-text gate, session ids for the three harnesses, command digest, eligibility checks, inbox write, denial text; `opskit approvals status/list/show/deny/wait/trust`; guard files; a `doctor` row. Nothing can approve yet. |
| S2 | kit | Contract 1.9 in `cockpitapi`: types, routes, limits, capability, event; conformance cases and fake-server self-tests. |
| S3 | kit | `internal/approvals`: challenge, V4 to V10, registration checks, trust-file writer; `opskit approvals enroll/revoke/disable`. |
| S4 | cockpit | Pin the kit at S2; storage; the `RequirePerson` tier; routes, limits, wake event. |
| S5 | cockpit | Web: the Approvals view (phone first), the enrolment view, the nav dot, the WebAuthn calls, approve enabled only after the full text is shown. |
| S6 | kit | Daemon: inbox loop, upload, pull, V1 to V10, remote token write, status reports; remote-token matching in `CheckOverrides` and `Commit`; `doctor` `armed` and `live`; `opskit approvals test`. |
| S7 | both | Live proof on the real path (a real phone, Claude Code and Antigravity on Windows, each decision read back from the machine's audit log); SECURITY.md and README text; the owner decides whether to accept this ADR. |

S1 and S2 can be built side by side. S3 needs S2's types. S4 needs S2 merged. S5 needs S4. S6 needs S1, S2 and S3. S7 is last. Nothing approves anything until S6 is merged, a phone is enrolled, and `opskit approvals trust` was run at the terminal.

### Open decisions for the owner

The owner decided these on 2026-12-21 ([below](#the-owners-decisions-2026-12-21)). The table keeps the options as they were put.

| # | Choice | Options | Recommended | Cost |
|---|---|---|---|---|
| O1 | Trust the Cockpit's screen (the sentence above) | (a) accept, with one pending request per machine; (b) also require the owner to compare the approval code with the agent's own screen | (a) | (b) needs a second screen beside the phone, which defeats remote use. (a) leaves mislabelling of the one pending request possible on a hijacked server. |
| O2 | Synced passkeys (phone passkeys backed up to a cloud account) | (a) allow, and record the backup flags; (b) device-bound keys only | (a) | With (a), whoever takes over that cloud account holds the key. (b) rules out most phone passkeys (ASSUMED). *Answers Open Question 4.* |
| O3 | Enrolment on trust-on-first-use | (a) accept: enrol only right after checking the deployed server; (b) wait for hardware attestation | (a) | (a): a server hijacked at enrolment time can plant its own key. (b): needs CBOR and vendor roots, which is large and not standard library. *Answers Open Question 1.* |
| O4 | Phone approvals on a machine that also takes relay turns and daemon starts | (a) allow, but refuse requests from sessions the daemon itself launched (a marker in the launched harness's environment, which an agent cannot change in its parent); (b) refuse to arm while relay or starts are on; (c) allow everything | (a) | (a) does not cover a human-started session that received a relay turn: a hijacked server can still prompt it. (b) makes rooms and phone approvals exclusive on a machine. *Answers Open Question 5.* |
| O5 | Which rules may be phone-approved, and the default | (a) none by default; the owner lists any of `git-force-push`, `git-protected-push`, `git-destructive-worktree`, `git-no-verify`, `destructive-fs`; (b) the git rules by default | (a) | One terminal step per machine. `destructive-fs` deletes files that a push cannot bring back. *Answers Open Question 2.* |
| O6 | How the owner hears about a request | (a) not at all in v1: the nav dot only; (b) web push (a service worker and a CSP change; the browser maker's push service sees timing); (c) an outside notifier | (a), then (b) as its own design | (a): the owner must look at the page. |
| O7 | RP ID | (a) the exact Cockpit host; (b) a parent domain | (a) | Moving host means enrolling every phone again on every machine. *Answers Open Question 8.* |

Open Questions 6 (token custody) and 7 (quorum) are unchanged and stay out of scope for this build.

### The owner's decisions (2026-12-21)

- **O1, (a):** the Cockpit's screen is accepted, with one pending request per machine.
- **O2, (a):** synced passkeys are allowed; their backup flags are recorded.
- **O3, (a):** enrolment is trust on first use.
- **O4, (c):** every session is offered, the ones the daemon launched (a session start or a relay turn) included. The daemon still marks the sessions it launches (`OPSKIT_DAEMON_SESSION`); the mark is a fact about the session, recorded in the local request record and its audit line, and never a reason to refuse. The upload of contract 1.10 has no field that can carry it, so the phone screen does not show it; that would be a contract change, decided separately. What this costs is in the threat table's "Wrong or hostile server" row and in the residual-risk section.
- **O5, (a):** no rule may be phone-approved until the owner lists it, per machine.
- **O6, (b):** a browser push notification before the live test, as its own design. As built in the Cockpit, web push is off unless the server is started with `--web-push`, which needs `--approvals`; then the server sends one encrypted push to each subscribed browser when a request that a machine uploaded with its own token is stored pending. The push carries the request id, the expiry and the machine id, never the command, repository, folder or approval code, and a tap only opens the Approvals view: a notification approves nothing (the [threat table](#threats-and-answers) has its rows). The Cockpit's [`docs/reference.md`](https://github.com/hive-controls/ops-cockpit/blob/main/docs/reference.md) describes its routes, flags and limits, and its [`SECURITY.md`](https://github.com/hive-controls/ops-cockpit/blob/main/SECURITY.md) is where the Cockpit states its security limits.
- **O7, (a):** the RP ID is the exact Cockpit host.

### Not verified (ASSUMED)

- The Claude Code and Gemini CLI hook payloads carry `session_id`. That is from documentation, not read in code. Antigravity's `conversationId` was seen in one measured Windows payload, outside the repository.
- Gemini CLI receives the same projected timeout value as the other harnesses. Its timeout outcome is unknown.
- WebAuthn `getPublicKey()` and `getPublicKeyAlgorithm()` work in the phone browsers the owner uses; synced passkeys report a sign counter of 0; most phone passkeys are synced.
- A mesh VPN name with its certificate (shape B) is accepted as an RP ID by phone browsers.
- The PowerShell reader can report "no part read by name only" with a small change. The place where it falls back to name-only reading was seen (`internal/policy/powershell_judge.go`, `judgePSCommand`), not how the flag would travel.
- A strict bash shape check can be written on `mvdan.cc/sh/v3/syntax` in about 150 lines.
- Playwright's Chromium virtual authenticator works in the Cockpit's end-to-end setup.
- An agent cannot change the environment of the harness process that started it. O4 (a) rested on this; with (c), chosen, the mark decides nothing and is only recorded.
- Harness shell tools allow a call long enough for `opskit approvals wait` (default 120 s).
- Slice sizes are estimates.
