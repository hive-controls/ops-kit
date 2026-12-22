# ADR-0011: Cockpit Passkey Sign-In — Separate Sign-In Passkeys, Registered with the Login Secret

- **Status:** Proposed. It stays Proposed until the live proof with real devices (slice P4) has measured what this ADR marks ASSUMED.
- **Date:** 2026-12-22 (the owner decided D1 to D9 on this date)
- **Scope:** How a person signs in to the Cockpit's web app with a passkey instead of typing the login secret: which passkeys may sign in, how one is registered, what the server checks, the rules that keep a machine credential from ever leading to a person's session, the states, the threats this changes, and the slices that build it. It amends [ADR-0007](0007-cockpit-v2-control-plane.md) Decision 7.3 (a second way to obtain the same session cookie) and the actor rows, threat rows and the owner's sentence of [ADR-0008](0008-remote-approval-queue.md). Nothing in this ADR is built yet.
- **Relates to:** [ADR-0008](0008-remote-approval-queue.md) (phone approval with passkeys, the kit's WebAuthn verifier in `internal/approvals`), whose approval rules this ADR leaves as they are.

Terms used below, once: a **passkey** is a WebAuthn credential, a key pair whose private half stays on an authenticator (a phone, a computer's built-in authenticator, or a hardware security key) and is used after a fingerprint, face or PIN check. A **synced** passkey is one the platform backs up to a cloud account (the passkey reports itself as "backup eligible"); a **device-bound** passkey never leaves its authenticator. A **ceremony** is one use of the browser's passkey API: a registration (`navigator.credentials.create`) or an assertion (`navigator.credentials.get`, which signs a challenge). The **RP ID** (relying-party id) is the domain a passkey is bound to. The **login secret** is the Cockpit's existing sign-in credential (ADR-0007 Decision 7.3). The **deployment shapes** A, B and C are the Cockpit's: A one machine on loopback, B a private network with a TLS front, C a public host (ADR-0008, "The sentence for the owner").

Claims are marked **VERIFIED** (read in the code of ops-kit and ops-cockpit at their v0.3.0 releases) or **ASSUMED** (inferred, or browser and operating-system behaviour not yet measured).

---

## Context

The Cockpit has one way for a person to sign in: the login secret, sent in `POST /v1/session` (ADR-0007 Decision 7.3). The deployment guide makes it with `openssl rand -hex 32`: 32 random bytes, 64 characters. A session ends after 30 minutes without a request (`--session-idle-timeout`) and 12 hours after sign-in (VERIFIED, ops-cockpit `internal/config`). Since phone approval exists (ADR-0008), the typical visit is a notification on the phone, a tap, and a sign-in screen, because the 30 minutes have passed. So a person pastes a 64-character secret on a phone at almost every approval. That is slow, it pushes people to keep the secret in a note or to lengthen the idle limit, and a page that collects a typed secret is what a look-alike site imitates.

A passkey is the natural answer: one tap and a face or fingerprint check, no secret typed, and a signature that is bound to the Cockpit's own address.

Three facts shape the design:

1. **The phone already holds a passkey for this address.** Approval passkeys (ADR-0008 Decision 10) are registered at the Cockpit's origin. But they are pinned and checked by each machine, not by the server, and a machine token can open an approval enrolment for its own machine id. If the server trusted approval passkeys for sign-in, a credential held by an agent on a machine could take part in making a credential that signs a person in (VERIFIED: no path leads from a machine token to a session today; sessions are created only after the login secret is compared).
2. **A registration with `attestation: "none"` proves only that the caller holds a private key.** It does not prove that the key lives on an authenticator, that a person was present, or that it is synced or device-bound: those bytes are whatever the key holder writes. The kit's approval enrolment is safe with the same checks only because a person at the machine's terminal compares a code and a fingerprint (ADR-0008 Decision 10, step 3). A Cockpit registration has no terminal, so something else must make it a person's act.
3. **A passkey prompt is today a cue.** A Cockpit that has been taken over can already raise a passkey prompt over the pending request's challenge (ADR-0008, the "Compromised SPA bundle" row and the residual-risk section). Today the person's defence is that a prompt is unexpected unless they pressed Approve. Once every visit starts with a passkey prompt, that cue is gone. This is the cost the owner accepted (D2).

---

## Decision

Add **sign-in passkeys** to the Cockpit: credentials of their own, registered only by a request that carries the login secret, checked by the Cockpit's sessions lane itself with the Go standard library, and producing the same session cookie the login secret produces. Passkey sign-in is off until the person switches it on from the Settings screen. The login secret stays.

### The owner's decisions (2026-12-22)

| # | Decision | Reason | Rejected alternative, and why |
|---|---|---|---|
| D1 | **Separate sign-in passkeys.** The server never trusts an approval passkey for sign-in, and a registration refuses an approval passkey (its user handle is not the sign-in user handle). | Keeps a machine credential from ever leading to a person's session (fact 1, and the two rules below). The owner sees two kinds of entry on the passkey sheet ("Cockpit owner @ …" beside "Approvals for …"). | **Reuse the approval passkeys**, or **register a sign-in passkey during approval enrolment**: either opens a path from a machine token to a session, and the first also needs each machine to tell the server which keys it pinned, a contract change. |
| D2 | **The lost cue is accepted, with a hardware key as an option.** With passkey sign-in on the approving phone, a Cockpit that has been taken over can turn a routine sign-in unlock into the approval of the one waiting request. The owner accepts this as the default. Approving with a separate device-bound security key is documented as the option for those who want the separation to be mechanical: today a procedure, not a setting (see "Approving with a separate security key"). | Passkey sign-in on the phone is the point of the feature; the separation that is mechanical costs a hardware key per approver. | **No passkey sign-in on the approving phone, only at a desk:** with synced passkeys a key made at the desk syncs to the phone (ASSUMED), so this holds only with device-bound sign-in keys and gives the phone nothing. |
| D3 | **Registering a sign-in passkey needs the login secret in the request itself**, compared in constant time and counted in the secret sign-in's own rate limit. The owner is told when a passkey is added: one line on the next sign-in of either kind, a web push when web push is on, and a log line. | A stolen session cookie, however fresh, cannot mint a lasting credential. A sign-in passkey then never outlives, and never exceeds, the secret that made it. | **A fresh secret session is enough** (for example under 10 minutes old): a stolen fresh cookie and any HTTP client would then mint a key that never expires, and no authenticator is needed (fact 2). The freshness check stays as an extra check only. |
| D4 | **A change of the login secret, or of the session key, ends every sign-in passkey.** The rows made under another secret are deleted at start-up, in the same transaction that ends that secret's sessions. | A person who changes the secret after an incident needs no second step. Deleting, not comparing at use, means setting the old secret again revives nothing. The fingerprint of the secret is keyed by the session key, so a new session key ends them too. | **Passkeys survive a secret change:** every "change the secret" instruction would then need "and remove every passkey" beside it. |
| D5 | **Synced passkeys are allowed for sign-in.** | Most phone passkeys are synced (ASSUMED); refusing them would rule out the phones the feature is for. This matches ADR-0008 owner decision O2 for approvals. | **Device-bound only:** refuses most phone passkeys. |
| D6 | **The login secret stays required.** Passkey sign-in cannot be switched on without one, and it is the way to add a passkey and the way back in. | One root of trust, not two: the secret already ends every session when it changes, and with D3 it is the only registration authority. | **A passkey-only server**, with a recovery code or a one-time sign-in link on the host: more mechanism, and a second root. |
| D7 | **Shape A (loopback) is allowed only on `http://localhost:<port>`, as a convenience.** | Browsers treat `localhost` as a secure context, so passkeys work there. | **Refuse loopback:** costs local users the convenience. It is labelled as convenience, not protection: in shape A an agent on the machine can read the database and key files and can already forge a session. |
| D8 | **The WebAuthn parser is shared through a public kit package, `webauthn`**, standard library only, taken out of the kit's approval verifier, bound by semantic versioning; ops-cockpit imports it beside `cockpitapi`. | One parser of security-relevant bytes, not two that drift. | **A separate Cockpit copy tested against the kit's vectors:** two parsers to keep alike. |
| D9 | **Passkey sign-in is switched on from a Settings screen**, by a person-only request that carries the login secret, not by a server flag. An operator command on the server host switches it off. | A person who is not a developer can turn it on where they already are, without a restart. Carrying the secret means a stolen cookie cannot switch it on. | **A server flag:** a restart each time, and a step only an operator can do. |

### Two rules that keep a machine credential from reaching a person's session

1. **A sign-in credential is written only by the registration route**, which needs a signed-in person (the `RequirePerson` tier, which refuses every bearer token, the admin token included) **and the login secret in the request**. Sign-in reads no table but the sign-in passkey table. *Enforced by* the router tier, the secret check in the handler, and a guard test that reads the code: only the registration route and the operator command write the sign-in passkey table, and no query of the sessions lane names an approvals table.
2. **No ceremony other than the sign-in page's own can produce a sign-in signature over a server sign-in challenge.** This protects against a sign-in signature obtained through another ceremony on the same page, for example an approval prompt the person answers in good faith. *Enforced by* three things. A sign-in challenge is longer than an approval challenge (`cockpitapi.ApprovalChallengeBytes` is 32; contract validation refuses any other size for an approval upload and an enrolment intent), so it can never be uploaded as one. It carries a fixed prefix and a label inside its authentication code, so a later redesign of either size cannot make them meet. And sign-in credential ids leave the server only in the two person-only answers (the registration challenge and the list), so no other caller can ask a browser for those credentials. The enrolment proof prompt already names only the new key (VERIFIED).

### Registration: checks in order

The first failure is the answer.

| # | Check | Refuses | Protects |
|---|---|---|---|
| R1 | A signed-in person (`RequirePerson`: a session and the server's Origin) | every bearer token; a request from another site | rule 1 |
| R2 | The login secret in the body, compared in constant time and counted in the secret sign-in's rate limit | a stolen session cookie on its own; guessing faster than sign-in allows | D3 |
| R3 | The session was made with the secret and is under 10 minutes old (extra check) | a passkey session adding more passkeys; an old session | narrows R2's window further |
| R4 | At most 10 sign-in passkeys | unbounded growth | the list stays readable |
| R5 | The registration's client data: type `webauthn.create`, the server's registration challenge bound to this session, the exact origin | a response made for another session, another purpose or another site | the challenge rules below |
| R6 | A proof assertion over a second challenge: its credential id equals the registered id, its user handle equals the server's sign-in user handle, and it passes sign-in checks S7 and S9 against the public key sent | a key the caller does not hold; a stored id that differs from the key; an approval passkey offered as a sign-in passkey | D1 |

What R6 proves, stated honestly: the caller holds the private key of the public key it sent, and signed this server's challenge for this RP ID with the flags it chose to report. It does not prove that the key is on an authenticator or that it is synced or device-bound. R2 is what makes registration a person's act; the passkey list shows "reported as synced", not "synced".

The creation options are `residentKey: "required"`, `userVerification: "required"`, `attestation: "none"`, one fixed sign-in user handle per server (16 random bytes, never changed, D4 included), a user name that names the origin with its port, and `excludeCredentials` listing the passkeys registered so far, so a second registration on the same authenticator does not overwrite the first (ASSUMED behaviour of authenticators, measured in P4).

### Sign-in: checks in order

| # | Check | Refuses | Protects |
|---|---|---|---|
| S1 | Passkey sign-in is on | everything while off (`404` on every route) | honest state |
| S2 | If an `Origin` header is present, it is the public origin | another site's page | the owner's own rate limit, and cross-site use |
| S3 | A per-address rate limit of its own (5 a minute) | floods | the secret sign-in's limit is not spent by passkey noise |
| S4 | Body at most 4 KiB, one JSON object | oversized or malformed input | the parser |
| S5 | Client data parsed strictly: type `webauthn.get`; the challenge has the sign-in length, prefix, purpose and a valid authentication code and is not expired; the origin is exactly the public origin; not cross-origin; no top origin | another ceremony's signature; an old challenge; another site; a framed page | rule 2 |
| S6 | The user handle is present and equals the sign-in user handle | an approval passkey, or a passkey for another server | D1 |
| S7 | Authenticator data: the RP ID hash is SHA-256 of the host; user present and user verified are set; no attested-credential data; "backed up" is not set without "backup eligible"; "backup eligible" equals the value stored | a passkey for another RP ID; a signature without a face, fingerprint or PIN check | the origin binding and user verification |
| S8 | The credential id is a registered sign-in passkey | a removed or unknown passkey | Remove works at once |
| S9 | The signature, with the stored key and the stored algorithm (ES256, EdDSA or RS256), never an algorithm read from the assertion | forgery; algorithm substitution | the core check |
| S10 | The challenge's nonce is spent, by an atomic test-and-insert, only after S9 passed | the same assertion used twice | replay |
| S11 | The signature counter is updated atomically and only forwards (0 stays allowed for passkeys that report 0) | a cloned authenticator whose counter works | clone detection where it exists |
| S12 | Any earlier session cookie of this browser is revoked, then the session is created and the cookie set | stacked sessions | one session per sign-in, as with the secret |

**Challenges.** A challenge is stateless: a fixed prefix, a 16-byte nonce, an expiry, and an authentication code over a fixed label, its purpose (sign-in, registration or registration proof), its binding (none for sign-in, the session for registration), the nonce and the expiry, under a key that is random for each process. The expiry is 120 seconds on the process's monotonic clock, so a step of the wall clock cannot revive a challenge, and a restart voids every challenge. Anonymous callers cause no database write. A nonce enters the spent set only after a valid signature, which only a key holder can make, so no caller can fill the set and there is no "server busy" path. This follows the Cockpit's existing rate-limit rule: no budget shared by every address, because an attacker with many addresses could spend it to keep the owner out. Two servers on one data directory (an overlapping deploy) refuse each other's challenges, so the person taps again; neither can replay the other's.

**What the page is told.** Three fixed answers, each telling the person what to do and disclosing only what the holder of that passkey already knows: "This passkey is not a sign-in passkey for this server" (S6), "This passkey was removed from this server" (S8 with the right user handle), and "Passkey sign-in failed" for everything else. An unknown credential id fails before the signature check, so a caller learns whether an id it already holds is registered; that is accepted. The log names the check that failed, never the assertion, client data, user handle, key or secret.

### Routes

The routes are the browser's own channel to its server, like the session cookie and web push: they are outside the `cockpitapi` contract, and `GET /v1/meta` advertises nothing new. Removing and listing sign-in passkeys also have the server's own operator commands, as web push devices do (ADR-0007 Decision 4.1).

| Route | Tier | Purpose |
|---|---|---|
| `GET /v1/passkey-sign-in` | none | `204` when on, `404` when off, so the sign-in page knows whether to show the button. It tells anyone who can reach the server that the feature is on, and nothing more. |
| `POST /v1/passkey-sign-in/challenge` | none: Origin rule, then the per-address limit | A sign-in challenge, with no credential ids. |
| `POST /v1/passkey-sign-in` | none: Origin rule, then the per-address limit | An assertion; `204` and the session cookie. |
| `POST /v1/passkey-sign-in/registrations/challenge` | person | The registration and proof challenges, the user handle and name, and the ids to exclude. |
| `POST /v1/passkey-sign-in/registrations` | person, with the login secret in the body | Registers one passkey (R1 to R6). |
| list, and `DELETE` of one registration | person | The list, with "added since your last sign-in"; removing one reduces trust, so any session may. Sessions made with a removed passkey end on their next request. |
| the Settings switch (D9) | person, with the login secret in the body | On or off. Switching on is refused, with the reason, when no login secret is configured, when the public origin was not set explicitly, when it is neither `https` nor `http://localhost:<port>`, or when its host is an IP address. |

Operator commands on the server host: list the sign-in passkeys (ids, added, last used, reported as synced; never a key), forget one or all, and switch passkey sign-in off.

### States

Reported in the sessions log line and on the Settings screen.

| State | When |
|---|---|
| `absent` | Passkey sign-in is off (the Settings row is absent, as after an upgrade, or switched off). |
| `present-inert` | On, with no sign-in passkey registered; the reason is said. |
| `armed` | On, with at least one sign-in passkey. |
| `live` | Armed, and a passkey sign-in succeeded in the last 30 days. |

### Approving with a separate security key (the option of D2)

This is the one way to make sign-in and approval mechanically separate. Approval keys live on another authenticator, a device-bound hardware security key; the phone's synced passkey is used only to sign in. Face ID on the phone then cannot produce an approval signature, because the approval key is not on the phone, and approving becomes its own physical act again: holding the key to the phone and entering its PIN.

Today it is a procedure, not a setting. VERIFIED in the kit: `opskit approvals enroll` prints whether the new key can be backed up to an account, `opskit approvals status` marks synced keys, and each approval checks the key's backup flag against the value pinned at enrolment. The procedure: at each machine's terminal, enrol only device-bound keys (two, the second as the spare), and revoke any synced phone passkey with `opskit approvals revoke`. An agent cannot change that, because enrolment is gated at the terminal and the policy floor refuses it in an agent's tool call. Nothing stops the person from enrolling a synced key later, though. Whether hardware keys work over NFC or USB with iOS Safari and Android Chrome is ASSUMED. Making it a setting (a per-machine "device-bound keys only" field set by the gated `opskit approvals trust`, in place of the compile-time constant `AllowSyncedPasskeys` in `internal/approvals`) would be its own small kit slice; it is not decided.

---

## Threats this changes

Each row: before (today), after, the mitigation, and what remains. Rows of ADR-0008 not listed here are unchanged.

| Threat | Today | After | Mitigation | What remains |
|---|---|---|---|---|
| **Cockpit taken over (the server or the page it serves)** | It can raise a passkey prompt over the pending request's challenge at any time. The person's defence is that a prompt is unexpected unless they pressed Approve. | A prompt is expected on almost every visit (30 minutes idle). Even a person who means to refuse unlocks a passkey first, and on such a Cockpit that unlock can be the approval of the one pending request. | One pending request per machine; the request must really exist on the machine; the owner's list of rules; the separate security key of D2. | **Weaker.** The person's only cue is lost. This is D2, accepted by the owner. |
| **Cockpit taken over, with web push on** | It can send a lure at any hour; the person still has to press Approve. | Push, tap, "Sign in with a passkey": its best-timed lure, and the unlock can be the approval. | The security key of D2; the phone's do-not-disturb settings. | **Weaker.** |
| **Prompt fatigue** | "A passkey unlock for every approval" is a deliberate act. | An unlock on every visit means less. | The security key of D2 restores a distinct act. | **Weaker.** |
| **Stolen unlocked phone, passcode known** | Needs a live session, or the secret (which may sit in the same keychain behind the same passcode, ASSUMED). | Passkey, then session, then the approval of a real pending request. | The owner's list of rules, one pending request, 10 requests an hour, the cooldown after a refusal; Remove in Settings or the operator command; `opskit approvals revoke` at each machine. | **Weaker** for an owner who does not keep the secret on the phone. |
| **Sync account taken over** | It holds the approval passkey, but needs the secret and network reach. | Network reach gives a session (every command text can be read) and an approval. | Shape B's private network; the security key of D2; D4 (change the secret). | **Weaker.** Shape C has no network boundary. |
| **Stolen session cookie** (for example read from the browser's store by a process of the same user, ASSUMED possible) | Acts until the idle or absolute limit; cannot approve. | The same. It cannot register a passkey, because that needs the login secret in the request (D3). | R2; the notice of a new passkey. | **The same.** |
| **Agent that drives a signed-in browser on the owner's machine** | Acts as the person while it does. | The same. Registering needs the secret, which it sees only by watching a secret sign-in, and then it holds the secret already. | R2. | **The same.** |
| **Hostile TLS front (shape C)** | It learns the secret when it is typed, and can sign in to the real server until the secret changes. | It sees cookies, never a reusable secret. | The signature is bound to the origin and RP ID. | **Better.** |
| **Look-alike (phishing) site** | It collects a typed secret. | A passkey signs only for its RP ID, and the server checks the origin. | S5, S7. | **Better.** |
| **Stolen machine, read or admin token** | No path to a session. | The same: those tiers can read and do nothing new. | Rules 1 and 2. | **The same.** |
| **Anonymous internet callers** | Secret sign-in limited per address. | They can ask for challenges and send junk, but cannot fill the spent set (spent only after a valid signature); the Origin rule on the challenge route stops other sites spending the owner's limit. | Per-address limits; stateless challenges. | Phones on mobile data share IPv4 addresses with strangers, so others' noise can empty the 5-a-minute limit (an existing limit, now on the phone's path too). |
| **Database stolen or restored** | — | Public keys and credential ids leak; they would help only if rule 2's length separation were ever undone. Restoring an older database brings back passkeys removed after that backup, unless the secret also changed. | D4; change the secret after a restore that follows a removal. | Stated as a limit. |
| **Shape A** | — | Convenience only: an agent there can read the database and the key files and can already forge a session. | — | No protection is gained (D7). |

**The owner's sentence of ADR-0008 gains:** *With passkey sign-in on, a Cockpit that has been taken over can make any passkey unlock on its page, one meant to sign in or to refuse included, approve the pending request. Today it can raise that prompt too, but you would not expect it.*

The Cockpit's SECURITY.md is updated with the code (slice P2), not before: the server then checks passkey signatures, but only to sign a person in, against passkeys registered for sign-in with the login secret. It still never checks an approval's signature and never approves anything: the machine checks every answer against a challenge it computed and a key pinned at its own terminal.

## What this does not solve

- On a Cockpit that has been taken over: showing one command while the person approves another ("what you see is what you sign", ADR-0008), and, with sign-in on the approving phone, the harvest of the one pending approval from a routine unlock (D2).
- Two passkey prompts for an approval after 30 minutes idle (sign in, then approve).
- Attestation `none`: the server cannot tell a phone from a software key. The secret in the request bounds who may register, not what was registered.
- No copy detection for synced passkeys, which report a counter of 0 (ASSUMED).
- One owner only; no accounts.
- Removing a synced passkey ends it for every device on that sync account, and the keychain may still offer it; choosing it then gives "This passkey was removed from this server".

## Slices

Each slice is one pull request.

| # | Repository | Content | Independent review |
|---|---|---|---|
| P0 | ops-kit | This ADR, and the dated notes in ADR-0007 and ADR-0008. | No: the whole diff is read. |
| P1 | ops-kit | The public package `webauthn` (D8): strict client-data parse, authenticator-data parse, public key by algorithm, signature check, taken out of `internal/approvals`. Not behaviour-neutral: the approval verifier compares a 32-byte challenge, so the shared core returns the decoded challenge and each caller compares it. The approval checks V1 to V10 keep their names and their exact 32-byte challenge check; tests prove a 31-, 33- and 41-byte challenge is still refused there. Then a release. | **Yes**: the core of the approval verifier. |
| P2 | ops-cockpit | Pin P1. The sessions lane: the Settings switch and its refusals, storage, challenges, routes, R1 to R6 and S1 to S12, D4 at start-up, the notice of a new passkey, the operator commands, the states, the guard test of rule 1, a log leak test, and the docs (SECURITY.md, the reference). The Cockpit's invariant "`cockpitapi` is the only import from ops-kit" becomes "`cockpitapi` and `webauthn`". Every check has a test that fails without it. | **Yes.** |
| P3 | ops-cockpit (web) | The button on the sign-in screen; the offer right after a secret sign-in, which holds the just-typed secret in one variable in memory, never in page state, storage, a URL or a log, and drops it when the offer is taken or dismissed, when the page is hidden, or after 10 minutes; Settings → Sign-in passkeys (list, remove, "added since your last sign-in", the switch); the three failure lines; the push text. | **Yes**: the page now handles the secret. |
| P4 | both | The live proof: iPhone Safari and the Home Screen app, Android, desktop Chrome with a phone; record what each did in the Cockpit's deployment guide. Then the owner decides whether to accept this ADR. | No. |

## Not verified (ASSUMED until P4 measures it)

- The iPhone Home Screen app keeps its own cookies, and whether a passkey made in Safari is offered there.
- Hybrid sign-in (desktop Chrome showing a QR code for a phone's passkey) works for this RP ID; it needs internet on both devices.
- What the operating systems' passkey sheets show: the account names, and whether approval passkeys (registered as not discoverable) are offered at sign-in anyway.
- A passkey made at a desk syncs to the phone through the same account.
- A second registration with the same user handle on one authenticator overwrites the first; `excludeCredentials` prevents it.
- A removed synced passkey is still offered by the keychain (hiding it needs the WebAuthn Signal API).
- Synced passkeys report a signature counter of 0, and most phone passkeys are synced.
- A process of the same user can read a browser's cookie store (newer Chrome builds on Windows add app-bound encryption; other browsers and systems differ).
- Hardware security keys over NFC or USB work with iOS Safari and Android Chrome.
- Playwright's virtual authenticator works in the Cockpit's browser tests.

## Greenfield against precedent

A clean design would make a passkey the main credential, with a recovery code. This ADR keeps the login secret instead (D6): it already ends every session when it changes, and with D3 it is the one registration authority, so there is one root, not two. It follows precedent in the lane (the sessions lane owns sign-in), the standard-library cryptography (as the kit's approval verifier and the Cockpit's web push), the operator commands (as `web-push forget`), the routes outside the contract (as web push), and the four states. It departs from precedent in three places, each stated: the server now verifies a signature, for its own sign-in only; ops-cockpit gains a second kit import, so that one parser exists; and the page holds the secret briefly, for the offer after a secret sign-in, which is why P3 has an independent review.

## Amends / Relates

- **[ADR-0007](0007-cockpit-v2-control-plane.md) Decision 7.3:** a second way to obtain the same session cookie. It is not a second `Verifier` profile in Decision 7.4's sense: the verifier set is unchanged, and a passkey sign-in mints the cookie the login secret mints. Decision 7.3's premise, "holding the admin bearer does not yield a human session", is kept and extended by rules 1 and 2.
- **[ADR-0008](0008-remote-approval-queue.md):** the actor rows "Stolen human session cookie", "Compromised Cockpit server" and "Compromised SPA bundle", the threat rows "Prompt fatigue", "Wrong or hostile server" and "Hijacked Cockpit, with web push on", and the owner's sentence change as the threat table above says. Its alternative "Server-side passkey verification only" stays rejected as an approval factor: sign-in verification approves nothing.

## Consequences

- A person signs in with one tap and a face, fingerprint or PIN check; the login secret is typed only to add a passkey, to switch the feature on, or to get back in.
- A sign-in passkey never outlives the login secret that registered it, and no bearer token can register, use or switch on one.
- With passkey sign-in on the approving phone, the cue that protects an approval on a Cockpit that has been taken over is lost; the owner accepted that, and the separate security key is the documented way to get mechanical separation back.
- ops-kit gains a public, semantic-versioned `webauthn` package, and ops-cockpit a second allowed import.
