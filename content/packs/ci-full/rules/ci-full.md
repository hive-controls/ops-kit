# CI Full Pack Conventions

- **Pre-Commit Parity:** Run full static analysis, concurrency/race-enabled tests where supported, dependency/lockfile verification, and cross-platform build checks where targeted.
- **Matrix & Release Discipline:** Verify all supported target platforms cleanly; validate release packaging dry-runs when build/release configs change.
- **Security & Policy Gates:** Enforce PII/secret denylist scanning, embedded schema/budget validation, and zero plaintext secrets in configs or test fixtures.
- **Honest Test Reporting:** Report exact scope, commands run, and any skipped or platform-filtered checks; never generalize a filtered run as full pass.
- **Regression Coverage:** Every bugfix or new invariant must add a focused automated test covering both happy-path and failure/boundary modes.
