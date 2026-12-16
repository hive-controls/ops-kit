# TypeScript Pack Conventions

- Enable `strict: true`; avoid `any` unless narrowing immediately via runtime type guards or schema validators.
- Validate untrusted external payloads (HTTP, webhook, CLI, storage) at the boundary before casting.
- Keep async cancellation/error handling explicit; avoid swallowed promises or unguarded fire-and-forget tasks.
- Dependency & npm safety: commit and honor the lockfile (`--frozen-lockfile` / `npm ci` in CI), prefer exact/audited dependencies, avoid running unvetted postinstall lifecycle scripts on untrusted packages, and keep tokens out of `.npmrc`.
- Run the repo's typecheck (`tsc --noEmit`), linter, and test suite after edits before claiming green.
