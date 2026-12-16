# CI Light Pack Conventions

- Keep local and CI feedback fast: run formatter/linter checks, static analysis or typechecking, and targeted unit tests before every commit.
- Prefer a single deterministic CI job on PRs and main that runs from a clean checkout without hidden machine state.
- Avoid flaky network calls in unit tests; inject fakes/loopback servers cleanly.
- Never silently skip failing checks or disable assertions to turn a build green.
