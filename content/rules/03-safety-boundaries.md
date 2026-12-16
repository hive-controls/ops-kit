# Safety Boundaries

- **Protected branches & history:** Never commit or push directly to protected branches (`main`, `master`, or repo-configured protected branches), never force-push without `--force-with-lease`, and never rewrite shared history.
- **Preserve user work:** Never discard, reset, or overwrite uncommitted user changes or untracked files without explicit confirmation.
- **Zero secret or PII leaks:** Never commit credentials, private keys, personal emails, personal home paths, or private/CGNAT IPv4 addresses. Never write resolved plaintext secret values into harness config files on disk (store secret references such as `env.NAME` or `bws:<id>` only).
- **Repo isolation:** Never modify files in sibling repositories or outside the authorized workspace without explicit instruction.
- **Defer gate syntax to hooks:** Do not memorize or pre-announce gate override syntax; let mechanical git-gates and policy hooks emit their exact error and override instructions only when triggered.
