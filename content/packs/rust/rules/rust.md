# Rust Pack Conventions

- Prefer Result/Option propagation (`?`, contextual errors) over `.unwrap()` / `.expect()` outside tests or proven invariants.
- Keep `unsafe` blocks minimal, isolated, and documented with explicit `// SAFETY:` invariants.
- Design ownership cleanly before reaching for interior mutability (`Arc<Mutex<_>>`) or excessive `.clone()`.
- Run `cargo clippy --all-targets` and `cargo test` after edits before claiming completion.
