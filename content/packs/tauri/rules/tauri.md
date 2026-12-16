# Tauri v2 Pack Conventions

## Capabilities & Security Boundaries
- Scope every capability file under `src-tauri/capabilities/` to explicit window labels and least-privilege plugin permissions; never grant wildcard `fs`, `shell`, or `http` scopes or attach privileged capabilities to remote/untrusted URLs.
- Keep a strict `app.security.csp` in `tauri.conf.json` (avoid `unsafe-inline` and `unsafe-eval` scripts); when enabling `assetProtocol`, restrict `assetProtocol.scope` to explicit app-owned directories rather than `**` and never expose user-home or credential trees.

## Typed IPC & Concurrency
- Treat every `#[tauri::command]` payload from the WebView as untrusted input; validate paths, bounds, and state transitions in Rust before acting.
- Define explicit `serde::Serialize` / `serde::Deserialize` structs/enums for command inputs, outputs, and errors (mapping failures to structured serializable error types) instead of ad-hoc `String` errors or `.unwrap()` / `.expect()` panics across the IPC boundary.
- Keep the main/UI thread non-blocking: make I/O-, crypto-, or CPU-heavy commands `async` (or offload blocking work via `tauri::async_runtime::spawn_blocking`), and never hold synchronous `std::sync::Mutex` guards across `.await` points.

## Cross-OS Parity & Verification
- Resolve app config, data, cache, and resource paths via `app.path()` (`PathResolver`) instead of hardcoded home paths or OS-specific separators; guard platform-specific window, tray, and menu code with `#[cfg(target_os = "...")]` and account for WebView2 (Windows), WKWebView (macOS), and WebKitGTK (Linux) differences.
- Verify both sides before claiming green: run `cargo clippy --all-targets` and `cargo test` for `src-tauri/` alongside the frontend typecheck, linter, and test suite.
