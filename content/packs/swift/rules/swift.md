# Swift Pack Conventions

- Prefer Swift concurrency (`async`/`await`, actors, `Sendable`) and explicit actor isolation over ad-hoc locks or main-thread assumptions.
- Handle optionals safely (`guard let`, typed errors); avoid force unwraps (`!`) in production code paths.
- Keep UI state unidirectional and modular; verify both light/dark and accessibility dynamic type where applicable.
- Run `swift build` / `swift test` (or `xcodebuild test`) and verify cleanly on target SDK.
