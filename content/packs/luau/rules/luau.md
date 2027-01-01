# Luau Pack Conventions

## Type Mode & Boundaries
- Use `--!strict` on new modules where the project has adopted it (avoid blanket-converting legacy modules without testing) and define explicit exported types for module contracts and remotes.
- Keep shared, server, and client boundaries cleanly separated without leaking server secrets into replicated containers.

## Language & Runtime
- In Server Authority callbacks bound with `RunService:BindToSimulation`, use `time()` for simulation logic. It stays synchronized across client and server and rewinds during resimulation.
- Elsewhere, use `os.clock()` for elapsed time, `os.time()` for persisted timestamps, `workspace:GetServerTimeNow()` for client-server sync, and `task.delay`/`task.wait` for scheduling. Avoid `tick()` and `wait()`.
- Guard `task.spawn` and event connections against leaks on instance destroy (`Destroy` cleanup / janitor pattern), and guard every delayed `:Destroy()` with `if inst and inst.Parent then inst:Destroy() end` — never assume an instance survives a delay.
- Never use `cond and nil or x` when the true arm can be `nil` or `false`; use `if cond then a else b`.
- `task.spawn(fn)` runs synchronously until its first yield, and `WaitForChild` does not yield when the child already exists — avoid dual-effect "ready" handshakes that double-invoke; use one effect and one fetch.
- Luau constructors silently accept wrong types (e.g., `UDim.new(0, UDim.new(...))` yields garbage); helpers accepting numbers or tokens must branch explicitly on `typeof()`.
- Weak-key tables (`__mode = "k"`) keyed by `Instance` can drop entries during GC while the instance is still alive.

## Remotes
- Validate all client-to-server `RemoteEvent`/`RemoteFunction` payloads server-side (rate limits, bounds, ownership, authorization).
- Numeric dictionary keys arrive as strings across `RemoteEvent`/`RemoteFunction` (arrays are unaffected); re-key with `tonumber` at ingestion or contract on string keys.
- Creating a Remote that already exists in the place file leaves duplicate same-named instances (`WaitForChild` binds the first, risking silent infinite `InvokeServer` yields); adopt and bind existing instances, create only when absent, and never `:Destroy()` remotes a client may hold.
- Use a burst-sized token bucket (serving cache hits without spending tokens) instead of a flat per-player cooldown that starves parallel invokes; serialize callers sharing a per-player generation counter at the boundary; bound client invokes with a deadline/retry state.

## Localization
- `Translator:FormatByKey` formats numeric arguments as `%.2f`; stringify arguments first.

## UI & Studio Testing
- `Frame` + `ClipsDescendants` + `UICorner` does not clip children to rounded corners — use `CanvasGroup` + `UICorner`.
- `UIListLayout` sorts by `Name` unless `SortOrder = LayoutOrder` + explicit `LayoutOrder`, and overrides sibling `Position`.
- `UIStroke` on `TextButton` strokes text unless `ApplyStrokeMode = Border`.
- `UIPadding` on `ScrollingFrame` shifts scale-sized children without shrinking them.
- Invisible equal-`ZIndex` siblings intercept taps; assign scrims an explicit lower `ZIndex`.
- Derived axes (`AutomaticSize`, truncated grid math) can violate touch/size floors — enforce via `UISizeConstraint` or check `AbsoluteSize`.
- Never read `Camera.ViewportSize` at module load. Adapt UI to changes in `UserInputService.PreferredInput`. Touch support (`TouchEnabled`) can be true on touch laptops even during keyboard use. Whether `TouchEnabled` follows Studio's device emulator is unresolved.
- The Studio plugin VM and game VM have separate `require` caches.

## Tooling
- Run `selene` and `stylua --check` before committing and in CI. Use `std = "roblox"` for Roblox code. Selene 0.30.0 rejects string imports such as `require("@lune/fs")` with that standard. Lint Lune scripts separately with `std = "luau"` or exclude them from the Roblox lint pass.
