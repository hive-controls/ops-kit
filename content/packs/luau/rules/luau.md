# Luau Pack Conventions

## Type Mode & Boundaries
- Use `--!strict` on new modules where the project has adopted it (avoid blanket-converting legacy modules without testing) and define explicit exported types for module contracts and remotes.
- Keep shared, server, and client boundaries cleanly separated without leaking server secrets into replicated containers.

## Language & Runtime
- Never use `tick()` or `wait()`: use `os.clock()` for elapsed time, `os.time()` for persisted timestamps, `workspace:GetServerTimeNow()` for client-server sync, and `task.delay`/`task.wait` for scheduling.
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

## Marketplace, Avatar & Localization APIs
- `PromptBulkPurchase`: 20 items max, `Id` must be `tostring(assetId)`, and the field is `Type`; `PromptBulkPurchaseFinished(player, status, results)` returns string item IDs (`Completed`/`Aborted`/`Error`) and does not fire in Studio — trust per-item `Success` over stale immediate `PlayerOwnsAsset`.
- `AvatarEditorService:GetBatchItemDetails` omits deleted IDs rather than throwing (absence is the signal); Bundle queries return off-sale bundles.
- `MarketplaceService:GetProductInfo`: 400 = dead ID for its type, 404 = not that type; asset and bundle IDs are separate spaces, so 404 alone never proves deletion.
- `Translator:FormatByKey` formats numeric arguments as `%.2f`; stringify arguments first.

## UI & Studio Testing
- `Frame` + `ClipsDescendants` + `UICorner` does not clip children to rounded corners — use `CanvasGroup` + `UICorner`.
- `UIListLayout` sorts by `Name` unless `SortOrder = LayoutOrder` + explicit `LayoutOrder`, and overrides sibling `Position`.
- `UIStroke` on `TextButton` strokes text unless `ApplyStrokeMode = Border`.
- `UIPadding` on `ScrollingFrame` shifts scale-sized children without shrinking them.
- Invisible equal-`ZIndex` siblings intercept taps; assign scrims an explicit lower `ZIndex`.
- Derived axes (`AutomaticSize`, truncated grid math) can violate touch/size floors — enforce via `UISizeConstraint` or check `AbsoluteSize`.
- Never read `Camera.ViewportSize` at module load; note `Camera.ViewportSize` and `TouchEnabled` do not follow Studio's device emulator, and Studio plugin VM vs game VM have separate `require` caches.

## Tooling
- Run `selene` (`std = "roblox"`) and `stylua --check` as pre-commit/CI gates.
