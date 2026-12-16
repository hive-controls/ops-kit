# React Pack Conventions

- Keep components small, single-responsibility, and accessible: use native semantic HTML (`button`, `dialog`, `label`) before ARIA workarounds.
- Colocate state with the component that owns it; derive computed values inline during render instead of synchronizing duplicate state in `useEffect`.
- Reserve `useEffect` strictly for external system synchronization (subscriptions, DOM APIs, timers) with complete dependency arrays and cleanup functions.
- Separate Server vs. Client boundaries explicitly where frameworks support them; avoid shipping heavy client bundles when static/server markup suffices.
- Only add `useMemo`/`useCallback` when profiling or referential stability requires it; verify key stability in lists (never array index for mutable lists).
