# Electron Pack Conventions

## Renderer Isolation & Preload Surface
- Enforce `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and `webSecurity: true` on every `BrowserWindow`, `WebContentsView`, and `webview` (never enable `allowRunningInsecureContent` or `nodeIntegrationInSubFrames`); enforce a strict Content Security Policy without `unsafe-eval`.
- Keep `preload` scripts minimal and typed via `contextBridge.exposeInMainWorld`: expose only narrow, domain-specific methods, never raw `ipcRenderer`, generic `send`/`invoke(channel, ...)` passthroughs, or Node modules; return unsubscribe helpers for event listeners so renderers do not leak handlers.

## Main-Process IPC & Navigation Lockdown
- Treat all `ipcMain.handle` / `ipcMain.on` arguments as untrusted: verify `event.senderFrame` origin/URL (especially when windows can navigate or embed frames), validate payloads against explicit runtime schemas, and keep filesystem, subprocess, and credential operations gated in the main process.
- Lock down `will-navigate` and `setWindowOpenHandler` on every `webContents` to an explicit origin allowlist; only pass verified `https:` or `http:` URLs to `shell.openExternal` (reject `file:`, `javascript:`, and unvetted custom schemes).

## Packaging, Cross-OS Runtime & Verification
- Keep secrets out of renderer bundles and `app.asar` (ASAR contents are user-readable); handle both dev and `app.isPackaged` paths (`app.asar.unpacked`) when spawning helper binaries or loading native `.node` addons.
- Use `app.getPath(...)` and `path.join` for cross-OS storage, handle macOS `activate`/`window-all-closed` lifecycle differences explicitly, keep blocking sync I/O off the main event loop, and run typecheck, lint, and tests covering main/preload/renderer boundaries before claiming completion.
