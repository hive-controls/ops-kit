# Private Fleet Overlay Seeding Guide

Keep **`ops-kit`** public and vendor-neutral while injecting your own machines, guards, model providers, custom **packs** (your Armoury mission loadouts), global rules, and global skills from a **private overlay repository** (e.g. `my-fleet`).

---

## 1. Scaffold & Register Your Overlay

Run one command from the directory where you keep your repositories:

```bash
opskit fleet init ./my-fleet
```

This creates a clean overlay directory and registers it under `overlays:` in your machine's `profile.yaml`:

```text
my-fleet/
├── README.md
├── .gitignore
├── fleet-index.yaml       # Machine topology, access hints, guards, local models
├── providers.yaml         # Cloud/local LLM & media providers (secret refs only!)
├── dispatch-targets.yaml  # Bus v2 repo seats & always-on bot targets
├── packs/                 # Private custom packs (or overrides of built-in packs)
├── rules/                 # Extra global rules compiled alongside core rules
└── skills/                # Extra global SKILL.md bundles synced across harnesses
```

Immediately initialize it as a **private** git repository so you can version and pull it on every workstation:

```bash
cd my-fleet
git init
git add .
git commit -m "chore: scaffold private fleet overlay"
```

---

## 2. Populate Private Fleet Metadata Safely

1. **`fleet-index.yaml`** — Declare your machines, roles, SSH/tailnet access hints, operational `guard:` notices (preserved verbatim even in `--delta` context), and `reach_for_first` heuristics.
2. **`providers.yaml`** — Declare your local inference hosts, cloud subscriptions, media endpoints, and `secret_ref` bindings (`env.*`, `bws:`, `keychain:`, `credman:`). **Never paste raw API keys.**
3. **`dispatch-targets.yaml`** — Declare your knowledge-library repo (`knowledge_repo:`) and any optional always-on bot or repo-seat targets used by `packs: [async-dispatch]`.
4. **`packs/<name>/`** — Bundle domain/stack-specific `rules/*.md` and `skills/*/SKILL.md` you want available across multiple repos via `.opskit.yaml` `packs: [<name>]`. Overlays win over embedded official packs if you reuse a built-in pack name.
5. **Single-Repo Customizations** — For rules, skills, or MCPs specific to **one** repository only, keep them in `<repo>/.opskit/local-rules/*.md`, `<repo>/.opskit/local-skills/*/SKILL.md`, and `<repo>/.opskit.yaml` `mcps:` rather than putting them in your global overlay.

---

## 3. Customize Core & Preserve Foreign Tools in `profile.yaml`

Inside `<config-dir>/profile.yaml` (`~/.config/ops-kit/profile.yaml` on Unix, `%APPDATA%\ops-kit\profile.yaml` on Windows):

- **Overlays (ordered — later entries override earlier ones):**
  ```yaml
  overlays:
    - name: team-shared
      path: ~/repos/team-overlay
    - name: my-fleet
      path: ~/repos/my-fleet
      enabled: true
  ```
- **Disable unwanted core rules or skills cleanly:**
  ```yaml
  disabled_core_rules:
    - 04-memory-and-context.md
  disabled_core_skills:
    - retro
  ```
- **Declare external machine skills (`codebase-memory`, `cua-driver`, etc.) and third-party preserved paths:**
  ```yaml
  external_skills:
    - name: cua-driver
      path: ~/.cua-driver/skills/cua-driver
  preserve_paths:
    - ~/.config/opencode/plugins/my-terminal-*
  ```

---

## 4. Verify & Sync Across All Harnesses

```bash
opskit fleet status
opskit sync --dry-run
opskit sync
opskit doctor --board
```

Rules, skills, repo packs, `.opskit/local-skills/`, and repo `mcps:` project cleanly across **Claude Code, Codex CLI, Gemini CLI, OpenCode, Kimi, and Antigravity**.
